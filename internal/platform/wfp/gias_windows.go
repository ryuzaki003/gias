//go:build windows

// Kill switch gias на WFP. Правила (rules.go) — из WireGuard для Windows; отличия от него:
//   - фильтры постоянные: переживают остановку и падение службы и перезагрузку
//     (у WireGuard — динамическая сессия: фильтры исчезают вместе с процессом);
//   - фильтры загрузки: закрывают сеть с запуска TCP/IP до старта BFE, пока постоянные
//     фильтры ещё не действуют;
//   - локальная сеть пропускается (принтеры, NAS), как на Linux и macOS;
//   - у объектов постоянные ключи: снять их можно из любого процесса (gias killswitch off,
//     удаление программы), а не только из того, что их поставил.

package wfp

import (
	"errors"
	"fmt"
	"runtime"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Постоянные ключи объектов gias. Ключ фильтра — база с номером в двух последних байтах.
var (
	providerKey = windows.GUID{Data1: 0x6a1d5c27, Data2: 0x3e94, Data3: 0x4b8f, Data4: [8]byte{0x8c, 0x1e, 'g', 'i', 'a', 's', 0x00, 0x01}}
	sublayerKey = windows.GUID{Data1: 0x6a1d5c27, Data2: 0x3e94, Data3: 0x4b8f, Data4: [8]byte{0x8c, 0x1e, 'g', 'i', 'a', 's', 0x00, 0x02}}
	filterBase  = windows.GUID{Data1: 0x6a1d5c28, Data2: 0x3e94, Data3: 0x4b8f, Data4: [8]byte{0x8c, 0x1e, 'g', 'i', 'a', 's'}}
	bootBase    = windows.GUID{Data1: 0x6a1d5c29, Data2: 0x3e94, Data3: 0x4b8f, Data4: [8]byte{0x8c, 0x1e, 'g', 'i', 'a', 's'}}
)

const maxFilters = 1 << 16

// baseObjects и wfpObjectInstaller — как в blocker.go WireGuard (его остальной код здесь не нужен).
type baseObjects struct {
	provider windows.GUID
	filters  windows.GUID
}

type wfpObjectInstaller func(uintptr) error

const cFWPM_PROVIDER_FLAG_PERSISTENT = 0x00000001

func keyAt(base windows.GUID, i int) windows.GUID {
	k := base
	k.Data4[6], k.Data4[7] = byte(i>>8), byte(i)
	return k
}

// building — набор фильтров, который сейчас ставится: addFilter даёт каждому ключ и флаги.
var (
	mu       sync.Mutex
	building struct {
		base  windows.GUID
		flags wtFwpmFilterFlags
		n     int
	}
)

func addFilter(session uintptr, f *wtFwpmFilter0, id *uint64) error {
	if building.n >= maxFilters {
		return errors.New("wfp: слишком много фильтров")
	}
	f.filterKey = keyAt(building.base, building.n)
	building.n++
	f.flags |= building.flags
	return fwpmFilterAdd0(session, f, 0, id)
}

func openSession() (uintptr, error) {
	display, err := createWtFwpmDisplayData0("gias", "gias kill switch")
	if err != nil {
		return 0, err
	}
	// не динамическая: объекты, добавленные в динамической сессии, удаляются при её закрытии
	session := wtFwpmSession0{displayData: *display, txnWaitTimeoutInMSec: windows.INFINITE}
	handle := uintptr(0)
	if err := fwpmEngineOpen0(nil, cRPC_C_AUTHN_WINNT, nil, &session, unsafe.Pointer(&handle)); err != nil {
		return 0, wrapErr(err)
	}
	return handle, nil
}

func withSession(fn func(session uintptr) error) error {
	session, err := openSession()
	if err != nil {
		return err
	}
	defer fwpmEngineClose0(session)
	return fn(session)
}

// removeAll удаляет все объекты gias (фильтры, затем подслой и поставщика: удалить объект,
// на который ссылаются, нельзя). Ключи фильтров идут подряд с нуля — до первого ненайденного.
func removeAll(session uintptr) error {
	for _, base := range []windows.GUID{filterBase, bootBase} {
		for i := 0; i < maxFilters; i++ {
			k := keyAt(base, i)
			if err := fwpmFilterDeleteByKey0(session, &k); err != nil {
				if err == errFilterNotFound {
					break
				}
				return fmt.Errorf("удаление фильтра: %w", err)
			}
		}
	}
	if err := fwpmSubLayerDeleteByKey0(session, &sublayerKey); err != nil && err != errSublayerNotFound {
		return fmt.Errorf("удаление подслоя: %w", err)
	}
	if err := fwpmProviderDeleteByKey0(session, &providerKey); err != nil && err != errProviderNotFound {
		return fmt.Errorf("удаление поставщика: %w", err)
	}
	return nil
}

func addBaseObjects(session uintptr) (*baseObjects, error) {
	display, err := createWtFwpmDisplayData0("gias", "gias kill switch")
	if err != nil {
		return nil, err
	}
	// без имени службы: BFE при запуске ставит постоянные объекты такого поставщика всегда
	provider := wtFwpmProvider0{providerKey: providerKey, displayData: *display, flags: cFWPM_PROVIDER_FLAG_PERSISTENT}
	if err := fwpmProviderAdd0(session, &provider, 0); err != nil {
		return nil, wrapErr(err)
	}
	display, err = createWtFwpmDisplayData0("gias filters", "Kill switch: туннель, служба gias, локальная сеть; остальное закрыто")
	if err != nil {
		return nil, err
	}
	sublayer := wtFwpmSublayer0{subLayerKey: sublayerKey, displayData: *display, flags: cFWPM_SUBLAYER_FLAG_PERSISTENT,
		providerKey: &providerKey, weight: ^uint16(0)}
	if err := fwpmSubLayerAdd0(session, &sublayer, 0); err != nil {
		return nil, wrapErr(err)
	}
	return &baseObjects{provider: providerKey, filters: sublayerKey}, nil
}

// Enable ставит kill switch: в одной транзакции снимает прежние фильтры gias и ставит новые
// (luid — адаптер туннеля: он новый после каждого перезапуска sing-box), так что сеть не
// остаётся открытой ни на миг. Вызывать из службы gias: её пропускают по пути программы и
// по SID службы (NT SERVICE\gias).
//
// bootErr — не встали фильтры загрузки: kill switch работает, но в первые секунды загрузки
// Windows (до запуска BFE) сеть не закрыта.
func Enable(luid uint64) (bootErr error, err error) {
	mu.Lock()
	defer mu.Unlock()
	err = withSession(func(session uintptr) error {
		if err := runTransaction(session, func(session uintptr) error {
			if err := removeAll(session); err != nil {
				return err
			}
			bo, err := addBaseObjects(session)
			if err != nil {
				return err
			}
			building.base, building.flags, building.n = filterBase, cFWPM_FILTER_FLAG_PERSISTENT, 0
			for _, add := range []func() error{
				func() error { return permitService(session, bo, 15) },
				func() error { return permitLoopback(session, bo, 13) },
				func() error { return permitTunInterface(session, bo, 12, luid) },
				func() error { return permitDHCPIPv4(session, bo, 12) },
				func() error { return permitDHCPIPv6(session, bo, 12) },
				func() error { return permitNdp(session, bo, 12) },
				func() error { return permitLAN(session, bo, 12) },
				func() error { return blockAll(session, bo, 0) },
			} {
				if err := add(); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			return err
		}
		// фильтры загрузки — отдельно: не встанут — постоянные всё равно работают.
		// Службу gias в них не пропустить (её ещё нет), поэтому только самое нужное сети.
		bootErr = runTransaction(session, func(session uintptr) error {
			bo := &baseObjects{provider: providerKey, filters: sublayerKey}
			building.base, building.flags, building.n = bootBase, cFWPM_FILTER_FLAG_BOOTTIME, 0
			for _, add := range []func() error{
				func() error { return permitLoopback(session, bo, 13) },
				func() error { return permitDHCPIPv4(session, bo, 12) },
				func() error { return permitDHCPIPv6(session, bo, 12) },
				func() error { return permitNdp(session, bo, 12) },
				func() error { return permitLAN(session, bo, 12) },
				func() error { return blockAll(session, bo, 0) },
			} {
				if err := add(); err != nil {
					return err
				}
			}
			return nil
		})
		return nil
	})
	return bootErr, err
}

// Disable снимает kill switch: удаляет все фильтры gias, постоянные и загрузочные.
// Работает из любого процесса с правами администратора — служба для этого не нужна.
func Disable() error {
	mu.Lock()
	defer mu.Unlock()
	return withSession(func(session uintptr) error {
		return runTransaction(session, removeAll)
	})
}

// Active — стоят ли фильтры gias (смотрит в систему: верно и после падения службы).
func Active() (bool, error) {
	mu.Lock()
	defer mu.Unlock()
	var on bool
	err := withSession(func(session uintptr) error {
		var err error
		k := keyAt(filterBase, 0)
		on, err = filterExists(session, &k)
		return err
	})
	return on, err
}

// Локальная сеть — те же адреса, что пропускает kill switch на Linux и macOS.
var (
	lan4 = []wtFwpV4AddrAndMask{
		{0x0a000000, 0xff000000}, // 10.0.0.0/8
		{0xac100000, 0xfff00000}, // 172.16.0.0/12
		{0xc0a80000, 0xffff0000}, // 192.168.0.0/16
		{0xa9fe0000, 0xffff0000}, // 169.254.0.0/16
		{0xe0000000, 0xf0000000}, // 224.0.0.0/4 (multicast)
		{0xffffffff, 0xffffffff}, // 255.255.255.255 (broadcast)
	}
	lan6 = []wtFwpV6AddrAndMask{
		{[16]uint8{0xfc}, 7},        // fc00::/7
		{[16]uint8{0xfe, 0x80}, 10}, // fe80::/10
		{[16]uint8{0xff}, 8},        // ff00::/8 (multicast)
	}
)

// permitLAN пропускает соединения с локальной сетью в обе стороны. Условия с одним полем
// WFP объединяет через «или»: один фильтр на слой.
func permitLAN(session uintptr, bo *baseObjects, weight uint8) error {
	cond4 := make([]wtFwpmFilterCondition0, len(lan4))
	for i := range lan4 {
		cond4[i] = wtFwpmFilterCondition0{fieldKey: cFWPM_CONDITION_IP_REMOTE_ADDRESS, matchType: cFWP_MATCH_EQUAL,
			conditionValue: wtFwpConditionValue0{_type: cFWP_V4_ADDR_MASK, value: uintptr(unsafe.Pointer(&lan4[i]))}}
	}
	cond6 := make([]wtFwpmFilterCondition0, len(lan6))
	for i := range lan6 {
		cond6[i] = wtFwpmFilterCondition0{fieldKey: cFWPM_CONDITION_IP_REMOTE_ADDRESS, matchType: cFWP_MATCH_EQUAL,
			conditionValue: wtFwpConditionValue0{_type: cFWP_V6_ADDR_MASK, value: uintptr(unsafe.Pointer(&lan6[i]))}}
	}
	defer runtime.KeepAlive(cond4)
	defer runtime.KeepAlive(cond6)
	for _, l := range []struct {
		name  string
		layer windows.GUID
		cond  []wtFwpmFilterCondition0
	}{
		{"Permit outbound LAN (IPv4)", cFWPM_LAYER_ALE_AUTH_CONNECT_V4, cond4},
		{"Permit inbound LAN (IPv4)", cFWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, cond4},
		{"Permit outbound LAN (IPv6)", cFWPM_LAYER_ALE_AUTH_CONNECT_V6, cond6},
		{"Permit inbound LAN (IPv6)", cFWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, cond6},
	} {
		display, err := createWtFwpmDisplayData0(l.name, "")
		if err != nil {
			return wrapErr(err)
		}
		filter := wtFwpmFilter0{
			displayData:         *display,
			providerKey:         &bo.provider,
			layerKey:            l.layer,
			subLayerKey:         bo.filters,
			weight:              filterWeight(weight),
			numFilterConditions: uint32(len(l.cond)),
			filterCondition:     &l.cond[0],
			action:              wtFwpmAction0{_type: cFWP_ACTION_PERMIT},
		}
		id := uint64(0)
		if err := addFilter(session, &filter, &id); err != nil {
			return wrapErr(err)
		}
	}
	return nil
}
