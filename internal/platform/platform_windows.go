package platform

import (
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"gias/internal/platform/wfp"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

const (
	OSName  = "Windows"
	TunName = "gias0" // имя адаптера wintun
	UseMark = false   // на Windows kill switch пропускает сам процесс gias (WFP), метка не нужна
)

// ServiceName — имя службы Windows.
const ServiceName = "gias"

func base() string {
	pd := os.Getenv("ProgramData")
	if pd == "" {
		pd = `C:\ProgramData`
	}
	return filepath.Join(Prefix+pd, "gias")
}

func Dirs() (etc, state string) { return base(), filepath.Join(base(), "state") }

func IsAdmin() bool { return windows.GetCurrentProcessToken().IsElevated() }

// SecureDir — папка с настройками и ключом доступа: только SYSTEM и администраторы.
// По умолчанию в ProgramData читать могут все пользователи компьютера.
func SecureDir(path string) error {
	if err := os.MkdirAll(path, 0o700); err != nil {
		return err
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
}

// MachineID — MachineGuid из реестра (основа HWID).
func MachineID() []byte {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Cryptography`, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err == nil {
		defer k.Close()
		if v, _, err := k.GetStringValue("MachineGuid"); err == nil {
			return []byte(v)
		}
	}
	h, _ := os.Hostname()
	return []byte(h)
}

func DeviceInfo() (ver, model string) {
	v := windows.RtlGetVersion()
	return fmt.Sprintf("%d.%d.%d", v.MajorVersion, v.MinorVersion, v.BuildNumber), "PC"
}

// KillSwitchRefresh — правила kill switch не зависят от сети, обновлять их не нужно.
const KillSwitchRefresh = false

// Resolver — DNS для соединений самой службы мимо туннеля (nil — системный).
var Resolver *net.Resolver

func MarkControl(network, address string, c syscall.RawConn) error { return nil }

// ActiveNetwork — имя сети Wi-Fi (netsh), nil — не Wi-Fi или не удалось.
func ActiveNetwork(tun string) *Network {
	out, err := exec.Command("netsh", "wlan", "show", "interfaces").Output()
	if err != nil {
		return nil
	}
	for _, line := range strings.Split(string(out), "\n") {
		k, v, ok := strings.Cut(line, ":")
		if ok && strings.TrimSpace(k) == "SSID" {
			return &Network{Name: strings.TrimSpace(v), Type: "wifi", Device: "wlan"}
		}
	}
	return nil
}

// Notify — уведомления показывает окно gias (Tauri); из службы они не видны.
func Notify(title, body string, urgent bool) {}

// InstallToken кладёт ключ доступа в %AppData%\gias\token пользователя.
func InstallToken(username, token string) (string, error) {
	u, err := user.Lookup(username)
	if err != nil {
		return "", fmt.Errorf("нет пользователя %s", username)
	}
	d := filepath.Join(u.HomeDir, "AppData", "Roaming", "gias")
	if err := os.MkdirAll(d, 0o700); err != nil {
		return "", err
	}
	path := filepath.Join(d, "token")
	return path, os.WriteFile(path, []byte(token+"\n"), 0o600)
}

// Serve — под управлением службы Windows (SCM) или просто в консоли.
func Serve(run func(stop <-chan struct{}) error) error {
	isSvc, err := svc.IsWindowsService()
	if err != nil || !isSvc {
		stop := make(chan struct{})
		return run(stop)
	}
	return svc.Run(ServiceName, &handler{run: run})
}

type handler struct {
	run func(stop <-chan struct{}) error
}

func (h *handler) Execute(_ []string, req <-chan svc.ChangeRequest, st chan<- svc.Status) (bool, uint32) {
	st <- svc.Status{State: svc.StartPending}
	stop := make(chan struct{})
	done := make(chan error, 1)
	go func() { done <- h.run(stop) }()
	st <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case err := <-done:
			if err != nil {
				return true, 1
			}
			return false, 0
		case c := <-req:
			switch c.Cmd {
			case svc.Interrogate:
				st <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				st <- svc.Status{State: svc.StopPending}
				close(stop)
				<-done
				return false, 0
			}
		}
	}
}

// ---------------------------------------------------------------- kill switch: WFP

// Фильтры Windows Filtering Platform (internal/platform/wfp): наружу — только служба gias
// (соединения с VPN-серверами и «напрямую»), туннель, loopback, локальная сеть, DHCP и NDP.
// Фильтры постоянные: остаются, если служба остановлена или упала, и после перезагрузки;
// с загрузки Windows до запуска BFE сеть закрывают фильтры загрузки. Снимает их только
// Disable — служба по команде, gias killswitch off, удаление службы.
type wfpKillSwitch struct{ mu sync.Mutex }

var ks = &wfpKillSwitch{}

func NewKillSwitch() KillSwitch { return ks }

func (*wfpKillSwitch) Describe() string {
	return "Windows Filtering Platform (постоянные фильтры gias)"
}

func (k *wfpKillSwitch) Enable(tun string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	var luid uint64
	if ifc, err := netInterfaceIndex(tun); err == nil {
		if l, err := winipcfg.LUIDFromIndex(ifc); err == nil {
			luid = uint64(l)
		}
	}
	bootErr, err := wfp.Enable(luid) // прежние фильтры заменяются в той же транзакции
	if err != nil {
		if errors.Is(err, windows.ERROR_NO_SUCH_GROUP) {
			// фильтр WFP пропускает процесс по SID службы (NT SERVICE\gias): без него не включить
			return errors.New("kill switch работает только из службы gias с собственным SID — " +
				"переустановите службу: gias service install (от администратора)")
		}
		return fmt.Errorf("WFP: %v", err)
	}
	if bootErr != nil {
		log.Printf("⚠️  kill switch: фильтры загрузки не встали (%v) — в первые секунды загрузки Windows сеть не закрыта", bootErr)
	}
	return nil
}

func (k *wfpKillSwitch) Disable() error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if err := wfp.Disable(); err != nil {
		return fmt.Errorf("WFP: %v", err)
	}
	return nil
}

func (k *wfpKillSwitch) Active() bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	on, err := wfp.Active()
	return err == nil && on
}

// InstallService регистрирует службу gias (автозапуск, перезапуск при сбое), запускает её
// и добавляет папку программы в системный PATH (команда gias в новых окнах терминала).
func InstallService(exe string) error {
	if err := addToPath(filepath.Dir(exe)); err != nil {
		log.Printf("⚠️  папка gias не добавлена в PATH: %v", err)
	}
	return installService(exe)
}

func installService(exe string) error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	if s, err := m.OpenService(ServiceName); err == nil { // уже есть — обновить путь и запустить
		defer s.Close()
		cfg, err := s.Config()
		if err != nil {
			return err
		}
		sidChanged := cfg.SidType != windows.SERVICE_SID_TYPE_UNRESTRICTED
		cfg.BinaryPathName = `"` + exe + `" daemon`
		cfg.StartType = mgr.StartAutomatic
		cfg.SidType = windows.SERVICE_SID_TYPE_UNRESTRICTED
		if err := s.UpdateConfig(cfg); err != nil {
			return err
		}
		if st, err := s.Query(); err == nil && st.State == svc.Running {
			if !sidChanged {
				return nil
			}
			// SID службы появится только после перезапуска, без него не включится kill switch
			if err := stopService(s); err != nil {
				return err
			}
		}
		return s.Start()
	}
	s, err := m.CreateService(ServiceName, exe, mgr.Config{
		DisplayName: "gias VPN", StartType: mgr.StartAutomatic,
		// свой SID (NT SERVICE\gias): по нему фильтры kill switch (WFP) пропускают саму службу
		SidType:     windows.SERVICE_SID_TYPE_UNRESTRICTED,
		Description: "VPN (встроенный sing-box), kill switch, интерфейс на 127.0.0.1:7777",
	}, "daemon")
	if err != nil {
		return err
	}
	defer s.Close()
	// упала — перезапустить через 2 секунды (kill switch на это время остаётся: фильтры постоянные)
	s.SetRecoveryActions([]mgr.RecoveryAction{{Type: mgr.ServiceRestart, Delay: 2 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 2 * time.Second}, {Type: mgr.ServiceRestart, Delay: 5 * time.Second}}, 60)
	return s.Start()
}

func UninstallService() error {
	if exe, err := os.Executable(); err == nil {
		if err := removeFromPath(filepath.Dir(exe)); err != nil {
			log.Printf("⚠️  папка gias не убрана из PATH: %v", err)
		}
	}
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(ServiceName)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return nil // и так нет: удаление программы не должно на этом прерваться
	}
	if err != nil {
		return fmt.Errorf("служба %s: %v", ServiceName, err)
	}
	defer s.Close()
	// дождаться остановки: иначе Windows лишь помечает службу на удаление, и установка
	// сразу после удаления падает с «служба помечена для удаления», а программа занята
	if st, err := s.Query(); err == nil && st.State != svc.Stopped {
		if err := stopService(s); err != nil {
			log.Printf("⚠️  служба %s: %v", ServiceName, err)
		}
	}
	return s.Delete()
}

// ---------------------------------------------------------------- PATH

const envKey = `SYSTEM\CurrentControlSet\Control\Session Manager\Environment`

// editPath меняет системный PATH: edit получает его элементы и возвращает новые (nil — не менять).
func editPath(edit func([]string) []string) error {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, envKey, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	cur, _, err := k.GetStringValue("Path")
	if err != nil && err != registry.ErrNotExist {
		return err
	}
	var parts []string
	for _, p := range strings.Split(cur, ";") {
		if p != "" {
			parts = append(parts, p)
		}
	}
	next := edit(parts)
	if next == nil {
		return nil
	}
	if err := k.SetExpandStringValue("Path", strings.Join(next, ";")); err != nil {
		return err
	}
	broadcastEnvChange()
	return nil
}

func samePath(a, b string) bool {
	return strings.EqualFold(strings.TrimRight(a, `\`), strings.TrimRight(b, `\`))
}

func addToPath(dir string) error {
	return editPath(func(parts []string) []string {
		for _, p := range parts {
			if samePath(p, dir) {
				return nil
			}
		}
		return append(parts, dir)
	})
}

func removeFromPath(dir string) error {
	return editPath(func(parts []string) []string {
		out := parts[:0:0]
		for _, p := range parts {
			if !samePath(p, dir) {
				out = append(out, p)
			}
		}
		if len(out) == len(parts) {
			return nil
		}
		return out
	})
}

// broadcastEnvChange — сообщить программам (Проводник, новые терминалы), что PATH изменился.
func broadcastEnvChange() {
	env, _ := windows.UTF16PtrFromString("Environment")
	const hwndBroadcast, wmSettingChange, smtoAbortIfHung = 0xffff, 0x001A, 0x0002
	var result uintptr
	windows.NewLazySystemDLL("user32.dll").NewProc("SendMessageTimeoutW").Call(
		hwndBroadcast, wmSettingChange, 0, uintptr(unsafe.Pointer(env)), smtoAbortIfHung, 5000,
		uintptr(unsafe.Pointer(&result)))
}

// ---------------------------------------------------------------- подсказки для сообщений

// AsAdmin — на Windows: в терминале, запущенном от имени администратора.
func AsAdmin(cmd string) string {
	return cmd + "  (в терминале от имени администратора)"
}

const (
	UserVar        = "$env:USERNAME"
	ServiceRestart = "Restart-Service gias  (PowerShell от имени администратора)"
	ServiceStart   = "Start-Service gias  (PowerShell от имени администратора)"
	ServiceStatus  = "Get-Service gias"
	ServiceLog     = `Get-Content "$env:ProgramData\gias\state\gias.log" -Tail 50`
)

// LogFile — у службы Windows нет консоли: журнал пишется в файл.
func LogFile() string { return filepath.Join(base(), "state", "gias.log") }

// stopService останавливает службу и ждёт остановки (до 20 секунд).
func stopService(s *mgr.Service) error {
	st, err := s.Control(svc.Stop)
	if err != nil {
		return err
	}
	for i := 0; i < 80 && st.State != svc.Stopped; i++ {
		time.Sleep(250 * time.Millisecond)
		if st, err = s.Query(); err != nil {
			return err
		}
	}
	if st.State != svc.Stopped {
		return fmt.Errorf("служба %s не остановилась", ServiceName)
	}
	return nil
}
