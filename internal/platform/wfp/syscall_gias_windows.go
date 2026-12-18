//go:build windows

// Вызовы WFP, которых нет в пакете WireGuard: удаление и поиск объектов по ключу.
// Функции Fwpm* возвращают код ошибки (а не ставят GetLastError) — он и возвращается,
// чтобы отличать «не найдено» от настоящих ошибок.

package wfp

import (
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	errFilterNotFound   = syscall.Errno(0x80320003) // FWP_E_FILTER_NOT_FOUND
	errProviderNotFound = syscall.Errno(0x80320005) // FWP_E_PROVIDER_NOT_FOUND
	errSublayerNotFound = syscall.Errno(0x80320007) // FWP_E_SUBLAYER_NOT_FOUND
)

var (
	procFwpmFilterDeleteByKey0   = modfwpuclnt.NewProc("FwpmFilterDeleteByKey0")
	procFwpmFilterGetByKey0      = modfwpuclnt.NewProc("FwpmFilterGetByKey0")
	procFwpmSubLayerDeleteByKey0 = modfwpuclnt.NewProc("FwpmSubLayerDeleteByKey0")
	procFwpmProviderDeleteByKey0 = modfwpuclnt.NewProc("FwpmProviderDeleteByKey0")
)

func callKey(p *windows.LazyProc, engine uintptr, key *windows.GUID) error {
	r1, _, _ := syscall.SyscallN(p.Addr(), engine, uintptr(unsafe.Pointer(key)))
	if r1 != 0 {
		return syscall.Errno(r1)
	}
	return nil
}

func fwpmFilterDeleteByKey0(engine uintptr, key *windows.GUID) error {
	return callKey(procFwpmFilterDeleteByKey0, engine, key)
}

func fwpmSubLayerDeleteByKey0(engine uintptr, key *windows.GUID) error {
	return callKey(procFwpmSubLayerDeleteByKey0, engine, key)
}

func fwpmProviderDeleteByKey0(engine uintptr, key *windows.GUID) error {
	return callKey(procFwpmProviderDeleteByKey0, engine, key)
}

// filterExists — есть ли в системе фильтр с этим ключом.
func filterExists(engine uintptr, key *windows.GUID) (bool, error) {
	var f *wtFwpmFilter0
	r1, _, _ := syscall.SyscallN(procFwpmFilterGetByKey0.Addr(), engine, uintptr(unsafe.Pointer(key)), uintptr(unsafe.Pointer(&f)))
	switch syscall.Errno(r1) {
	case 0:
		fwpmFreeMemory0(unsafe.Pointer(&f))
		return true, nil
	case errFilterNotFound:
		return false, nil
	default:
		return false, syscall.Errno(r1)
	}
}
