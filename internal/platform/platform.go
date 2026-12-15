// Package platform — всё, что на каждой системе делается по-своему: папки, kill switch,
// идентификатор устройства, сеть, уведомления. Реализации — в файлах *_linux.go,
// *_windows.go, *_darwin.go.
package platform

import (
	"net"
	"os"
)

// Mark — метка трафика самого gias (Linux: SO_MARK). Kill switch пропускает только её
// и туннель: так наружу выходят зашифрованные соединения с VPN-серверами, а больше ничего.
const Mark = 0x1a5

// Prefix — корень для тестов без прав администратора (GIAS_PREFIX=/tmp/...).
var Prefix = os.Getenv("GIAS_PREFIX")

// Network — активное подключение (Wi-Fi или провод).
type Network struct {
	Name   string `json:"name"`
	Type   string `json:"type"`
	Device string `json:"device"`
}

// KillSwitch — блокировка трафика мимо VPN.
type KillSwitch interface {
	// Enable включает: наружу — только туннель tun, трафик gias и локальная сеть.
	Enable(tun string) error
	Disable() error
	Active() bool
	// Describe — как это сделано на этой системе (для интерфейса).
	Describe() string
}

// TunExists — поднят ли интерфейс туннеля.
func TunExists(name string) bool {
	_, err := net.InterfaceByName(name)
	return err == nil
}

func netInterfaceIndex(name string) (uint32, error) {
	ifc, err := net.InterfaceByName(name)
	if err != nil {
		return 0, err
	}
	return uint32(ifc.Index), nil
}
