// Package platform — всё, что на каждой системе делается по-своему: папки, kill switch,
// идентификатор устройства, сеть, уведомления. Реализации — в файлах *_linux.go,
// *_windows.go, *_darwin.go.
package platform

import (
	"net"
	"os"
	"regexp"
	"strings"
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

var nameserverRe = regexp.MustCompile(`(?m)^\s*nameserver\[\d+\]\s*:\s*(\S+)`)

// tunNets — адреса туннеля gias: запросы к ним и так идут в туннель.
var tunNets = func() []*net.IPNet {
	var r []*net.IPNet
	for _, c := range []string{"198.18.0.0/15", "fdfe:dcba:9876::/48"} {
		_, n, _ := net.ParseCIDR(c)
		r = append(r, n)
	}
	return r
}()

// parseResolvers — DNS-серверы системы из вывода `scutil --dns` (macOS): без повторов,
// без адресов туннеля, localhost и адресов с зоной (fe80::1%en0 — и так локальная сеть).
func parseResolvers(out string) []string {
	var r []string
	seen := map[string]bool{}
	for _, m := range nameserverRe.FindAllStringSubmatch(out, -1) {
		a := m[1]
		if strings.Contains(a, "%") || seen[a] {
			continue
		}
		ip := net.ParseIP(a)
		if ip == nil || ip.IsLoopback() || ip.IsUnspecified() {
			continue
		}
		inTun := false
		for _, n := range tunNets {
			inTun = inTun || n.Contains(ip)
		}
		if inTun {
			continue
		}
		seen[a] = true
		r = append(r, a)
	}
	return r
}
