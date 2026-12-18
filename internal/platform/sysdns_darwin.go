package platform

import (
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"sync"
)

// Системный DNS через туннель (настройка «DNS через VPN»). mDNSResponder отправляет запросы
// программ к DNS-серверам из настроек сети напрямую, мимо туннеля. Пока VPN работает, gias
// подменяет DNS основной сетевой службы на адрес внутри туннеля: эти запросы перехватывает
// sing-box (hijack-dns) и отвечает по своим правилам.
//
// Подмена — в динамическом хранилище configd (scutil), как у Tunnelblick: не трогает настройки
// сети в «Системных настройках» и исчезает при перезагрузке. Прежние значения хранятся рядом
// (State:/Network/gias/…), их возвращает ClearSystemDNS — служба, `sudo gias dns off`, или
// перезагрузка.

const SystemDNSSupported = true

const (
	sysDNSMeta   = "State:/Network/gias/DNS"    // Service — у какой службы подменён DNS
	sysDNSBackup = "State:/Network/gias/DNS/"   // + State | Setup: прежний словарь DNS
	sysDNSAbsent = "GiasAbsent"                 // в копии: ключа DNS не было
	sysDNSKeyFmt = "%s:/Network/Service/%s/DNS" // prefix (State | Setup), служба
	globalIPv4   = "State:/Network/Global/IPv4" // PrimaryService
)

var sysDNSMu sync.Mutex

func scutil(script string) (string, error) {
	cmd := exec.Command("scutil")
	cmd.Stdin = strings.NewReader(script + "\nquit\n")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("scutil: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

func scutilShow(key string) (out string, ok bool) {
	out, err := scutil("show " + key)
	if err != nil || scutilNoKey(out) {
		return "", false
	}
	return out, true
}

// flushDNSCache — забыть ответы, полученные до подмены (или во время неё).
func flushDNSCache() {
	exec.Command("dscacheutil", "-flushcache").Run()
	exec.Command("killall", "-HUP", "mDNSResponder").Run()
}

// SetSystemDNS направляет DNS основной сетевой службы на addr. Повторный вызов (раз в
// несколько секунд из службы) ставит подмену заново, если её переписала система — новый
// Wi-Fi, продление аренды DHCP — или сменилась основная служба.
func SetSystemDNS(addr string) error {
	sysDNSMu.Lock()
	defer sysDNSMu.Unlock()
	g, _ := scutilShow(globalIPv4)
	service := scutilPrimaryService(g)
	if service == "" {
		return errors.New("нет основной сетевой службы (сеть не подключена?)")
	}
	if meta, ok := scutilShow(sysDNSMeta); ok {
		if old := scutilField(meta, "Service"); old != "" && old != service {
			if err := clearLocked(); err != nil { // сеть сменилась — вернуть прежней службе её DNS
				return err
			}
		}
	}
	changed := false
	for _, prefix := range []string{"State", "Setup"} {
		key := fmt.Sprintf(sysDNSKeyFmt, prefix, service)
		cur, ok := scutilShow(key)
		if prefix == "Setup" && !ok {
			continue // DNS вручную не задан — достаточно подменить полученный от сети
		}
		if a := scutilArray(cur, "ServerAddresses"); len(a) == 1 && a[0] == addr {
			continue // уже подменён
		}
		// свежая копия прежнего значения (система могла его обновить)
		backup := "d.init\nget " + key + "\nset " + sysDNSBackup + prefix
		if !ok {
			backup = "d.init\nd.add " + sysDNSAbsent + " 1\nset " + sysDNSBackup + prefix
		}
		if _, err := scutil(backup); err != nil {
			return err
		}
		// остальные поля (домены поиска) — как были; d.init — если ключа не было
		if _, err := scutil("d.init\nget " + key + "\nd.add ServerAddresses * " + addr + "\nset " + key); err != nil {
			return err
		}
		changed = true
	}
	if _, err := scutil("d.init\nd.add Service " + service + "\nset " + sysDNSMeta); err != nil {
		return err
	}
	if changed {
		flushDNSCache()
	}
	return nil
}

// ClearSystemDNS возвращает прежний DNS. Работает без службы: sudo gias dns off.
func ClearSystemDNS() error {
	sysDNSMu.Lock()
	defer sysDNSMu.Unlock()
	return clearLocked()
}

func clearLocked() error {
	meta, ok := scutilShow(sysDNSMeta)
	service := scutilField(meta, "Service")
	for _, prefix := range []string{"State", "Setup"} {
		b, has := scutilShow(sysDNSBackup + prefix)
		if !has {
			continue
		}
		if ok && service != "" {
			key := fmt.Sprintf(sysDNSKeyFmt, prefix, service)
			restore := "d.init\nget " + sysDNSBackup + prefix + "\nset " + key
			if scutilField(b, sysDNSAbsent) == "1" {
				restore = "remove " + key
			}
			if _, err := scutil(restore); err != nil {
				return err
			}
		}
		if _, err := scutil("remove " + sysDNSBackup + prefix); err != nil {
			return err
		}
	}
	if ok {
		if _, err := scutil("remove " + sysDNSMeta); err != nil {
			return err
		}
		flushDNSCache()
	}
	return nil
}

// SystemDNSActive — стоит ли подмена.
func SystemDNSActive() bool {
	_, ok := scutilShow(sysDNSMeta)
	return ok
}
