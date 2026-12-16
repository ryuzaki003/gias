package platform

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
	"golang.zx2c4.com/wireguard/windows/tunnel/firewall"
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

// Фильтры Windows Filtering Platform: наружу — только процесс gias (соединения с VPN-серверами),
// туннель, loopback, DHCP и NDP. Сессия WFP динамическая: фильтры живут, пока работает служба
// gias. Если служба упадёт, Windows перезапустит её (настройки восстановления службы).
type wfpKillSwitch struct {
	mu     sync.Mutex
	active bool
}

var ks = &wfpKillSwitch{}

func NewKillSwitch() KillSwitch { return ks }

func (*wfpKillSwitch) Describe() string {
	return "Windows Filtering Platform (фильтры службы gias)"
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
	firewall.DisableFirewall() // пересоздать с актуальным туннелем
	if err := firewall.EnableFirewall(luid, false, []netip.Addr(nil)); err != nil {
		k.active = false
		if errors.Is(err, windows.ERROR_NO_SUCH_GROUP) {
			// фильтр WFP пропускает процесс по SID службы (NT SERVICE\gias): без него не включить
			return errors.New("kill switch работает только из службы gias с собственным SID — " +
				"переустановите службу: gias service install (от администратора)")
		}
		return fmt.Errorf("WFP: %v", err)
	}
	k.active = true
	return nil
}

func (k *wfpKillSwitch) Disable() error {
	k.mu.Lock()
	defer k.mu.Unlock()
	firewall.DisableFirewall()
	k.active = false
	return nil
}

func (k *wfpKillSwitch) Active() bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.active
}

// InstallService регистрирует службу gias (автозапуск, перезапуск при сбое) и запускает её.
func InstallService(exe string) error {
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
		SidType: windows.SERVICE_SID_TYPE_UNRESTRICTED,
		Description: "VPN (встроенный sing-box), kill switch, интерфейс на 127.0.0.1:7777",
	}, "daemon")
	if err != nil {
		return err
	}
	defer s.Close()
	// упала — перезапустить через 2 секунды (фильтры WFP живут, пока работает служба)
	s.SetRecoveryActions([]mgr.RecoveryAction{{Type: mgr.ServiceRestart, Delay: 2 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 2 * time.Second}, {Type: mgr.ServiceRestart, Delay: 5 * time.Second}}, 60)
	return s.Start()
}

func UninstallService() error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(ServiceName)
	if err != nil {
		return fmt.Errorf("служба %s не установлена", ServiceName)
	}
	defer s.Close()
	s.Control(svc.Stop)
	return s.Delete()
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
