package platform

import (
	"bytes"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

const OSName = "Linux"

// TunName — имя интерфейса туннеля.
const TunName = "gias0"

// Dirs — настройки (секреты, только root) и состояние.
func Dirs() (etc, state string) { return Prefix + "/etc/gias", Prefix + "/var/lib/gias" }

// MachineID — основа HWID. Не менять источник: иначе HWID изменится и провайдер
// посчитает компьютер новым устройством (займёт ещё один слот).
func MachineID() []byte {
	if b, err := os.ReadFile("/etc/machine-id"); err == nil {
		return bytes.TrimSpace(b)
	}
	h, _ := os.Hostname()
	return []byte(h)
}

func DeviceInfo() (ver, model string) {
	var u syscall.Utsname
	if syscall.Uname(&u) == nil {
		b := make([]byte, 0, len(u.Release))
		for _, c := range u.Release {
			if c == 0 {
				break
			}
			b = append(b, byte(c))
		}
		ver = string(b)
	}
	model = "PC"
	if b, err := os.ReadFile("/sys/class/dmi/id/product_name"); err == nil && len(bytes.TrimSpace(b)) > 0 {
		model = string(bytes.TrimSpace(b))
	}
	return
}

// MarkControl ставит на сокет метку gias — kill switch её пропускает.
// KillSwitchRefresh — правила kill switch не зависят от сети, обновлять их не нужно.
const KillSwitchRefresh = false

// Resolver — DNS для соединений самой службы мимо туннеля (nil — системный).
var Resolver *net.Resolver

func MarkControl(network, address string, c syscall.RawConn) error {
	if !IsAdmin() {
		return nil
	}
	var serr error
	err := c.Control(func(fd uintptr) {
		serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK, Mark)
	})
	if err != nil {
		return err
	}
	return serr
}

// ActiveNetwork — активное подключение NetworkManager (nil, если nmcli нет).
func ActiveNetwork(tun string) *Network {
	out, err := exec.Command("nmcli", "-t", "-f", "NAME,TYPE,DEVICE", "connection", "show", "--active").Output()
	if err != nil {
		return nil
	}
	for _, line := range strings.Split(string(out), "\n") {
		i := strings.LastIndex(line, ":")
		if i < 0 {
			continue
		}
		j := strings.LastIndex(line[:i], ":")
		if j < 0 {
			continue
		}
		name, typ, dev := line[:j], line[j+1:i], line[i+1:]
		if dev == "" || dev == tun || typ == "loopback" || typ == "tun" {
			continue
		}
		return &Network{Name: strings.ReplaceAll(name, `\:`, ":"), Type: typ, Device: dev}
	}
	return nil
}

// Notify — уведомление на рабочем столе (из сеанса пользователя).
func Notify(title, body string, urgent bool) {
	u := "normal"
	if urgent {
		u = "critical"
	}
	exec.Command("notify-send", "-a", "gias", "-i", "gias", "-u", u, title, body).Run()
}

// ---------------------------------------------------------------- kill switch: nftables

const nftTable = "gias_killswitch"

type nftKillSwitch struct{}

func NewKillSwitch() KillSwitch { return nftKillSwitch{} }

func (nftKillSwitch) Describe() string { return "nftables, таблица inet " + nftTable }

// Правила: наружу — только туннель, трафик с меткой gias (соединения с VPN-серверами),
// локальная сеть и DHCP. DNS мимо туннеля запрещён даже в локалку. Таблица живёт в ядре
// и не зависит от того, работает ли gias: если служба упадёт, трафик останется закрытым.
func nftRules(tun string) string {
	return fmt.Sprintf(`table inet %[1]s
delete table inet %[1]s
table inet %[1]s {
	set lan4 {
		type ipv4_addr; flags interval
		elements = { 10.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12,
		             192.168.0.0/16, 224.0.0.0/4, 255.255.255.255/32 }
	}
	set lan6 {
		type ipv6_addr; flags interval
		elements = { ::1/128, fc00::/7, fe80::/10, ff00::/8 }
	}
	chain output {
		type filter hook output priority filter; policy drop;
		oifname "lo" accept
		oifname "%[2]s" accept
		meta mark %#[3]x accept
		meta l4proto { tcp, udp } th dport 53 reject with icmpx type admin-prohibited
		ip daddr @lan4 accept
		ip6 daddr @lan6 accept
		udp sport 68 udp dport 67 accept
		udp sport 546 udp dport 547 accept
		counter reject with icmpx type admin-prohibited comment "gias-killswitch"
	}
	chain forward {
		type filter hook forward priority filter; policy accept;
		oifname "%[2]s" accept
		ip daddr @lan4 accept
		ip6 daddr @lan6 accept
		counter reject with icmpx type admin-prohibited comment "gias-killswitch-fwd"
	}
}
`, nftTable, tun, Mark)
}

func (nftKillSwitch) Enable(tun string) error {
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(nftRules(tun))
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("nft: %s", strings.TrimSpace(string(out)))
	}
	return nil
}

func (nftKillSwitch) Disable() error {
	if !(nftKillSwitch{}).Active() {
		return nil
	}
	if out, err := exec.Command("nft", "delete", "table", "inet", nftTable).CombinedOutput(); err != nil {
		return fmt.Errorf("nft: %s", strings.TrimSpace(string(out)))
	}
	return nil
}

func (nftKillSwitch) Active() bool {
	return exec.Command("nft", "list", "table", "inet", nftTable).Run() == nil
}

// UseMark — метка трафика поддерживается (только Linux).
const UseMark = true

// InstallToken кладёт ключ доступа в ~USER/.config/gias/token (владелец — пользователь, 600).
func InstallToken(username, token string) (string, error) {
	u, err := user.Lookup(username)
	if err != nil {
		return "", fmt.Errorf("нет пользователя %s", username)
	}
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(u.Gid)
	d := u.HomeDir
	for _, part := range []string{".config", "gias"} { // каталоги, которых не было, — владельцу, не root
		d = filepath.Join(d, part)
		if _, err := os.Stat(d); err != nil {
			mode := os.FileMode(0o755)
			if part == "gias" {
				mode = 0o700
			}
			if err := os.Mkdir(d, mode); err != nil {
				return "", err
			}
			os.Chown(d, uid, gid)
		}
	}
	path := filepath.Join(d, "token")
	os.Remove(path) // не писать через чужую символическую ссылку
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", err
	}
	defer f.Close()
	if _, err := f.WriteString(token + "\n"); err != nil {
		return "", err
	}
	return path, f.Chown(uid, gid)
}

func InstallService(exe string) error {
	return fmt.Errorf("на Linux службу ставит установщик: sudo dist/linux/install.sh")
}

func UninstallService() error {
	return fmt.Errorf("на Linux: sudo dist/linux/install.sh --uninstall")
}

// ---------------------------------------------------------------- подсказки для сообщений

// AsAdmin — как выполнить команду gias с правами администратора.
func AsAdmin(cmd string) string { return "sudo " + cmd }

const (
	UserVar        = "$USER"
	ServiceRestart = "sudo systemctl restart gias"
	ServiceStart   = "sudo systemctl start gias"
	ServiceStatus  = "systemctl status gias"
	ServiceLog     = "journalctl -u gias -n 50"
)

// LogFile — файл журнала службы; на Linux журнал ведёт systemd.
func LogFile() string { return "" }
