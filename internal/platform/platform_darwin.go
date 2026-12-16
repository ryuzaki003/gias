package platform

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
)

const (
	OSName  = "macOS"
	TunName = "utun225" // на macOS туннель обязан называться utunN
	UseMark = false     // kill switch пропускает трафик процессов root (служба gias)
)

const base = "/Library/Application Support/gias"

func Dirs() (etc, state string) { return Prefix + base, Prefix + base + "/state" }

// MachineID — IOPlatformUUID (основа HWID).
func MachineID() []byte {
	out, err := exec.Command("ioreg", "-rd1", "-c", "IOPlatformExpertDevice").Output()
	if err == nil {
		if m := regexp.MustCompile(`"IOPlatformUUID" = "([^"]+)"`).FindSubmatch(out); m != nil {
			return m[1]
		}
	}
	h, _ := os.Hostname()
	return []byte(h)
}

func DeviceInfo() (ver, model string) {
	v, _ := exec.Command("sw_vers", "-productVersion").Output()
	m, _ := exec.Command("sysctl", "-n", "hw.model").Output()
	model = strings.TrimSpace(string(m))
	if model == "" {
		model = "Mac"
	}
	return strings.TrimSpace(string(v)), model
}

func MarkControl(network, address string, c syscall.RawConn) error { return nil }

// Resolver — DNS для соединений самой службы мимо туннеля. По умолчанию Go на macOS
// спрашивает имена у mDNSResponder, а он работает не от root: kill switch его запросы
// (порт 53 мимо туннеля) блокирует, и без sing-box служба не может скачать подписку.
// Свой резолвер Go шлёт запросы из процесса службы (root) — их kill switch пропускает.
var Resolver = &net.Resolver{PreferGo: true}

func ActiveNetwork(tun string) *Network {
	out, err := exec.Command("networksetup", "-getairportnetwork", "en0").Output()
	if err != nil {
		return nil
	}
	if _, name, ok := strings.Cut(string(out), ": "); ok && !strings.Contains(string(out), "not associated") {
		return &Network{Name: strings.TrimSpace(name), Type: "wifi", Device: "en0"}
	}
	return nil
}

func Notify(title, body string, urgent bool) {
	q := func(s string) string { return strconv.Quote(s) }
	exec.Command("osascript", "-e", "display notification "+q(body)+" with title "+q(title)).Run()
}

// InstallToken кладёт ключ доступа в ~/Library/Application Support/gias/token пользователя.
func InstallToken(username, token string) (string, error) {
	u, err := user.Lookup(username)
	if err != nil {
		return "", fmt.Errorf("нет пользователя %s", username)
	}
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(u.Gid)
	d := filepath.Join(u.HomeDir, "Library", "Application Support", "gias")
	if err := os.MkdirAll(d, 0o700); err != nil {
		return "", err
	}
	os.Chown(d, uid, gid)
	path := filepath.Join(d, "token")
	os.Remove(path)
	if err := os.WriteFile(path, []byte(token+"\n"), 0o600); err != nil {
		return "", err
	}
	return path, os.Chown(path, uid, gid)
}

// ---------------------------------------------------------------- kill switch: pf

// Якорь com.apple/gias: системный /etc/pf.conf уже подключает anchor "com.apple/*",
// поэтому его не нужно править. Правила остаются в ядре и без службы gias.
const pfAnchor = "com.apple/gias"

type pfKillSwitch struct{}

func NewKillSwitch() KillSwitch { return pfKillSwitch{} }

func (pfKillSwitch) Describe() string { return "pf, якорь " + pfAnchor }

func pfRules(tun string) string {
	return fmt.Sprintf(`lan4 = "{ 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 224.0.0.0/4, 255.255.255.255 }"
lan6 = "{ fe80::/10, ff00::/8, fc00::/7 }"
pass out quick on lo0 all
pass out quick on %s all
pass out quick proto { tcp, udp } from any to any user root
block return out quick proto { tcp, udp } from any to any port 53
pass out quick inet from any to $lan4
pass out quick inet6 from any to $lan6
pass out quick proto udp from any port 68 to any port 67
pass out quick inet6 proto udp from any port 546 to any port 547
block return out quick all
`, tun)
}

var tokenPath = Prefix + base + "/state/pf.token"
var tokenRe = regexp.MustCompile(`Token : (\d+)`)

func (pfKillSwitch) Enable(tun string) error {
	cmd := exec.Command("pfctl", "-a", pfAnchor, "-f", "-")
	cmd.Stdin = strings.NewReader(pfRules(tun))
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("pfctl: %s", strings.TrimSpace(string(out)))
	}
	if _, err := os.Stat(tokenPath); err != nil { // включить pf (со счётчиком ссылок, не мешая другим)
		out, _ := exec.Command("pfctl", "-E").CombinedOutput()
		if m := tokenRe.FindSubmatch(out); m != nil {
			os.MkdirAll(filepath.Dir(tokenPath), 0o700)
			os.WriteFile(tokenPath, m[1], 0o600)
		}
	}
	return nil
}

func (pfKillSwitch) Disable() error {
	exec.Command("pfctl", "-a", pfAnchor, "-F", "all").Run()
	if t, err := os.ReadFile(tokenPath); err == nil {
		exec.Command("pfctl", "-X", strings.TrimSpace(string(t))).Run()
		os.Remove(tokenPath)
	}
	return nil
}

func (pfKillSwitch) Active() bool {
	out, err := exec.Command("pfctl", "-a", pfAnchor, "-sr").Output()
	return err == nil && strings.TrimSpace(string(out)) != ""
}

const (
	plistPath = "/Library/LaunchDaemons/com.gias.daemon.plist"
	binPath   = base + "/bin/gias"    // своя копия: служба не зависит от того, где лежит gias.app
	cliLink   = "/usr/local/bin/gias" // команда gias в терминале
)

// InstallService — служба launchd: запуск при загрузке, перезапуск при сбое.
// Повторный вызов обновляет программу службы (новая версия gias.app).
func InstallService(exe string) error {
	exec.Command("launchctl", "bootout", "system/com.gias.daemon").Run()
	if err := copyFile(exe, binPath); err != nil {
		return fmt.Errorf("копирование программы: %v", err)
	}
	os.MkdirAll(filepath.Dir(cliLink), 0o755)
	os.Remove(cliLink)
	os.Symlink(binPath, cliLink)
	plist := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key><string>com.gias.daemon</string>
	<key>ProgramArguments</key><array><string>%s</string><string>daemon</string></array>
	<key>RunAtLoad</key><true/>
	<key>KeepAlive</key><true/>
	<key>StandardErrorPath</key><string>/Library/Logs/gias.log</string>
	<key>StandardOutPath</key><string>/Library/Logs/gias.log</string>
</dict>
</plist>
`, binPath)
	if err := os.WriteFile(plistPath, []byte(plist), 0o644); err != nil {
		return err
	}
	if out, err := exec.Command("launchctl", "bootstrap", "system", plistPath).CombinedOutput(); err != nil {
		return fmt.Errorf("launchctl: %s", strings.TrimSpace(string(out)))
	}
	return nil
}

func UninstallService() error {
	exec.Command("launchctl", "bootout", "system/com.gias.daemon").Run()
	if t, err := os.Readlink(cliLink); err == nil && t == binPath {
		os.Remove(cliLink)
	}
	os.Remove(binPath)
	return os.Remove(plistPath)
}

func copyFile(src, dst string) error {
	b, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	tmp := dst + ".new"
	if err := os.WriteFile(tmp, b, 0o755); err != nil {
		return err
	}
	return os.Rename(tmp, dst)
}

// ---------------------------------------------------------------- подсказки для сообщений

func AsAdmin(cmd string) string { return "sudo " + cmd }

const (
	UserVar        = "$USER"
	ServiceRestart = "sudo launchctl kickstart -k system/com.gias.daemon"
	ServiceStart   = "sudo launchctl kickstart system/com.gias.daemon"
	ServiceStatus  = "sudo launchctl print system/com.gias.daemon"
	ServiceLog     = "tail -n 50 /Library/Logs/gias.log"
)

// LogFile — журнал пишет launchd (StandardErrorPath в plist).
func LogFile() string { return "" }
