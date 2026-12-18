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
	"sync"
	"syscall"
	"time"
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

// KillSwitchRefresh — правила зависят от сети (DNS-серверы системы): служба
// обновляет их, пока kill switch включён (смена Wi-Fi — другие DNS-серверы).
const KillSwitchRefresh = true

// pfRules — правила kill switch. DNS-запросы macOS (mDNSResponder) идут не в туннель,
// а напрямую через Wi-Fi или провод к DNS-серверам из настроек сети — даже когда VPN
// работает. Если их заблокировать, не открывается ни один сайт, поэтому DNS к этим
// серверам пропускается (только порт 53), любой другой DNS мимо туннеля — нет.
//
// «user root» — сознательно: pf не различает программы, только пользователя и группу сокета,
// а служба gias (соединения с VPN-серверами и «напрямую») работает от root. Цена: наружу мимо
// туннеля выпускается всё от root — системные службы macOS и команды через sudo. Пока туннель
// есть, они идут по маршруту в него; утекают, только если туннель упал или сокет привязан к
// интерфейсу. Вариант строже — служба с основной группой _gias (GroupName в plist) и правило
// «group _gias» — отложен: нужна проверка на настоящем Mac. Описано в README («Известное»).
func pfRules(tun string, resolvers []string) string {
	dns := ""
	if len(resolvers) > 0 {
		list := strings.Join(resolvers, ", ")
		dns = fmt.Sprintf("pass out quick proto tcp from any to { %s } port 53 flags any\npass out quick proto udp from any to { %s } port 53\n", list, list)
	}
	// flags any: у pass по умолчанию flags S/SA — только первый пакет соединения (SYN).
	// sing-box сам принимает соединения из туннеля, его ответы (SYN-ACK) уходят обратно
	// в туннель, и с S/SA они блокировались — ни одно соединение не устанавливалось.
	return fmt.Sprintf(`lan4 = "{ 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 224.0.0.0/4, 255.255.255.255 }"
lan6 = "{ fe80::/10, ff00::/8, fc00::/7 }"
pass out quick on lo0 all flags any
pass out quick on %s all flags any
pass out quick proto tcp from any to any user root flags any
pass out quick proto udp from any to any user root
%sblock return out quick proto { tcp, udp } from any to any port 53
pass out quick inet from any to $lan4 flags any
pass out quick inet6 from any to $lan6 flags any
pass out quick proto udp from any port 68 to any port 67
pass out quick inet6 proto udp from any port 546 to any port 547
block return out quick all
`, tun, dns)
}

// systemResolvers — DNS-серверы из настроек сети macOS.
func systemResolvers() []string {
	out, _ := exec.Command("scutil", "--dns").Output()
	return parseResolvers(string(out))
}

var (
	pfMu     sync.Mutex
	pfLoaded string // последние загруженные правила: не перезагружать те же
)

var tokenPath = Prefix + base + "/state/pf.token"
var tokenRe = regexp.MustCompile(`Token : (\d+)`)

func (k pfKillSwitch) Enable(tun string) error {
	rules := pfRules(tun, systemResolvers())
	pfMu.Lock()
	defer pfMu.Unlock()
	if rules != pfLoaded || !k.Active() {
		cmd := exec.Command("pfctl", "-a", pfAnchor, "-f", "-")
		cmd.Stdin = strings.NewReader(rules)
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("pfctl: %s", strings.TrimSpace(string(out)))
		}
		pfLoaded = rules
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
	pfMu.Lock()
	defer pfMu.Unlock()
	pfLoaded = ""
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
	unloadService()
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
	// «Bootstrap failed: 5: Input/output error» — launchd ещё не забыл прежнюю службу:
	// подождать и повторить
	var out []byte
	var err error
	for i := 0; i < 10; i++ {
		if out, err = exec.Command("launchctl", "bootstrap", "system", plistPath).CombinedOutput(); err == nil {
			return nil
		}
		time.Sleep(time.Second)
	}
	return fmt.Errorf("launchctl: %s", strings.TrimSpace(string(out)))
}

// unloadService выгружает службу и ждёт, пока launchd её действительно забудет: bootout
// возвращается сразу, а служба ещё останавливается (снимает kill switch) — bootstrap
// в это время падает с ошибкой 5.
func unloadService() {
	exec.Command("launchctl", "bootout", "system/com.gias.daemon").Run()
	for i := 0; i < 50; i++ {
		if exec.Command("launchctl", "print", "system/com.gias.daemon").Run() != nil {
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func UninstallService() error {
	unloadService()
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
