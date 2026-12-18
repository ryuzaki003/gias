// Package gias — подписка → конфиг sing-box, служба, веб-интерфейс.
package gias

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gias/internal/platform"
)

// Version — версия gias (подставляется при сборке).
var Version = "dev"

var (
	EtcDir, StateDir = platform.Dirs()
	RulesDir         = StateDir + "/rules"
	SettingsPath     = EtcDir + "/settings.json"
	WebTokenPath     = EtcDir + "/web-token"
	StatePath        = StateDir + "/state.json" // читается без прав: watch, status
	ProbeCachePath   = StateDir + "/probe-cache.json"
	SubCachePath     = StateDir + "/subscription.raw"      // копия подписки LegacySubID
	ProviderPath     = StateDir + "/provider-routing.json" // профиль провайдера LegacySubID
	ConfigPath       = StateDir + "/sing-box.json"         // конфиг встроенного sing-box (секрет clash API)
	AlertPath        = StateDir + "/alert.json"
	DelaysPath       = StateDir + "/delays.json" // последние замеры серверов: после запуска сразу лучший сервер
	// VPNOffPath — метка «VPN выключен пользователем»: служба работает, но туннель и kill switch
	// не поднимает, в том числе после перезагрузки. Отдельный файл, а не поле настроек,
	// чтобы сохранение настроек из открытой раньше страницы его не сбросило.
	VPNOffPath = StateDir + "/vpn-off"
)

// VPNOff — выключен ли VPN пользователем.
func VPNOff() bool { return exists(VPNOffPath) }

const (
	HWIDSalt    = "gias:" // не менять: от неё зависит HWID устройства в подписке
	TestURL     = "https://www.gstatic.com/generate_204"
	TraceURL    = "https://www.cloudflare.com/cdn-cgi/trace"
	PoolTag     = "🌍 Все"
	AutoSuffix  = " · авто"
	UpdateEvery = 6 * time.Hour
)

// Адреса встроенного sing-box. В песочнице (GIAS_PREFIX) — соседние порты и без туннеля,
// чтобы проверять рядом с работающей системой.
var (
	ClashAddr      = "127.0.0.1:9090"
	LocalProxyPort = 12080 // локальный прокси sing-box (SOCKS5 и HTTP): всё через общий пул
	Sandbox        = platform.Prefix != ""
)

// LocalProxyHost — локальный прокси слушает только этот компьютер.
const LocalProxyHost = "127.0.0.1"

func init() {
	if Sandbox {
		ClashAddr, LocalProxyPort = "127.0.0.1:19090", 22080
	}
}

// WebPort — порт службы на 127.0.0.1 (для тестов: GIAS_WEB_PORT).
var WebPort = 7777

// TunName — интерфейс туннеля (на каждой системе свои правила имён).
const TunName = platform.TunName

// SystemDNSAddr — где sing-box принимает DNS для «DNS через VPN» (macOS), порт 53.
// Не адрес в туннеле: системный резолвер macOS привязывает запросы к основному
// интерфейсу (en0), и запрос к адресу в туннеле уходил на роутер, без ответа.
// Запрос к 127.0.0.1 доставляется внутри компьютера при любой привязке.
const (
	SystemDNSAddr = "127.0.0.1"
	dnsInTag      = "gias-dns-in"
)

// Fail — ошибка, понятная пользователю.
type Fail struct{ Msg string }

func (f Fail) Error() string { return f.Msg }

func failf(format string, a ...any) error { return Fail{fmt.Sprintf(format, a...)} }

// Out — куда пишет операция (терминал, журнал операции в веб-интерфейсе).
type Out struct {
	Line func(string)
}

func (o Out) Log(format string, a ...any) {
	if o.Line != nil {
		o.Line(fmt.Sprintf(format, a...))
	}
}

func (o Out) Warn(format string, a ...any) { o.Log("⚠️  "+format, a...) }

// ---------------------------------------------------------------- файлы

func readJSON(path string, v any) bool {
	b, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	return json.Unmarshal(b, v) == nil
}

// writeFile — атомарно: временный файл и переименование.
func writeFile(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	if _, err = f.Write(data); err == nil {
		err = f.Chmod(mode)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		os.Remove(tmp)
	}
	return err
}

func marshal(v any) []byte {
	var sb strings.Builder
	enc := json.NewEncoder(&sb)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	enc.Encode(v)
	return []byte(sb.String())
}

func writeJSON(path string, v any, mode os.FileMode) error {
	return writeFile(path, marshal(v), mode)
}

func exists(path string) bool { _, err := os.Stat(path); return err == nil }

func mtime(path string) int64 {
	st, err := os.Stat(path)
	if err != nil {
		return 0
	}
	return st.ModTime().Unix()
}

func randHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func randToken(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func fmtTime(unix int64) string { return time.Unix(unix, 0).Format("02.01 15:04") }

// ---------------------------------------------------------------- страны

// flagToCC: 🇩🇪 → DE
func flagToCC(text string) string {
	r := []rune(text)
	for i := 0; i+1 < len(r); i++ {
		if isRI(r[i]) && isRI(r[i+1]) {
			return string([]rune{r[i] - 0x1F1E6 + 'A', r[i+1] - 0x1F1E6 + 'A'})
		}
	}
	return ""
}

func isRI(c rune) bool { return c >= 0x1F1E6 && c <= 0x1F1FF }

func ccToFlag(cc string) string {
	if len(cc) != 2 {
		return "🏳"
	}
	cc = strings.ToUpper(cc)
	if cc[0] < 'A' || cc[0] > 'Z' || cc[1] < 'A' || cc[1] > 'Z' {
		return "🏳"
	}
	return string([]rune{0x1F1E6 + rune(cc[0]-'A'), 0x1F1E6 + rune(cc[1]-'A')})
}

// Названия стран для серверов без флага (запасной вариант). Порядок важен: первое совпадение.
var countryWords = [][2]string{
	{"netherlands", "NL"}, {"нидерланд", "NL"}, {"germany", "DE"}, {"герман", "DE"}, {"poland", "PL"},
	{"польш", "PL"}, {"finland", "FI"}, {"финлянд", "FI"}, {"france", "FR"}, {"франц", "FR"},
	{"united states", "US"}, {"usa", "US"}, {"сша", "US"}, {"united kingdom", "GB"}, {"britain", "GB"},
	{"англ", "GB"}, {"великобрит", "GB"}, {"sweden", "SE"}, {"швец", "SE"}, {"turkey", "TR"},
	{"турц", "TR"}, {"japan", "JP"}, {"япон", "JP"}, {"tokio", "JP"}, {"tokyo", "JP"},
	{"singapore", "SG"}, {"сингапур", "SG"}, {"canada", "CA"}, {"канад", "CA"}, {"austria", "AT"},
	{"австри", "AT"}, {"spain", "ES"}, {"испан", "ES"}, {"switzerland", "CH"}, {"швейцар", "CH"},
	{"latvia", "LV"}, {"латви", "LV"}, {"estonia", "EE"}, {"эстон", "EE"}, {"kazakhstan", "KZ"},
	{"казахстан", "KZ"}, {"russia", "RU"}, {"росси", "RU"}, {"italy", "IT"}, {"milan", "IT"},
	{"итали", "IT"}, {"hong kong", "HK"}, {"гонконг", "HK"}, {"india", "IN"}, {"инди", "IN"},
	{"brazil", "BR"}, {"бразил", "BR"}, {"romania", "RO"}, {"румын", "RO"}, {"czech", "CZ"},
	{"чехи", "CZ"}, {"australia", "AU"}, {"австрал", "AU"},
}

func nameCountry(name string) string {
	if cc := flagToCC(name); cc != "" {
		return cc
	}
	low := strings.ToLower(name)
	for _, w := range countryWords {
		if strings.Contains(low, w[0]) {
			return w[1]
		}
	}
	return ""
}

// MachineHWID — идентификатор устройства для подписки: sha256("gias:" + machine-id), 16 знаков.
func MachineHWID() string {
	h := sha256.Sum256(append([]byte(HWIDSalt), platform.MachineID()...))
	return hex.EncodeToString(h[:])[:16]
}

// subFile — имя файла подписки id: у перенесённой из старых настроек (LegacySubID) — прежнее,
// чтобы её сохранённые копии продолжали работать.
func subFile(id, base, ext string) string {
	if id == LegacySubID {
		return base + ext
	}
	return base + "-" + id + ext
}

func subCachePath(id string) string { return StateDir + "/" + subFile(id, "subscription", ".raw") }
func providerPath(id string) string { return StateDir + "/" + subFile(id, "provider-routing", ".json") }
