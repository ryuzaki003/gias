package gias

import (
	"bytes"
	"encoding/json"
	"errors"
	"gias/internal/platform"
	"io/fs"
	"os"
	"regexp"
	"strings"
)

const (
	sagerSite = "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-%s.srs"
	sagerIP   = "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-%s.srs"
	rfSite    = "https://raw.githubusercontent.com/runetfreedom/russia-v2ray-rules-dat/release/sing-box/rule-set-geosite/geosite-%s.srs"
	rfIP      = "https://raw.githubusercontent.com/runetfreedom/russia-v2ray-rules-dat/release/sing-box/rule-set-geoip/geoip-%s.srs"
)

// RuleSet — список сайтов/адресов: имя файла и откуда качать.
type RuleSet struct{ File, URL string }

func sset(name string) RuleSet    { return RuleSet{"pub-geosite-" + name, sprintf(sagerSite, name)} }
func rfipset(name string) RuleSet { return RuleSet{"rf-geoip-" + name, sprintf(rfIP, name)} }

// Service — сервис для пар «сервис → страна».
type Service struct {
	ID, Name string
	Sets     []RuleSet
}

var Catalog = []Service{
	{"youtube", "YouTube", []RuleSet{sset("youtube")}},
	{"openai", "ChatGPT / OpenAI", []RuleSet{sset("openai")}},
	{"anthropic", "Claude / Anthropic", []RuleSet{sset("anthropic")}},
	{"gemini", "Gemini", []RuleSet{sset("google-gemini"), sset("google-deepmind")}},
	{"netflix", "Netflix", []RuleSet{sset("netflix")}},
	{"spotify", "Spotify", []RuleSet{sset("spotify")}},
	{"telegram", "Telegram", []RuleSet{sset("telegram"), rfipset("telegram")}},
	{"discord", "Discord", []RuleSet{sset("discord")}},
	{"twitch", "Twitch", []RuleSet{sset("twitch")}},
	{"instagram", "Instagram", []RuleSet{sset("instagram")}},
	{"facebook", "Facebook", []RuleSet{sset("facebook")}},
	{"twitter", "X / Twitter", []RuleSet{sset("twitter")}},
	{"tiktok", "TikTok", []RuleSet{sset("tiktok")}},
	{"github", "GitHub", []RuleSet{sset("github")}},
	{"steam", "Steam", []RuleSet{sset("steam")}},
}

func service(id string) *Service {
	for i := range Catalog {
		if Catalog[i].ID == id {
			return &Catalog[i]
		}
	}
	return nil
}

var (
	adsSet         = sset("category-ads-all")
	privateSiteSet = sset("private")
	appleMSSets    = []RuleSet{sset("apple"), sset("microsoft")}
	githubSet      = sset("github") // входит в список microsoft, но напрямую из РФ работает плохо
	publicRUDirect = []RuleSet{
		{"rf-geosite-category-ru", sprintf(rfSite, "category-ru")},
		{"rf-geosite-ru-available-only-inside", sprintf(rfSite, "ru-available-only-inside")},
		{"rf-geoip-ru", sprintf(rfIP, "ru")},
	}
	publicRUBlocked = []RuleSet{
		{"rf-geosite-ru-blocked", sprintf(rfSite, "ru-blocked")},
		{"rf-geoip-ru-blocked", sprintf(rfIP, "ru-blocked")},
	}
)

// ---------------------------------------------------------------- настройки

type Target struct {
	// country | name | sub (подписка по ID или OwnSource — свои серверы) | direct (мимо VPN)
	Type  string `json:"type"`
	Value string `json:"value"`
}

// Subscription — подписка у провайдера. ID — постоянный: по нему подписку находят пары
// и сохранённые копии, даже если ссылка или название сменились.
type Subscription struct {
	ID        string `json:"id"`
	URL       string `json:"url"`
	UserAgent string `json:"user_agent"`
	SendHWID  bool   `json:"send_hwid"`
	HWID      string `json:"hwid"`
}

// LegacySubID — ID подписки, перенесённой из настроек с одной подпиской: её сохранённые
// копии лежат под старыми именами файлов.
const LegacySubID = "main"

// OwnSource — источник «свои серверы» (ссылки, добавленные вручную).
const OwnSource = "own"

const defaultUA = "v2rayN/7.10.5"

// NewSubscription — подписка с настройками по умолчанию.
func NewSubscription(url string) Subscription {
	return Subscription{ID: randHex(3), URL: url, UserAgent: defaultUA, SendHWID: true, HWID: "auto"}
}

type Pair struct {
	Services  []string `json:"services"`
	Domains   []string `json:"domains"`
	Processes []string `json:"processes"`
	Target    Target   `json:"target"`
}

type Settings struct {
	Subscriptions []Subscription `json:"subscriptions"`
	// Subscription — одна подписка, как было до нескольких; при чтении переносится в Subscriptions
	Subscription *Subscription `json:"subscription,omitempty"`
	// Servers — свои серверы: ссылки vless://, vmess://, trojan://, ss://, hysteria2:// и др.
	Servers []string `json:"servers"`
	// RuSource — откуда списки российских сайтов (напрямую) и DNS: public — публичные;
	// provider:<ID подписки> — профиль провайдера этой подписки; provider — первой подписки с профилем
	RuSource             string `json:"ru_source"`
	BlockAds             bool   `json:"block_ads"`
	AppleMicrosoftDirect bool   `json:"apple_microsoft_direct"`
	PoolExclude          struct {
		Countries []string `json:"countries"`
		Names     []string `json:"names"`
	} `json:"pool_exclude"`
	Pairs []Pair `json:"pairs"`
	DNS   struct {
		Direct string `json:"direct"`
		Remote string `json:"remote"`
	} `json:"dns"`
	Probe bool `json:"probe"`
	IPv6  bool `json:"ipv6"` // false: DNS отдаёт только IPv4
	// KillSwitch — включать ли kill switch при запуске службы.
	KillSwitch bool `json:"killswitch"`
	// SystemDNS — macOS: пока VPN работает, направлять DNS системы в туннель, к sing-box
	// (иначе запросы программ идут к DNS из настроек сети мимо туннеля). По умолчанию выключено.
	SystemDNS bool `json:"system_dns"`
}

func DefaultSettings() Settings {
	var s Settings
	s.Subscriptions = []Subscription{}
	s.Servers = []string{}
	s.RuSource = "public"
	s.BlockAds = true
	s.AppleMicrosoftDirect = true
	s.PoolExclude.Countries = []string{"RU"}
	s.PoolExclude.Names = []string{}
	s.Pairs = []Pair{}
	s.DNS.Direct = "https://77.88.8.8/dns-query"
	s.DNS.Remote = "https://8.8.8.8/dns-query"
	s.Probe = true
	s.KillSwitch = true
	return s
}

// LoadSettings — настройки поверх значений по умолчанию.
func LoadSettings() (Settings, error) {
	s := DefaultSettings()
	b, err := os.ReadFile(SettingsPath)
	if errors.Is(err, fs.ErrNotExist) {
		return s, failf("нет настроек %s — задайте ссылку на подписку в окне gias или: %s", SettingsPath, platform.AsAdmin("gias setup <ссылка>"))
	}
	if errors.Is(err, fs.ErrPermission) {
		return s, failf("нет доступа к %s — нужны права администратора", SettingsPath)
	}
	if err != nil {
		return s, err
	}
	if err := json.Unmarshal(b, &s); err != nil {
		return s, failf("ошибка в %s: %v", SettingsPath, err)
	}
	s.normalize()
	return s, nil
}

func (s *Settings) normalize() {
	if s.Subscription != nil { // настройки с одной подпиской
		if s.Subscription.URL != "" && !s.hasURL(s.Subscription.URL) {
			legacy := *s.Subscription
			legacy.ID = LegacySubID
			if s.hasID(LegacySubID) {
				legacy.ID = ""
			}
			s.Subscriptions = append(s.Subscriptions, legacy)
		}
		s.Subscription = nil
	}
	if s.Subscriptions == nil {
		s.Subscriptions = []Subscription{}
	}
	if s.Servers == nil {
		s.Servers = []string{}
	}
	ids := map[string]bool{}
	for i := range s.Subscriptions {
		sub := &s.Subscriptions[i]
		if sub.UserAgent == "" {
			sub.UserAgent = defaultUA
		}
		if sub.HWID == "" {
			sub.HWID = "auto"
		}
		for sub.ID == "" || ids[sub.ID] || sub.ID == OwnSource {
			sub.ID = randHex(3)
		}
		ids[sub.ID] = true
	}
	for _, p := range []*[]string{&s.PoolExclude.Countries, &s.PoolExclude.Names} {
		if *p == nil {
			*p = []string{}
		}
	}
	if s.Pairs == nil {
		s.Pairs = []Pair{}
	}
	for i := range s.Pairs {
		for _, p := range []*[]string{&s.Pairs[i].Services, &s.Pairs[i].Domains, &s.Pairs[i].Processes} {
			if *p == nil {
				*p = []string{}
			}
		}
	}
}

func (s *Settings) hasURL(u string) bool {
	for _, x := range s.Subscriptions {
		if x.URL == u {
			return true
		}
	}
	return false
}

func (s *Settings) hasID(id string) bool {
	for _, x := range s.Subscriptions {
		if x.ID == id {
			return true
		}
	}
	return false
}

func SaveSettings(s Settings) error { return writeJSON(SettingsPath, s, 0o600) }

// ---------------------------------------------------------------- проверка настроек из интерфейса

var (
	domainRe = regexp.MustCompile(`^([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)*[a-z0-9_-]{1,63}$`)
	// имя файла программы: на macOS и Windows — часто с пробелами и скобками
	// («Dolphin Anty Helper», «Google Chrome Helper (Renderer)»); без / \ и запятой (разделитель в окне)
	procRe  = regexp.MustCompile(`^[\p{L}\p{N}_.+@()\[\]' -]{1,64}$`)
	ccRe    = regexp.MustCompile(`^[A-Za-z]{2}$`)
	urlRe   = regexp.MustCompile(`^https?://\S+$`)
	dohRe   = regexp.MustCompile(`^https://[^\s/]+(/\S*)?$`)
	hwidRe  = regexp.MustCompile(`^[\w.:-]+$`)
	subIDRe = regexp.MustCompile(`^[a-z0-9]{1,16}$`)
)

func sval(v, name string, maxlen int, re *regexp.Regexp) (string, error) {
	if len(v) > maxlen {
		return "", failf("%s: неверное значение", name)
	}
	for _, c := range v {
		if c < 32 {
			return "", failf("%s: неверное значение", name)
		}
	}
	v = strings.TrimSpace(v)
	if re != nil && !re.MatchString(v) {
		return "", failf("%s: неверный формат", name)
	}
	return v, nil
}

// ValidateSettings — настройки из веб-интерфейса поверх текущих. Возвращает чистую копию.
func ValidateSettings(raw json.RawMessage) (Settings, error) {
	cur, err := LoadSettings()
	if err != nil && exists(SettingsPath) {
		return cur, err
	}
	saved := append([]string(nil), cur.Servers...) // декодер перепишет срез на месте
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(&cur); err != nil {
		return cur, failf("настройки: %v", err)
	}
	s := cur
	s.normalize()
	if len(s.Subscriptions) > 10 {
		return s, failf("подписок — не больше 10")
	}
	urls := map[string]bool{}
	for i := range s.Subscriptions {
		sub := &s.Subscriptions[i]
		n := sprintf("подписка %d", i+1)
		if !subIDRe.MatchString(sub.ID) {
			return s, failf("%s: неверный ID", n)
		}
		if sub.URL, err = sval(sub.URL, n+": ссылка", 2000, urlRe); err != nil {
			return s, err
		}
		if urls[sub.URL] {
			return s, failf("%s: такая ссылка уже добавлена", n)
		}
		urls[sub.URL] = true
		if sub.UserAgent, err = sval(sub.UserAgent, n+": User-Agent", 200, nil); err != nil {
			return s, err
		}
		if sub.HWID, err = sval(sub.HWID, n+": HWID", 100, hwidRe); err != nil {
			return s, err
		}
	}
	if s.Servers, err = validServers(s.Servers, saved); err != nil {
		return s, err
	}
	s.normalize()
	if id, ok := strings.CutPrefix(s.RuSource, "provider:"); ok {
		if !s.hasID(id) {
			s.RuSource = "provider" // подписку удалили — списки первой подписки с профилем
		}
	} else if s.RuSource != "provider" && s.RuSource != "public" {
		return s, failf("источник российских списков: провайдер подписки или публичные")
	}
	if len(s.PoolExclude.Countries) > 100 || len(s.PoolExclude.Names) > 50 {
		return s, failf("исключения: слишком длинный список")
	}
	ccs := map[string]bool{}
	for _, c := range s.PoolExclude.Countries {
		if c, err = sval(c, "код страны", 2, ccRe); err != nil {
			return s, err
		}
		ccs[strings.ToUpper(c)] = true
	}
	s.PoolExclude.Countries = sortedKeys(ccs)
	names := []string{}
	for _, n := range s.PoolExclude.Names {
		if n, err = sval(n, "название", 80, nil); err != nil {
			return s, err
		}
		if n != "" {
			names = append(names, n)
		}
	}
	s.PoolExclude.Names = names
	if s.DNS.Direct, err = sval(s.DNS.Direct, "DNS direct", 300, dohRe); err != nil {
		return s, err
	}
	if s.DNS.Remote, err = sval(s.DNS.Remote, "DNS remote", 300, dohRe); err != nil {
		return s, err
	}
	if len(s.Pairs) > 30 {
		return s, failf("пары: не больше 30")
	}
	for i := range s.Pairs {
		p := &s.Pairs[i]
		n := i + 1
		seen := map[string]bool{}
		svc := []string{}
		for _, x := range p.Services {
			if service(x) == nil {
				return s, failf("пара %d: неизвестный сервис", n)
			}
			if !seen[x] {
				seen[x] = true
				svc = append(svc, x)
			}
		}
		p.Services = svc
		doms := []string{}
		for _, d := range p.Domains {
			d, err := sval(d, sprintf("пара %d: домен", n), 253, nil)
			if err != nil {
				return s, err
			}
			d = strings.TrimLeft(strings.ToLower(d), ".")
			if d == "" {
				continue
			}
			if !domainRe.MatchString(d) {
				return s, failf("пара %d: неверный домен «%s»", n, d)
			}
			doms = append(doms, d)
		}
		p.Domains = doms
		procs := []string{}
		for _, x := range p.Processes {
			x, err := sval(x, sprintf("пара %d: программа", n), 64, nil)
			if err != nil {
				return s, err
			}
			if x == "" {
				continue
			}
			if !procRe.MatchString(x) {
				return s, failf("пара %d: неверное имя программы «%s»", n, x)
			}
			procs = append(procs, x)
		}
		p.Processes = procs
		if len(svc)+len(doms)+len(procs) == 0 {
			return s, failf("пара %d: укажите хотя бы один сервис, домен или программу", n)
		}
		switch p.Target.Type {
		case "country":
			v, err := sval(p.Target.Value, sprintf("пара %d: страна", n), 2, ccRe)
			if err != nil {
				return s, err
			}
			p.Target.Value = strings.ToUpper(v)
		case "sub":
			if p.Target.Value != OwnSource && !s.hasID(p.Target.Value) {
				return s, failf("пара %d: такой подписки больше нет — выберите другую цель", n)
			}
		case "name":
			v, err := sval(p.Target.Value, sprintf("пара %d: сервер", n), 120, nil)
			if err != nil {
				return s, err
			}
			if v == "" {
				return s, failf("пара %d: пустое название сервера", n)
			}
			p.Target.Value = v
		case "direct": // мимо VPN, с настоящим IP: например игры — ради задержки
			p.Target.Value = ""
		default:
			return s, failf("пара %d: цель — страна, подписка, сервер по названию или «напрямую»", n)
		}
	}
	return s, nil
}

// validServers — свои серверы: ссылки по одной в строке и профили AmneziaWG (.conf) целиком;
// пустые строки убираются. Каждая запись должна разбираться — иначе сохранять нечего.
// saved — сохранённые записи: из них возвращаются ключи, скрытые в интерфейсе (<скрыто>).
func validServers(lines, saved []string) ([]string, error) {
	entries, err := restoreEntries(splitEntries(strings.Join(lines, "\n")), saved)
	if err != nil {
		return nil, err
	}
	out := []string{}
	for _, e := range entries {
		if len(e) > 16000 {
			return nil, failf("свой сервер %d: слишком длинная запись", len(out)+1)
		}
		_, ob, err := parseEntry(e)
		if err == nil && !validServer(ob) {
			err = Fail{"нет адреса сервера"}
		}
		if err != nil {
			return nil, failf("свой сервер %d (%s): %v", len(out)+1, entryLabel(e), err)
		}
		out = append(out, e)
	}
	if len(out) > 200 {
		return nil, failf("своих серверов — не больше 200")
	}
	return out, nil
}
