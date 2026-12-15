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
	Type  string `json:"type"` // country | name
	Value string `json:"value"`
}

type Pair struct {
	Services  []string `json:"services"`
	Domains   []string `json:"domains"`
	Processes []string `json:"processes"`
	Target    Target   `json:"target"`
}

type Settings struct {
	Subscription struct {
		URL       string `json:"url"`
		UserAgent string `json:"user_agent"`
		SendHWID  bool   `json:"send_hwid"`
		HWID      string `json:"hwid"`
	} `json:"subscription"`
	RuSource             string `json:"ru_source"` // provider | public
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
}

func DefaultSettings() Settings {
	var s Settings
	s.Subscription.UserAgent = "v2rayN/7.10.5"
	s.Subscription.SendHWID = true
	s.Subscription.HWID = "auto"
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
	if s.Subscription.UserAgent == "" {
		s.Subscription.UserAgent = "v2rayN/7.10.5"
	}
	if s.Subscription.HWID == "" {
		s.Subscription.HWID = "auto"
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

func SaveSettings(s Settings) error { return writeJSON(SettingsPath, s, 0o600) }

// ---------------------------------------------------------------- проверка настроек из интерфейса

var (
	domainRe = regexp.MustCompile(`^([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)*[a-z0-9_-]{1,63}$`)
	procRe   = regexp.MustCompile(`^[\w.+@-]{1,64}$`)
	ccRe     = regexp.MustCompile(`^[A-Za-z]{2}$`)
	urlRe    = regexp.MustCompile(`^https?://\S+$`)
	dohRe    = regexp.MustCompile(`^https://[^\s/]+(/\S*)?$`)
	hwidRe   = regexp.MustCompile(`^[\w.:-]+$`)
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
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(&cur); err != nil {
		return cur, failf("настройки: %v", err)
	}
	s := cur
	s.normalize()
	if s.Subscription.URL, err = sval(s.Subscription.URL, "ссылка на подписку", 2000, urlRe); err != nil {
		return s, err
	}
	if s.Subscription.UserAgent, err = sval(s.Subscription.UserAgent, "User-Agent", 200, nil); err != nil {
		return s, err
	}
	if s.Subscription.HWID, err = sval(s.Subscription.HWID, "HWID", 100, hwidRe); err != nil {
		return s, err
	}
	s.normalize()
	if s.RuSource != "provider" && s.RuSource != "public" {
		return s, failf("источник российских списков: provider или public")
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
		case "name":
			v, err := sval(p.Target.Value, sprintf("пара %d: сервер", n), 120, nil)
			if err != nil {
				return s, err
			}
			if v == "" {
				return s, failf("пара %d: пустое название сервера", n)
			}
			p.Target.Value = v
		default:
			return s, failf("пара %d: цель — страна или сервер по названию", n)
		}
	}
	return s, nil
}
