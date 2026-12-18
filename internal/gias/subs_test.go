package gias

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// Тесты пакета пишут настройки, копии подписок и конфиг — только во временной папке:
// пути задаются при запуске по GIAS_PREFIX, поэтому без него тесты перезапускаются с ним.
func TestMain(m *testing.M) {
	if os.Getenv("GIAS_PREFIX") == "" {
		dir, err := os.MkdirTemp("", "gias-test")
		if err != nil {
			panic(err)
		}
		cmd := exec.Command(os.Args[0], os.Args[1:]...)
		cmd.Env = append(os.Environ(), "GIAS_PREFIX="+dir)
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		err = cmd.Run()
		os.RemoveAll(dir)
		if ee, ok := err.(*exec.ExitError); ok {
			os.Exit(ee.ExitCode())
		}
		if err != nil {
			panic(err)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func vless(host, name string) string {
	return "vless://11111111-2222-3333-4444-555555555555@" + host + ":443?security=tls&sni=example.com&type=tcp#" + name
}

// pb — поле protobuf с байтами (для поддельного geosite.dat)
func pb(num int, b []byte) []byte {
	out := []byte{byte(num<<3 | 2)}
	n := len(b)
	for n >= 0x80 {
		out = append(out, byte(n)|0x80)
		n >>= 7
	}
	return append(append(out, byte(n)), b...)
}

func geositeDat(cats map[string][]string) []byte {
	var out []byte
	for name, domains := range cats {
		entry := pb(1, []byte(name))
		for _, d := range domains {
			// Domain{type: 2 (суффикс), value}
			entry = append(entry, pb(2, append([]byte{1 << 3, 2}, pb(2, []byte(d))...))...)
		}
		out = append(out, pb(1, entry)...)
	}
	return out
}

func mustWrite(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestLegacySettingsMigrate(t *testing.T) {
	var s Settings
	json.Unmarshal([]byte(`{"subscription":{"url":"https://a.example/s","user_agent":"UA","send_hwid":false,"hwid":"x"}}`), &s)
	s.normalize()
	if s.Subscription != nil || len(s.Subscriptions) != 1 {
		t.Fatalf("старая подписка не перенесена: %+v", s)
	}
	got := s.Subscriptions[0]
	if got.ID != LegacySubID || got.URL != "https://a.example/s" || got.UserAgent != "UA" || got.SendHWID || got.HWID != "x" {
		t.Fatalf("перенос: %+v", got)
	}
	// старые копии этой подписки — под прежними именами
	if subCachePath(LegacySubID) != SubCachePath || providerPath(LegacySubID) != ProviderPath {
		t.Fatal("пути копий перенесённой подписки сменились")
	}
	b, _ := json.Marshal(s)
	if strings.Contains(string(b), `"subscription":`) {
		t.Fatalf("старое поле осталось в сохранённых настройках: %s", b)
	}
}

func TestValidServers(t *testing.T) {
	got, err := validServers([]string{vless("1.2.3.4", "A") + "\n\n  " + vless("1.2.3.5", "B") + "  ", ""}, nil)
	if err != nil || len(got) != 2 {
		t.Fatalf("две ссылки в одном поле: %v %v", got, err)
	}
	if _, err := validServers([]string{"vless://мусор"}, nil); err == nil {
		t.Fatal("неразборчивая ссылка принята")
	}
}

func TestUniqueTags(t *testing.T) {
	a, _ := ParseServers([]byte(vless("1.1.1.1", "Germany")))
	b, _ := ParseServers([]byte(vless("2.2.2.2", "Germany") + "\n" + vless("3.3.3.3", PoolTag)))
	all := append(a, b...)
	uniqueTags(all)
	var names []string
	for _, s := range all {
		names = append(names, s.Name)
		if s.Outbound["tag"] != s.Name {
			t.Fatalf("тег %v ≠ имя %s", s.Outbound["tag"], s.Name)
		}
	}
	if !slices.Contains(names, "Germany") || !slices.Contains(names, "Germany (2)") || slices.Contains(names, PoolTag) {
		t.Fatalf("имена: %v", names)
	}
}

// Две подписки (у первой — профиль провайдера со списками «напрямую» и «через VPN»),
// свой сервер, пара «→ вторая подписка». Без сети: из сохранённых копий.
func TestMultipleSubscriptionsOffline(t *testing.T) {
	st := DefaultSettings()
	st.Probe = false
	st.RuSource = "provider"
	st.Subscriptions = []Subscription{NewSubscription("https://sub-a.example/s"), NewSubscription("https://sub-b.example/s")}
	st.Subscriptions[0].ID, st.Subscriptions[1].ID = "aaa", "bbb"
	st.Servers = []string{vless("9.9.9.9", "Мой сервер")}
	st.Pairs = []Pair{{Services: []string{}, Domains: []string{"example.org"}, Processes: []string{},
		Target: Target{Type: "sub", Value: "bbb"}},
		{Services: []string{}, Domains: []string{}, Processes: []string{"dota2"}, Target: Target{Type: "direct"}}}
	st.PoolExclude.Countries = []string{}
	if err := SaveSettings(st); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, subCachePath("aaa"), []byte(vless("1.1.1.1", "🇩🇪 Germany")+"\n"+vless("1.1.1.2", "🇳🇱 Netherlands")))
	mustWrite(t, subCachePath("bbb"), []byte(vless("2.2.2.1", "🇩🇪 Germany")))
	prov := Obj{"Geositeurl": "http://127.0.0.1:9/geosite.dat", "DirectSites": []any{"geosite:category-ru", "geosite:private"},
		"ProxySites": []any{"geosite:youtube"}, "DomesticDNSDomain": "https://77.88.8.8/dns-query"}
	b, _ := json.Marshal(prov)
	mustWrite(t, providerPath("aaa"), b)
	mustWrite(t, filepath.Join(RulesDir, "provider-aaa-geosite.dat"),
		geositeDat(map[string][]string{"CATEGORY-RU": {"ya.ru"}, "YOUTUBE": {"youtube.com"}}))
	// копия удалённой раньше подписки — должна исчезнуть
	mustWrite(t, subCachePath("old"), []byte("x"))

	var log []string
	if _, err := Update(Out{Line: func(l string) { log = append(log, l) }}, UpdateOpts{Offline: true}); err != nil {
		t.Fatalf("%v\n%s", err, strings.Join(log, "\n"))
	}
	stt, ok := LoadState()
	if !ok {
		t.Fatal("нет state.json")
	}

	// серверы: у каждого источник, одинаковые имена различены
	src := map[string]string{}
	for _, s := range stt.Servers {
		src[s.Name] = s.Source
	}
	want := map[string]string{"🇩🇪 Germany": "aaa", "🇳🇱 Netherlands": "aaa", "🇩🇪 Germany (2)": "bbb", "Мой сервер": OwnSource}
	for n, s := range want {
		if src[n] != s {
			t.Errorf("сервер %q: источник %q, ждали %q (все: %v)", n, src[n], s, src)
		}
	}
	if len(stt.PoolMembers) != 4 {
		t.Errorf("в общем пуле %d серверов, ждали все 4: %v", len(stt.PoolMembers), stt.PoolMembers)
	}

	// подписки: названия, профиль провайдера — у первой
	if len(stt.Subs) != 2 || stt.Subs[0].Label != "sub-a.example" || stt.Subs[1].Label != "sub-b.example" {
		t.Fatalf("подписки: %+v", stt.Subs)
	}
	if stt.Subs[0].Provider == nil || !slices.Contains(stt.Subs[0].Provider.Proxy, "geosite:youtube") || stt.Subs[1].Provider != nil {
		t.Fatalf("профили провайдеров: %+v / %+v", stt.Subs[0].Provider, stt.Subs[1].Provider)
	}

	// конфиг: группы подписок, их члены и правила
	var cfg Obj
	if !readJSON(ConfigPath, &cfg) {
		t.Fatal("нет конфига")
	}
	members := map[string][]string{}
	for _, x := range da(cfg["outbounds"]) {
		ob := dm(x)
		if ds(ob["type"]) == "urltest" {
			for _, m := range da(ob["outbounds"]) {
				members[ds(ob["tag"])] = append(members[ds(ob["tag"])], ds(m))
			}
		}
	}
	ga, gb := stt.Subs[0].Group, stt.Subs[1].Group
	if got, ok := members[ga+AutoSuffix]; ok { // на подписку aaa не ведёт ни одна пара
		t.Errorf("лишняя группа %s: %v", ga, got)
	}
	if got := members[gb+AutoSuffix]; !slices.Equal(got, []string{"🇩🇪 Germany (2)"}) {
		t.Errorf("группа %s: %v", gb, got)
	}
	route := dm(cfg["route"])
	var youtubeVia, pairVia, gameVia string
	var direct []string
	for _, x := range da(route["rules"]) {
		rule := dm(x)
		sets := []string{}
		for _, s := range da(rule["rule_set"]) {
			sets = append(sets, ds(s))
		}
		if slices.Contains(sets, "prov-aaa-geosite-youtube") {
			youtubeVia = ds(rule["outbound"])
		}
		if slices.Contains(sets, "prov-aaa-geosite-category-ru") && ds(rule["outbound"]) == "direct" {
			direct = sets
		}
		if slices.Contains(da(rule["domain_suffix"]), any("example.org")) {
			pairVia = ds(rule["outbound"])
		}
		if slices.Contains(da(rule["process_name"]), any("dota2")) {
			gameVia = ds(rule["outbound"])
		}
	}
	if gameVia != "direct" {
		t.Errorf("пара «dota2 → напрямую» идёт через %q", gameVia)
	}
	gameDNS := ""
	for _, x := range da(dm(cfg["dns"])["rules"]) {
		if rule := dm(x); slices.Contains(da(rule["process_name"]), any("dota2")) {
			gameDNS = ds(rule["server"])
		}
	}
	if gameDNS != "dns-direct" {
		t.Errorf("DNS пары «напрямую» — %q, ждали dns-direct", gameDNS)
	}
	if youtubeVia != "" {
		t.Errorf("список провайдера «через VPN» в правилах (через %q) — они не используются", youtubeVia)
	}
	if direct == nil {
		t.Error("список «напрямую» подписки aaa не попал в правило direct")
	}
	if pairVia != gb {
		t.Errorf("пара → подписка bbb идёт через %q, ждали %q", pairVia, gb)
	}
	if exists(subCachePath("old")) {
		t.Error("копия удалённой подписки не убрана")
	}
	if !exists(subCachePath("aaa")) || !exists(providerPath("aaa")) {
		t.Error("убраны копии действующей подписки")
	}
}

// Настройки в том виде, в каком их присылает страница.
func TestValidateSettingsFromPage(t *testing.T) {
	os.Remove(SettingsPath)
	sub := `{"id":"a1b2c3","url":"https://x.example/s","user_agent":"UA","send_hwid":true,"hwid":"auto"}`
	srv, _ := json.Marshal(vless("1.2.3.4", "Мой"))
	pair := func(target string) string {
		return `[{"services":[],"domains":["a.com"],"processes":[],"target":` + target + `}]`
	}
	ok := `{"subscriptions":[` + sub + `],"servers":[` + string(srv) + `],"pairs":` + pair(`{"type":"sub","value":"own"}`) + `}`
	s, err := ValidateSettings(json.RawMessage(ok))
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Subscriptions) != 1 || s.Subscriptions[0].ID != "a1b2c3" || len(s.Servers) != 1 {
		t.Fatalf("%+v", s)
	}
	// «напрямую» — значение цели не нужно, присланное отбрасывается
	direct := `{"subscriptions":[` + sub + `],"pairs":[{"services":[],"domains":[],"processes":["dota2.exe"],"target":{"type":"direct","value":"x"}}]}`
	if s, err := ValidateSettings(json.RawMessage(direct)); err != nil || s.Pairs[0].Target != (Target{Type: "direct"}) {
		t.Fatalf("пара «напрямую»: %v %+v", err, s.Pairs)
	}
	bad := map[string]string{
		"одна ссылка дважды":        `{"subscriptions":[` + sub + `,` + strings.Replace(sub, "a1b2c3", "d4e5f6", 1) + `]}`,
		"пара → удалённая подписка": `{"subscriptions":[` + sub + `],"pairs":` + pair(`{"type":"sub","value":"zzz"}`) + `}`,
		"не ссылка":                 `{"subscriptions":[{"id":"a1","url":"x"}]}`,
		"плохой свой сервер":        `{"servers":["vless://мусор"]}`,
	}
	for name, raw := range bad {
		if _, err := ValidateSettings(json.RawMessage(raw)); err == nil {
			t.Errorf("%s: принято", name)
		}
	}
	// старый вид (одна подписка) тоже понимается
	s, err = ValidateSettings(json.RawMessage(`{"subscription":{"url":"https://old.example/s"}}`))
	if err != nil || len(s.Subscriptions) != 1 || s.Subscriptions[0].URL != "https://old.example/s" {
		t.Fatalf("старый вид: %+v %v", s.Subscriptions, err)
	}
}

// Профили у обеих подписок, выбрана вторая: списки «напрямую» и DNS — только из неё.
func TestRuSourceChoosesSubscription(t *testing.T) {
	st := DefaultSettings()
	st.Probe = false
	st.RuSource = "provider:yyy"
	st.Subscriptions = []Subscription{NewSubscription("https://x.example/s"), NewSubscription("https://y.example/s")}
	st.Subscriptions[0].ID, st.Subscriptions[1].ID = "xxx", "yyy"
	st.PoolExclude.Countries = []string{}
	if err := SaveSettings(st); err != nil {
		t.Fatal(err)
	}
	for i, id := range []string{"xxx", "yyy"} {
		mustWrite(t, subCachePath(id), []byte(vless(sprintf("1.1.1.%d", i+1), "🇩🇪 S"+id)))
		prov := Obj{"Geositeurl": "http://127.0.0.1:9/g.dat", "DirectSites": []any{"geosite:ru-" + id},
			"DomesticDNSDomain": sprintf("https://203.0.113.%d/dns-query", i+10)}
		b, _ := json.Marshal(prov)
		mustWrite(t, providerPath(id), b)
		mustWrite(t, filepath.Join(RulesDir, "provider-"+id+"-geosite.dat"), geositeDat(map[string][]string{"RU-" + strings.ToUpper(id): {id + ".ru"}}))
	}
	if _, err := Update(Out{}, UpdateOpts{Offline: true}); err != nil {
		t.Fatal(err)
	}
	cfg, _ := os.ReadFile(ConfigPath)
	if !strings.Contains(string(cfg), "prov-yyy-geosite-ru-yyy") || strings.Contains(string(cfg), "prov-xxx-geosite-ru-xxx") {
		t.Errorf("списки «напрямую» не только из выбранной подписки: %s", regexp.MustCompile(`prov-[a-z0-9-]+`).FindAllString(string(cfg), -1))
	}
	if !strings.Contains(string(cfg), "203.0.113.11") || strings.Contains(string(cfg), "203.0.113.10") {
		t.Error("DNS не из выбранной подписки")
	}
	stt, _ := LoadState()
	if stt.RuSource != "provider:yyy" || stt.RuLabel != "y.example" {
		t.Errorf("состояние: %q %q", stt.RuSource, stt.RuLabel)
	}
}
