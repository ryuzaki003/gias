package gias

import (
	"bytes"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"gias/internal/core"
	"gias/internal/platform"
)

func platformUseMark() bool { return platform.UseMark }
func platformMark() int     { return platform.Mark }

// Info — сведения о подписке.
type Info struct {
	Title     string           `json:"title"`
	Announce  string           `json:"announce"`
	Userinfo  map[string]int64 `json:"userinfo"`
	Support   string           `json:"support"`
	FromCache int64            `json:"from_cache,omitempty"` // собран из сохранённой копии
}

// State — состояние после обновления (state.json, читается без прав; секретов нет).
type State struct {
	Updated     int64       `json:"updated"`
	Pool        string      `json:"pool"`
	PoolAuto    string      `json:"pool_auto"`
	PoolMembers []string    `json:"pool_members"`
	Groups      []Group     `json:"groups"`
	Info        Info        `json:"info"` // первой подписки (как было при одной подписке)
	Subs        []*SubState `json:"subs"`
	RuSource    string      `json:"ru_source"` // public | provider:<ID> — откуда списки на деле
	RuLabel     string      `json:"ru_label"`  // название подписки, чьи списки
	Problems    []string    `json:"problems"`
	Servers     []*Server   `json:"servers"`
}

func LoadState() (*State, bool) {
	var st State
	if !readJSON(StatePath, &st) {
		return &State{}, false
	}
	return &st, true
}

var secretPath = StateDir + "/clash.secret"

// ClashSecret — ключ API sing-box (только для службы).
func ClashSecret() string {
	b, err := os.ReadFile(secretPath)
	if err == nil && len(bytes.TrimSpace(b)) >= 16 {
		return string(bytes.TrimSpace(b))
	}
	s := randHex(16)
	writeFile(secretPath, []byte(s+"\n"), 0o600)
	return s
}

// UpdateOpts — параметры обновления.
type UpdateOpts struct {
	NoProbe bool     // не проверять страны выхода
	Offline bool     // ничего не качать: только сохранённые копии
	Recheck []string // проверить страну этих серверов заново, даже если она есть в кеше
}

var updateMu sync.Mutex

// Update — скачать подписку и списки, собрать и записать конфиг. changed — конфиг изменился.
func Update(o Out, opts UpdateOpts) (changed bool, err error) {
	if !updateMu.TryLock() {
		return false, Fail{"обновление уже выполняется — дождитесь его окончания"}
	}
	defer updateMu.Unlock()
	r := &run{Out: o, offline: opts.Offline, recheck: map[string]bool{}}
	for _, n := range opts.Recheck {
		r.recheck[n] = true
	}
	defer r.stopTemp()
	if opts.Offline {
		r.Log("→ режим без сети: собираю из сохранённых копий подписки и списков")
	}
	st, err := LoadSettings()
	if err != nil {
		return false, err
	}
	servers, subs, err := r.gather(st, !opts.NoProbe)
	if err != nil {
		return false, err
	}
	if strings.HasPrefix(st.RuSource, "provider") && ruProvider(st, subs) == nil {
		r.Warn("выбранная подписка не отдаёт профиль маршрутизации — российские сайты из публичных списков")
	}
	return r.apply(st, servers, subs) // «✓ готово» пишет вызывающий: после него ещё может быть перезапуск
}

func (r *run) fetchSubscription(sub Subscription, label string) (map[string]string, []byte, error) {
	h := map[string]string{"User-Agent": or(sub.UserAgent, defaultUA)}
	if sub.SendHWID {
		hwid := sub.HWID
		if hwid == "" || hwid == "auto" {
			hwid = MachineHWID()
		}
		ver, model := platform.DeviceInfo()
		h["X-HWID"], h["X-Device-OS"], h["X-Ver-OS"], h["X-Device-Model"] = hwid, platform.OSName, ver, model
	}
	r.Log("→ скачиваю подписку %s…", label)
	hdr, body, err := r.get(sub.URL, h, 40*time.Second)
	if err != nil {
		return nil, nil, err
	}
	out := map[string]string{}
	for k, v := range hdr {
		if len(v) > 0 {
			out[strings.ToLower(k)] = v[0]
		}
	}
	return out, body, nil
}

// SubState — подписка после обновления: что о ней известно (для интерфейса).
type SubState struct {
	ID       string     `json:"id"`
	Label    string     `json:"label"` // название от провайдера или адрес сайта подписки
	Group    string     `json:"group"` // группа её серверов (цель пар и списков «через VPN»)
	Info     Info       `json:"info"`
	Servers  int        `json:"servers"`
	Error    string     `json:"error,omitempty"` // не скачалась и копии нет
	Provider *ProvLists `json:"provider"`        // профиль маршрутизации провайдера; nil — не отдаёт
	prov     Obj
}

// ProvLists — списки из профиля провайдера (категории вида geosite:category-ru).
type ProvLists struct {
	Direct []string `json:"direct"` // напрямую
	Proxy  []string `json:"proxy"`  // через VPN — через серверы этой подписки
}

func provLists(prov Obj) *ProvLists {
	if prov == nil {
		return nil
	}
	l := &ProvLists{Direct: []string{}, Proxy: []string{}}
	for _, k := range []string{"DirectSites", "DirectIp"} {
		for _, x := range da(prov[k]) {
			l.Direct = append(l.Direct, ds(x))
		}
	}
	for _, k := range []string{"ProxySites", "ProxyIp"} {
		for _, x := range da(prov[k]) {
			l.Proxy = append(l.Proxy, ds(x))
		}
	}
	return l
}

// subGroupLabel — название группы серверов подписки и своих серверов.
func subGroupLabel(label string) string { return "📡 " + label }

const ownLabel = "📌 Свои серверы"

// gather — скачать подписки, разобрать их и свои серверы, проверить выходы. Если подписка
// не скачалась — собрать её из сохранённой копии; если и копии нет — обойтись без неё.
func (r *run) gather(st Settings, probe bool) ([]*Server, []*SubState, error) {
	var servers []*Server
	var subs []*SubState
	var hints []string
	anyLive := false
	for i, sub := range st.Subscriptions {
		ss := &SubState{ID: sub.ID, Label: hostOf(sub.URL)}
		subs = append(subs, ss)
		cachePath := subCachePath(sub.ID)
		var fromCache int64
		hdrs, body, err := map[string]string{}, []byte(nil), error(nil)
		if r.offline {
			err = Fail{"режим без сети"}
		} else {
			hdrs, body, err = r.fetchSubscription(sub, sprintf("%d из %d (%s)", i+1, len(st.Subscriptions), ss.Label))
		}
		if err != nil {
			if !exists(cachePath) {
				r.Warn("подписка %s: %v", ss.Label, err)
				ss.Error = err.Error()
				continue
			}
			fromCache = mtime(cachePath)
			r.Warn("подписка %s не скачалась (%v) — собираю из сохранённой копии от %s", ss.Label, err, fmtTime(fromCache))
			hdrs = map[string]string{}
			body, _ = os.ReadFile(cachePath)
		}
		got, problems := ParseServers(body)
		if len(got) == 0 {
			if hdrs["x-hwid-not-supported"] == "true" || hdrs["x-hwid-max-devices-reached"] != "" {
				hints = append(hints, " Подписка "+ss.Label+" требует идентификатор устройства (HWID) или лимит устройств исчерпан — освободите слот у провайдера.")
			}
			r.Warn("подписка %s: нет пригодных серверов", ss.Label)
			ss.Error = "нет пригодных серверов"
			continue
		}
		if fromCache == 0 {
			writeFile(cachePath, body, 0o600)
			anyLive = true
		}
		for _, p := range problems {
			r.Warn("пропущен (%s): %s", ss.Label, p)
		}
		if fromCache != 0 {
			readJSON(providerPath(sub.ID), &ss.prov)
			ss.Info = oldSubInfo(sub.ID)
			ss.Info.FromCache = fromCache
		} else {
			ss.prov = findProviderRouting(hdrs["routing"], string(body), r.Out)
			if ss.prov != nil {
				writeJSON(providerPath(sub.ID), ss.prov, 0o644)
			} else {
				os.Remove(providerPath(sub.ID))
			}
			ss.Info = Info{Title: decodeHeaderB64(hdrs["profile-title"]), Announce: decodeHeaderB64(hdrs["announce"]),
				Userinfo: parseUserinfo(hdrs["subscription-userinfo"]), Support: hdrs["support-url"]}
		}
		if ss.Info.Userinfo == nil {
			ss.Info.Userinfo = map[string]int64{}
		}
		if t := strings.TrimSpace(ss.Info.Title); t != "" {
			ss.Label = t
		}
		ss.Provider = provLists(ss.prov)
		for _, sv := range got {
			sv.Source = sub.ID
		}
		ss.Servers = len(got)
		servers = append(servers, got...)
		r.Log("  %s: серверов %d", ss.Label, len(got))
	}
	// одинаковые названия подписок различить
	seenLabel := map[string]int{}
	for _, ss := range subs {
		seenLabel[ss.Label]++
		if n := seenLabel[ss.Label]; n > 1 {
			ss.Label = sprintf("%s #%d", ss.Label, n)
		}
		ss.Group = subGroupLabel(ss.Label)
	}

	// свои серверы
	if len(st.Servers) > 0 {
		own, problems := ParseServers([]byte(strings.Join(st.Servers, "\n")))
		for _, p := range problems {
			r.Warn("свой сервер пропущен: %s", p)
		}
		for _, sv := range own {
			sv.Source = OwnSource
		}
		servers = append(servers, own...)
		r.Log("  свои серверы: %d", len(own))
	}
	if len(servers) == 0 {
		if len(st.Subscriptions) == 0 {
			return nil, nil, Fail{"нет ни подписки, ни своих серверов — добавьте их в настройках"}
		}
		return nil, nil, Fail{"ни в одной подписке нет пригодных серверов." + strings.Join(hints, "")}
	}
	uniqueTags(servers)
	servers = r.validateOutbounds(servers)
	r.Log("→ серверов всего: %d", len(servers))

	probe = probe && anyLive
	pr := map[string]probeResult{}
	probed := false
	if probe && st.Probe {
		r.Log("→ проверяю реальные страны выхода (до минуты)…")
		if res, err := probeExits(servers); err != nil {
			r.Warn("%v", err)
		} else {
			pr, probed = res, true
			r.Log("  ответили: %d из %d", len(pr), len(servers))
		}
	}
	// быстрое обновление: проверить только серверы, которых нет в кеше (новые у провайдера),
	// чтобы и у них была настоящая страна, а не только флаг из названия
	if !probed && st.Probe && !r.offline {
		cache := map[string]probeResult{}
		readJSON(ProbeCachePath, &cache)
		var fresh []*Server
		for _, s := range servers {
			if _, ok := cache[s.Key]; !ok || r.recheck[s.Name] {
				fresh = append(fresh, s)
			}
		}
		if len(fresh) > 0 {
			switch {
			case len(r.recheck) > 0 && len(fresh) == len(r.recheck):
				r.Log("→ перепроверяю страну выхода: %s", strings.Join(names(fresh), ", "))
			case len(fresh) == len(servers):
				r.Log("→ страны серверов ещё не проверялись — проверяю все (до минуты)…")
			default:
				r.Log("→ серверов без проверенной страны: %d — проверяю их…", len(fresh))
			}
			if res, err := probeExits(fresh); err != nil {
				r.Warn("%v", err)
			} else {
				pr = res
				r.Log("  ответили: %d из %d", len(pr), len(fresh))
			}
		}
	}
	classify(servers, st, pr, probed)
	return servers, subs, nil
}

// uniqueTags — серверы разных источников могут называться одинаково: теги sing-box уникальны.
func uniqueTags(servers []*Server) {
	seen := map[string]bool{PoolTag: true, "direct": true, "block": true}
	for _, s := range servers {
		tag := s.Name
		for n := 2; seen[tag]; n++ {
			tag = sprintf("%s (%d)", s.Name, n)
		}
		seen[tag] = true
		s.Name = tag
		s.Outbound["tag"] = tag
	}
}

func hostOf(raw string) string {
	if u, err := url.Parse(raw); err == nil && u.Hostname() != "" {
		return u.Hostname()
	}
	return "подписка"
}

// oldSubInfo — сведения о подписке из прошлого обновления (когда она собрана из копии).
func oldSubInfo(id string) Info {
	old, _ := LoadState()
	for _, ss := range old.Subs {
		if ss.ID == id {
			return ss.Info
		}
	}
	if id == LegacySubID {
		return old.Info
	}
	return Info{}
}

// validateOutbounds отбрасывает серверы, которые не принимает sing-box.
func (r *run) validateOutbounds(servers []*Server) []*Server {
	all := []any{}
	for _, s := range servers {
		all = append(all, s.Outbound)
	}
	if core.Check(marshal(Obj{"outbounds": all})) == nil {
		return servers
	}
	var good []*Server
	for _, s := range servers {
		if err := core.Check(marshal(Obj{"outbounds": []any{s.Outbound}})); err != nil {
			r.Warn("отклонён sing-box: %s: %v", s.Name, err)
		} else {
			good = append(good, s)
		}
	}
	return good
}

// apply — собрать конфиг, проверить и записать вместе с состоянием.
// ruProvider — подписка, чьи списки российских сайтов и DNS используются (nil — публичные).
func ruProvider(st Settings, subs []*SubState) *SubState {
	id, one := strings.CutPrefix(st.RuSource, "provider:")
	if !one && st.RuSource != "provider" {
		return nil
	}
	for _, ss := range subs {
		if ss.Provider != nil && (!one || ss.ID == id) {
			return ss
		}
	}
	return nil
}

// anyProvider — отдаёт ли хоть одна подписка профиль провайдера. По Provider, а не prov:
// так работает и для подписок, прочитанных из state.json (prov туда не пишется).
func anyProvider(subs []*SubState) bool {
	for _, ss := range subs {
		if ss.Provider != nil {
			return true
		}
	}
	return false
}

func (r *run) apply(st Settings, servers []*Server, subs []*SubState) (bool, error) {
	secret := ClashSecret()
	r.startTempPool(servers)
	config, groups, problems, err := r.buildConfig(st, servers, subs, secret)
	r.stopTemp()
	if err != nil {
		return false, err
	}
	for _, p := range problems {
		r.Warn("%s", p)
	}
	for i := len(subs) - 1; i >= 0; i-- {
		ss := subs[i]
		switch {
		case ss.Error != "":
			problems = append([]string{"подписка " + ss.Label + " не скачалась и сохранённой копии нет: " + ss.Error}, problems...)
		case ss.Info.FromCache != 0:
			problems = append([]string{"подписка " + ss.Label + " собрана из сохранённой копии от " + fmtTime(ss.Info.FromCache) +
				" — не скачалась; обновите, когда появится интернет"}, problems...)
		}
	}
	data := marshal(config)
	if err := core.Check(data); err != nil {
		return false, failf("собранный конфиг не прошёл проверку sing-box, оставляю старый: %v", err)
	}
	old, _ := os.ReadFile(ConfigPath)
	changed := !bytes.Equal(old, data)
	if changed {
		if err := writeFile(ConfigPath, data, 0o600); err != nil {
			return false, err
		}
	} else {
		r.Log("→ конфиг не изменился")
	}
	var members []string
	for _, s := range servers {
		if s.InPool {
			members = append(members, s.Name)
		}
	}
	src, srcLabel := "public", ""
	if p := ruProvider(st, subs); p != nil {
		src, srcLabel = "provider:"+p.ID, p.Label
	}
	var info Info
	if len(subs) > 0 {
		info = subs[0].Info
	}
	if subs == nil {
		subs = []*SubState{}
	}
	cleanSubFiles(st)
	if problems == nil {
		problems = []string{}
	}
	state := State{Updated: time.Now().Unix(), Pool: PoolTag, PoolAuto: PoolTag + AutoSuffix, PoolMembers: members,
		Groups: groups, Info: info, Subs: subs, RuSource: src, RuLabel: srcLabel, Problems: problems, Servers: servers}
	return changed, writeJSON(StatePath, state, 0o644)
}

func names(ss []*Server) []string {
	out := make([]string, 0, len(ss))
	for _, s := range ss {
		out = append(out, s.Name)
	}
	return out
}

// cleanSubFiles — убрать сохранённые копии и профили удалённых подписок.
func cleanSubFiles(st Settings) {
	keep := map[string]bool{}
	for _, sub := range st.Subscriptions {
		keep[filepath.Clean(subCachePath(sub.ID))], keep[filepath.Clean(providerPath(sub.ID))] = true, true
	}
	for _, pat := range []string{"subscription*.raw", "provider-routing*.json"} {
		files, _ := filepath.Glob(filepath.Join(StateDir, pat))
		for _, f := range files {
			if !keep[filepath.Clean(f)] {
				os.Remove(f)
			}
		}
	}
}
