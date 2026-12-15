package gias

import (
	"bytes"
	"os"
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
	Updated     int64     `json:"updated"`
	Pool        string    `json:"pool"`
	PoolAuto    string    `json:"pool_auto"`
	PoolMembers []string  `json:"pool_members"`
	Groups      []Group   `json:"groups"`
	Info        Info      `json:"info"`
	RuSource    string    `json:"ru_source"`
	Problems    []string  `json:"problems"`
	Servers     []*Server `json:"servers"`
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
	servers, prov, info, err := r.gather(st, !opts.NoProbe)
	if err != nil {
		return false, err
	}
	if st.RuSource == "provider" && prov == nil {
		r.Warn("провайдер больше не отдаёт профиль маршрутизации — российские сайты из публичных списков")
	}
	return r.apply(st, servers, prov, info) // «✓ готово» пишет вызывающий: после него ещё может быть перезапуск
}

func (r *run) fetchSubscription(st Settings) (map[string]string, []byte, error) {
	if st.Subscription.URL == "" {
		return nil, nil, Fail{"не задана ссылка на подписку"}
	}
	h := map[string]string{"User-Agent": or(st.Subscription.UserAgent, "v2rayN/7.10.5")}
	if st.Subscription.SendHWID {
		hwid := st.Subscription.HWID
		if hwid == "" || hwid == "auto" {
			hwid = MachineHWID()
		}
		ver, model := platform.DeviceInfo()
		h["X-HWID"], h["X-Device-OS"], h["X-Ver-OS"], h["X-Device-Model"] = hwid, platform.OSName, ver, model
	}
	r.Log("→ скачиваю подписку…")
	hdr, body, err := r.get(st.Subscription.URL, h, 40*time.Second)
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

// gather — скачать подписку, разобрать, проверить выходы. Если скачать не вышло —
// собрать из сохранённой копии прошлой подписки.
func (r *run) gather(st Settings, probe bool) ([]*Server, Obj, Info, error) {
	var info Info
	var fromCache int64
	hdrs, body, err := map[string]string{}, []byte(nil), error(nil)
	if r.offline {
		err = Fail{"режим без сети"}
	} else {
		hdrs, body, err = r.fetchSubscription(st)
	}
	if err != nil {
		if !exists(SubCachePath) {
			return nil, nil, info, err
		}
		fromCache = mtime(SubCachePath)
		r.Warn("подписка не скачалась (%v) — собираю из сохранённой копии от %s", err, fmtTime(fromCache))
		hdrs = map[string]string{}
		body, _ = os.ReadFile(SubCachePath)
		probe = false
	}
	servers, problems := ParseServers(body)
	if len(servers) == 0 {
		hint := ""
		if hdrs["x-hwid-not-supported"] == "true" || hdrs["x-hwid-max-devices-reached"] != "" {
			hint = " Сервер требует идентификатор устройства (HWID) или лимит устройств исчерпан — освободите слот у провайдера."
		}
		return nil, nil, info, Fail{"в подписке нет пригодных серверов." + hint}
	}
	if fromCache == 0 {
		writeFile(SubCachePath, body, 0o600)
	}
	for _, p := range problems {
		r.Warn("пропущен: %s", p)
	}
	servers = r.validateOutbounds(servers)
	var prov Obj
	if fromCache != 0 {
		readJSON(ProviderPath, &prov)
		old, _ := LoadState()
		info = old.Info
		info.FromCache = fromCache
	} else {
		prov = findProviderRouting(hdrs["routing"], string(body), r.Out)
		if prov != nil {
			writeJSON(ProviderPath, prov, 0o644)
		}
		info = Info{Title: decodeHeaderB64(hdrs["profile-title"]), Announce: decodeHeaderB64(hdrs["announce"]),
			Userinfo: parseUserinfo(hdrs["subscription-userinfo"]), Support: hdrs["support-url"]}
	}
	if info.Userinfo == nil {
		info.Userinfo = map[string]int64{}
	}
	title := ""
	if info.Title != "" {
		title = " (" + info.Title + ")"
	}
	r.Log("→ серверов: %d%s", len(servers), title)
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
	if !probed && st.Probe && !r.offline && fromCache == 0 {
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
	return servers, prov, info, nil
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
func (r *run) apply(st Settings, servers []*Server, prov Obj, info Info) (bool, error) {
	secret := ClashSecret()
	r.startTempPool(servers)
	config, groups, problems, err := r.buildConfig(st, servers, prov, secret)
	r.stopTemp()
	if err != nil {
		return false, err
	}
	for _, p := range problems {
		r.Warn("%s", p)
	}
	if info.FromCache != 0 {
		problems = append([]string{"конфиг собран из сохранённой копии подписки от " + fmtTime(info.FromCache) +
			" — подписка не скачалась; обновите, когда появится интернет"}, problems...)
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
	src := st.RuSource
	if prov == nil {
		src = "public"
	}
	if problems == nil {
		problems = []string{}
	}
	state := State{Updated: time.Now().Unix(), Pool: PoolTag, PoolAuto: PoolTag + AutoSuffix, PoolMembers: members,
		Groups: groups, Info: info, RuSource: src, Problems: problems, Servers: servers}
	return changed, writeJSON(StatePath, state, 0o644)
}

func names(ss []*Server) []string {
	out := make([]string, 0, len(ss))
	for _, s := range ss {
		out = append(out, s.Name)
	}
	return out
}
