package gias

import (
	"bytes"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"gias/internal/core"
	"gias/internal/platform"
	"gias/web"
)

// EnsureWebToken — ключ доступа к API службы (создаётся при первом запуске).
func EnsureWebToken() (string, error) {
	b, _ := os.ReadFile(WebTokenPath)
	t := string(bytes.TrimSpace(b))
	if len(t) >= 32 {
		return t, nil
	}
	t = randToken(32)
	return t, writeFile(WebTokenPath, []byte(t+"\n"), 0o600)
}

var static = map[string][2]string{
	"/":           {"index.html", "text/html; charset=utf-8"},
	"/index.html": {"index.html", "text/html; charset=utf-8"},
	"/gias.svg":   {"gias.svg", "image/svg+xml"},
	"/title.ttf":  {"title.ttf", "font/ttf"},
	"/bg.jpg":     {"bg.jpg", "image/jpeg"},
}

const csp = "default-src 'none'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; " +
	"img-src 'self' data:; font-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; " +
	"frame-ancestors 'none'"

type webServer struct {
	d        *Daemon
	mu       sync.Mutex
	sessions map[string]time.Time // сессия → срок
	nonces   map[string]time.Time // одноразовый код из ярлыка → срок
	hosts    map[string]bool
}

func (d *Daemon) serveWeb() error {
	ws := &webServer{d: d, sessions: map[string]time.Time{}, nonces: map[string]time.Time{},
		hosts: map[string]bool{fmt.Sprintf("127.0.0.1:%d", WebPort): true, fmt.Sprintf("localhost:%d", WebPort): true}}
	addr := fmt.Sprintf("127.0.0.1:%d", WebPort)
	log.Printf("gias %s: http://%s/ (sing-box %s)", Version, addr, core.Version())
	srv := &http.Server{Addr: addr, Handler: ws, ReadHeaderTimeout: 10 * time.Second}
	return srv.ListenAndServe()
}

func send(w http.ResponseWriter, code int, body any, ctype string) {
	var b []byte
	if raw, ok := body.([]byte); ok {
		b = raw
	} else {
		b = bytes.TrimSpace(marshal(body))
		ctype = "application/json; charset=utf-8"
	}
	h := w.Header()
	h.Set("Content-Type", ctype)
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Content-Security-Policy", csp)
	w.WriteHeader(code)
	w.Write(b)
}

func sendErr(w http.ResponseWriter, code int, msg string) {
	send(w, code, map[string]string{"error": msg}, "")
}

func (ws *webServer) authed(r *http.Request) bool {
	h := r.Header.Get("Authorization")
	if !strings.HasPrefix(h, "Bearer ") {
		return false
	}
	t := strings.TrimSpace(h[7:])
	if subtle.ConstantTimeCompare([]byte(t), []byte(ws.d.token)) == 1 {
		return true
	}
	ws.mu.Lock()
	defer ws.mu.Unlock()
	exp, ok := ws.sessions[t]
	return ok && time.Now().Before(exp)
}

func (ws *webServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !ws.hosts[r.Host] { // защита от DNS rebinding: только наши имена
		sendErr(w, 403, "forbidden host")
		return
	}
	defer func() {
		if e := recover(); e != nil {
			sendErr(w, 500, fmt.Sprint(e))
		}
	}()
	path := r.URL.Path
	switch r.Method {
	case "GET":
		if f, ok := static[path]; ok {
			b, err := web.Files.ReadFile(f[0])
			if err != nil {
				sendErr(w, 404, "нет файла интерфейса")
				return
			}
			send(w, 200, b, f[1])
			return
		}
		if !strings.HasPrefix(path, "/api/") {
			sendErr(w, 404, "not found")
			return
		}
		if !ws.authed(r) {
			sendErr(w, 401, "нужна авторизация")
			return
		}
		res, err := ws.apiGet(path, r)
		ws.reply(w, res, err)
	case "POST":
		if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
			sendErr(w, 400, "нужен JSON")
			return
		}
		raw, err := io.ReadAll(io.LimitReader(r.Body, 256*1024+1))
		if err != nil || len(raw) > 256*1024 {
			sendErr(w, 400, "слишком большой запрос")
			return
		}
		var data map[string]json.RawMessage
		if len(bytes.TrimSpace(raw)) == 0 {
			raw = []byte("{}")
		}
		if json.Unmarshal(raw, &data) != nil {
			sendErr(w, 400, "неверный JSON")
			return
		}
		if path == "/api/session" { // обмен одноразового кода на сессию
			var n string
			json.Unmarshal(data["nonce"], &n)
			ws.mu.Lock()
			exp, ok := ws.nonces[n]
			delete(ws.nonces, n)
			ws.mu.Unlock()
			if !ok || time.Now().After(exp) {
				sendErr(w, 401, "код устарел — откройте gias заново")
				return
			}
			sess := randToken(32)
			ws.mu.Lock()
			ws.sessions[sess] = time.Now().Add(12 * time.Hour)
			ws.mu.Unlock()
			send(w, 200, map[string]string{"session": sess}, "")
			return
		}
		if !ws.authed(r) {
			sendErr(w, 401, "нужна авторизация")
			return
		}
		if path == "/api/nonce" {
			n := randToken(24)
			ws.mu.Lock()
			for k, v := range ws.nonces {
				if time.Now().After(v) {
					delete(ws.nonces, k)
				}
			}
			ws.nonces[n] = time.Now().Add(60 * time.Second)
			ws.mu.Unlock()
			send(w, 200, map[string]string{"nonce": n}, "")
			return
		}
		res, err := ws.apiPost(path, data)
		ws.reply(w, res, err)
	default:
		sendErr(w, 405, "method not allowed")
	}
}

func (ws *webServer) reply(w http.ResponseWriter, res any, err error) {
	var f Fail
	switch {
	case err == nil:
		send(w, 200, res, "")
	case errors.As(err, &f):
		sendErr(w, 400, f.Msg)
	default:
		sendErr(w, 500, err.Error())
	}
}

func unit(active bool) map[string]string {
	if active {
		return map[string]string{"active": "active", "enabled": "enabled"}
	}
	return map[string]string{"active": "inactive", "enabled": "enabled"}
}

// ---------------------------------------------------------------- GET

func (ws *webServer) apiGet(path string, r *http.Request) (any, error) {
	d := ws.d
	st, hasState := LoadState()
	switch path {
	case "/api/status":
		st0, _ := LoadSettings()
		var proxies map[string]proxyInfo
		apiOK := false
		var traffic any
		if hasState && d.core.Running() {
			if p, err := d.clash.proxies(); err == nil {
				proxies, apiOK = p, true
				if c, err := d.clash.conns(); err == nil {
					traffic = map[string]int64{"up": c.UploadTotal, "down": c.DownloadTotal, "conns": int64(len(c.Connections))}
				}
			}
		}
		problems := []string{}
		if a := readAlert(); a != nil {
			problems = append(problems, a.Text+" — см. «Нет сети?»")
		}
		problems = append(problems, st.Problems...)
		groups := []LiveGroup{}
		if hasState {
			groups = groupsLive(st, proxies)
			for i, g := range groups {
				if g.Mode != nil && *g.Mode == "manual" && g.Current != nil {
					groups[i].Bad = d.health.badReason(*g.Current, time.Now())
				}
			}
		}
		var updated any
		if st.Updated != 0 {
			updated = st.Updated
		}
		return map[string]any{
			"now": time.Now().Unix(),
			"services": map[string]any{"sing-box": unit(d.core.Running()), "killswitch": unit(d.ks.Active()),
				"timer": unit(true), "tun": platform.TunExists(TunName)},
			"subscribed": subscribed(), "configured": exists(ConfigPath),
			"api": apiOK, "next_update": d.nextTime().Unix(), "updated": updated, "info": st.Info, "subs": st.Subs,
			"ru_source": st.RuSource, "ru_label": st.RuLabel, "problems": problems, "groups": groups, "traffic": traffic,
			"down": d.downGroups(), "job": d.jobs.View().Brief(), "vpn_off": VPNOff(),
			"events": d.eventList(),
			// macOS: DNS системы через туннель — включён ли в настройках и стоит ли подмена сейчас
			"system_dns": map[string]any{"supported": platform.SystemDNSSupported, "on": st0.SystemDNS,
				"active": platform.SystemDNSActive()},
			// локальный прокси для программ, которым нужен прокси явно (SOCKS5 и HTTP, без пароля)
			"proxy":   map[string]any{"host": LocalProxyHost, "port": LocalProxyPort},
			"version": map[string]string{"gias": Version, "sing_box": core.Version()},
		}, nil

	case "/api/servers":
		proxies, _ := d.clash.proxies()
		memb := map[string][]string{}
		for _, g := range allGroups(st) {
			for _, m := range g.Members {
				memb[m] = append(memb[m], g.Tag)
			}
		}
		quar := d.core.Quarantined()
		srcLabel := map[string]string{OwnSource: "свой сервер"}
		for _, ss := range st.Subs {
			srcLabel[ss.ID] = "из " + ss.Label
		}
		out := []map[string]any{}
		for _, s := range st.Servers {
			row := map[string]any{}
			json.Unmarshal(marshal(s), &row)
			fe, ee := "", ""
			if s.Flag != "" {
				fe = ccToFlag(s.Flag)
			}
			if s.Exit != "" {
				ee = ccToFlag(s.Exit)
			}
			gs := memb[s.Name]
			if gs == nil {
				gs = []string{}
			}
			row["flag_emoji"], row["exit_emoji"], row["delay"], row["groups"], row["type"] =
				fe, ee, lastDelay(proxies, s.Name), gs, proxies[s.Name].Type
			row["source_label"] = srcLabel[s.Source]
			// серверы из state.json прошлых версий — без протокола до ближайшего обновления
			if t := proxies[s.Name].Type; s.Proto == "" && t != "" && t != "Unknown" {
				row["proto"] = t
			}
			if why := d.health.badReason(s.Name, time.Now()); why != "" {
				row["bad"] = why
			}
			if until, in := quar[s.Name]; in {
				row["quarantine"] = map[string]any{"until": until.Unix(), "reason": d.health.reason(s.Name)}
			}
			out = append(out, row)
		}
		return map[string]any{"servers": out}, nil

	case "/api/conns":
		var f []string
		for _, x := range strings.Fields(r.URL.Query().Get("q")) {
			f = append(f, strings.ToLower(x))
		}
		rows, tot, err := d.clash.collectConns(f)
		if err != nil {
			return nil, Fail{"API sing-box недоступен"}
		}
		total := len(rows)
		if len(rows) > 500 {
			rows = rows[:500]
		}
		return map[string]any{"conns": rows, "total": total, "traffic": tot}, nil

	case "/api/settings":
		cur, err := LoadSettings()
		if err != nil {
			cur = DefaultSettings()
		}
		cat := []map[string]string{}
		for _, s := range Catalog {
			cat = append(cat, map[string]string{"id": s.ID, "name": s.Name})
		}
		subs := st.Subs
		if subs == nil {
			subs = []*SubState{}
		}
		cur.Servers = RedactServers(cur.Servers) // ключи AmneziaWG в окно не отдаются
		return map[string]any{"settings": cur, "catalog": cat, "targets": webTargets(st),
			"provider": anyProvider(subs) || exists(ProviderPath), "subs": subs, "own_label": ownLabel,
			"hwid_auto": MachineHWID()}, nil

	case "/api/job":
		return map[string]any{"job": d.jobs.View()}, nil

	case "/api/events": // события сторожа — лёгкий запрос, уведомления опрашивают его часто
		return map[string]any{"events": d.eventList()}, nil

	case "/api/recovery":
		return d.recoveryInfo(), nil
	}
	return nil, Fail{"нет такого запроса"}
}

func webTargets(st *State) map[string]any {
	counts := map[string]int{}
	special, all := []string{}, []string{}
	pool := []map[string]any{} // для настроек пула: страна и причины, по которым сервер не подходит сам
	for _, s := range st.Servers {
		auto := []string{}
		if s.Country == "" && s.Source != OwnSource {
			auto = append(auto, "unknown")
		}
		if s.Warp {
			auto = append(auto, "warp")
		}
		if s.Flag != "" && s.Exit != "" && s.Flag != s.Exit {
			auto = append(auto, "mismatch")
		}
		pool = append(pool, map[string]any{"name": s.Name, "cc": s.Country, "auto": auto})
		if s.Country != "" {
			counts[s.Country]++
		}
		if !s.InPool {
			special = append(special, s.Name)
		}
		all = append(all, s.Name)
	}
	ccs := sortedKeys(counts)
	// по числу серверов, затем по коду
	for i := 1; i < len(ccs); i++ {
		for j := i; j > 0 && (counts[ccs[j]] > counts[ccs[j-1]]); j-- {
			ccs[j], ccs[j-1] = ccs[j-1], ccs[j]
		}
	}
	countries := []map[string]any{}
	for _, c := range ccs {
		countries = append(countries, map[string]any{"cc": c, "flag": ccToFlag(c), "count": counts[c]})
	}
	sources := []map[string]any{}
	count := map[string]int{}
	for _, s := range st.Servers {
		count[s.Source]++
	}
	for _, ss := range st.Subs {
		sources = append(sources, map[string]any{"id": ss.ID, "label": ss.Group, "count": count[ss.ID]})
	}
	if count[OwnSource] > 0 {
		sources = append(sources, map[string]any{"id": OwnSource, "label": ownLabel, "count": count[OwnSource]})
	}
	return map[string]any{"countries": countries, "special": special, "servers": all, "pool": pool, "sources": sources}
}

// ---------------------------------------------------------------- POST

func str(raw json.RawMessage) string {
	var s string
	json.Unmarshal(raw, &s)
	return s
}

func (ws *webServer) apiPost(path string, data map[string]json.RawMessage) (any, error) {
	d := ws.d
	switch path {
	case "/api/action":
		switch a := str(data["action"]); a {
		case "update", "update_full":
			title := "Обновление"
			if a == "update_full" {
				title = "Полное обновление с проверкой стран"
			}
			j, err := d.startUpdate(title, UpdateOpts{NoProbe: a == "update"})
			if err != nil {
				return nil, err
			}
			return map[string]any{"job": j.Brief()}, nil
		case "update_offline":
			j, err := d.startUpdate("Сборка конфига из сохранённых копий", UpdateOpts{NoProbe: true, Offline: true})
			if err != nil {
				return nil, err
			}
			return map[string]any{"job": j.Brief()}, nil
		case "restart":
			if err := d.restart(); err != nil {
				return nil, failf("sing-box не запустился: %v", err)
			}
			return map[string]any{"ok": true}, nil
		case "killswitch_on", "killswitch_off":
			if err := d.setKillSwitch(a == "killswitch_on"); err != nil {
				return nil, err
			}
			return map[string]any{"ok": true}, nil
		case "system_dns_on", "system_dns_off":
			if err := d.setSystemDNS(a == "system_dns_on"); err != nil {
				return nil, err
			}
			return map[string]any{"ok": true}, nil
		case "vpn_on", "vpn_off":
			var err error
			if a == "vpn_on" {
				err = d.vpnOn()
			} else {
				err = d.vpnOff()
			}
			if err != nil {
				return nil, err
			}
			return map[string]any{"ok": true}, nil
		case "wifi_login":
			m, err := d.wifiLogin()
			return map[string]any{"message": m}, err
		case "protect":
			m, err := d.protect()
			return map[string]any{"message": m}, err
		case "retest":
			st, _ := LoadState()
			if !d.core.Running() {
				return nil, Fail{"sing-box не работает"}
			}
			alive := map[string]int{}
			for k, v := range d.clash.retestGroups(st) {
				alive[k] = v[0]
			}
			return map[string]any{"alive": alive}, nil
		case "rollback":
			return nil, Fail{"откат не нужен: sing-box встроен в gias, его версию не меняют обновления системы"}
		}
		return nil, Fail{"неизвестное действие"}

	case "/api/release": // снять карантин с сервера сейчас
		name := str(data["server"])
		if _, in := d.core.Quarantined()[name]; !in {
			return nil, Fail{"сервер не в карантине"}
		}
		d.core.Release(name)
		log.Printf("gias: карантин «%s» снят вручную", name)
		return map[string]any{"ok": true}, nil

	case "/api/select":
		st, _ := LoadState()
		group, target := str(data["group"]), str(data["server"])
		var g *GroupView
		for _, x := range allGroups(st) {
			if x.Tag == group {
				x := x
				g = &x
			}
		}
		if g == nil || g.Auto == nil {
			return nil, Fail{"нет такой группы"}
		}
		if target == "auto" {
			target = *g.Auto
		} else {
			found := false
			for _, m := range g.Members {
				found = found || m == target
			}
			if !found {
				return nil, Fail{"сервер не входит в группу"}
			}
		}
		if err := d.clash.call("PUT", "/proxies/"+q(g.Tag), map[string]string{"name": target}, 8*time.Second, nil); err != nil {
			return nil, err
		}
		d.health.clearBad()
		return map[string]any{"ok": true}, nil

	case "/api/settings":
		raw := data["settings"]
		if len(raw) == 0 || raw[0] != '{' {
			return nil, Fail{"настройки должны быть объектом"}
		}
		old, _ := LoadSettings()
		s, err := ValidateSettings(raw)
		if err != nil {
			return nil, err
		}
		if err := SaveSettings(s); err != nil {
			return nil, err
		}
		apply := true
		if v, ok := data["apply"]; ok {
			json.Unmarshal(v, &apply)
		}
		var job any
		if apply {
			// новые подписки и свои серверы проверяются и при быстром обновлении (их нет в кеше стран)
			j, err := d.startUpdate("Применение настроек", UpdateOpts{NoProbe: sameSources(old, s)})
			if err != nil {
				return nil, err
			}
			job = j.Brief()
		}
		return map[string]any{"ok": true, "job": job}, nil
	}
	return nil, Fail{"нет такого запроса"}
}

// subscribed — есть ли подписка или свои серверы (иначе окно предлагает ввести ссылку).
func subscribed() bool {
	st, err := LoadSettings()
	return err == nil && (len(st.Subscriptions) > 0 || len(st.Servers) > 0)
}

// sameSources — подписки и свои серверы не менялись.
func sameSources(a, b Settings) bool {
	if len(a.Subscriptions) != len(b.Subscriptions) || len(a.Servers) != len(b.Servers) {
		return false
	}
	for i := range a.Subscriptions {
		if a.Subscriptions[i] != b.Subscriptions[i] {
			return false
		}
	}
	for i := range a.Servers {
		if a.Servers[i] != b.Servers[i] {
			return false
		}
	}
	return true
}
