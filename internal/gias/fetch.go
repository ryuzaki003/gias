package gias

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"gias/internal/core"
	"gias/internal/platform"
)

func sprintf(f string, a ...any) string { return fmt.Sprintf(f, a...) }

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// run — одна операция обновления: куда писать, можно ли качать, через что.
type run struct {
	Out
	offline bool
	recheck map[string]bool // серверы, страну которых проверить заново (по имени)
	temp    *core.Temp      // временный VPN, если основной sing-box не работает
}

func localProxyUp() bool {
	c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", LocalProxyPort), 500*time.Millisecond)
	if err != nil {
		return false
	}
	c.Close()
	return true
}

// directDialer — соединения самого gias: с меткой, которую пропускает kill switch.
func directDialer() *net.Dialer {
	return &net.Dialer{Timeout: 15 * time.Second, Control: platform.MarkControl, Resolver: platform.Resolver}
}

func httpGet(client *http.Client, rawURL string, headers map[string]string) (http.Header, []byte, error) {
	req, err := http.NewRequest("GET", rawURL, nil)
	if err != nil {
		return nil, nil, err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return resp.Header, nil, fmt.Errorf("сервер ответил %s", resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	return resp.Header, body, err
}

// get — скачать: сначала через VPN (основной sing-box или временный), потом напрямую.
func (r *run) get(rawURL string, headers map[string]string, timeout time.Duration) (http.Header, []byte, error) {
	if r.offline {
		return nil, nil, Fail{"режим без сети"}
	}
	short := rawURL
	if u, err := url.Parse(rawURL); err == nil {
		short = u.Host + u.Path
	}
	try := func(tr *http.Transport) (http.Header, []byte, error) {
		h, b, err := httpGet(&http.Client{Transport: tr, Timeout: timeout}, rawURL, headers)
		tr.CloseIdleConnections()
		return h, b, err
	}
	var vpnErr error
	switch {
	case localProxyUp():
		px, _ := url.Parse(fmt.Sprintf("socks5://127.0.0.1:%d", LocalProxyPort))
		h, b, err := try(&http.Transport{Proxy: http.ProxyURL(px), DialContext: (&net.Dialer{}).DialContext})
		if err == nil {
			return h, b, nil
		}
		vpnErr = err
	case r.temp != nil:
		if dial, ok := r.temp.Dialer("pool"); ok {
			h, b, err := try(&http.Transport{DialContext: dial})
			if err == nil {
				return h, b, nil
			}
			vpnErr = err
		}
	}
	if vpnErr != nil {
		r.Warn("через VPN не скачалось (%s: %v), пробую напрямую", short, vpnErr)
	}
	h, b, err := try(&http.Transport{Proxy: nil, DialContext: directDialer().DialContext})
	if err != nil {
		return nil, nil, failf("не удалось скачать %s: %v", short, err)
	}
	return h, b, nil
}

// ---------------------------------------------------------------- временный sing-box

// egress — как временный sing-box выходит наружу: мимо туннеля и с меткой gias.
// Без прав администратора (тесты) — обычным путём системы.
func egress(route Obj) Obj {
	if platform.IsAdmin() {
		route["auto_detect_interface"] = true
		if platform.UseMark {
			route["default_mark"] = platform.Mark
		}
	}
	return route
}

func tempDNS() Obj {
	return Obj{"servers": []any{Obj{"type": "https", "tag": "d", "server": "77.88.8.8"}}}
}

// startTempPool — если основной sing-box не работает (первая установка, сбой), поднимает
// временный VPN через общий пул, чтобы списки качались через VPN, а не напрямую.
func (r *run) startTempPool(servers []*Server) {
	if r.offline || localProxyUp() {
		return
	}
	var pool []*Server
	for _, s := range servers {
		if s.InPool && (s.Alive == nil || *s.Alive) {
			pool = append(pool, s)
		}
	}
	if len(pool) == 0 {
		for _, s := range servers {
			if s.InPool {
				pool = append(pool, s)
			}
		}
	}
	if len(pool) == 0 {
		return
	}
	names := []any{}
	obs := []any{}
	for _, s := range pool {
		names = append(names, s.Name)
		obs = append(obs, s.Outbound)
	}
	cfg := Obj{
		"log":       Obj{"level": "error"},
		"dns":       tempDNS(),
		"outbounds": append([]any{Obj{"type": "urltest", "tag": "pool", "outbounds": names, "url": TestURL}}, obs...),
		"route":     egress(Obj{"default_domain_resolver": "d", "final": "pool"}),
	}
	t, err := core.StartTemp(marshal(cfg))
	if err != nil {
		r.Warn("временный VPN не запустился (%v); качаю напрямую", err)
		return
	}
	r.temp = t
	r.Log("→ sing-box не запущен: списки качаю через временное VPN-подключение")
	time.Sleep(6 * time.Second) // urltest успевает выбрать живой сервер
}

func (r *run) stopTemp() {
	if r.temp != nil {
		r.temp.Close()
		r.temp = nil
	}
}

// ---------------------------------------------------------------- проверка реального выхода

type probeResult struct {
	Exit string `json:"exit"`
	Warp bool   `json:"warp"`
	IP   string `json:"ip,omitempty"`
	TS   int64  `json:"ts,omitempty"`
}

// traceExit — один запрос cloudflare trace через dial: страна выхода и WARP.
func traceExit(dial core.DialFunc) (probeResult, bool) {
	tr := &http.Transport{DialContext: dial}
	defer tr.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", TraceURL, nil)
	resp, err := (&http.Client{Transport: tr}).Do(req)
	if err != nil {
		return probeResult{}, false
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	resp.Body.Close()
	kv := map[string]string{}
	for _, l := range strings.Split(string(body), "\n") {
		if k, v, ok := strings.Cut(l, "="); ok {
			kv[k] = strings.TrimSpace(v)
		}
	}
	if kv["loc"] == "" {
		return probeResult{}, false
	}
	return probeResult{Exit: strings.ToUpper(kv["loc"]), Warp: kv["warp"] != "" && kv["warp"] != "off", IP: kv["ip"]}, true
}

// probeExits — через каждый сервер запрашивает cloudflare trace: настоящая страна выхода и WARP.
func probeExits(servers []*Server) (map[string]probeResult, error) {
	out := map[string]probeResult{}
	if len(servers) == 0 {
		return out, nil
	}
	obs := []any{}
	for _, s := range servers {
		obs = append(obs, s.Outbound)
	}
	obs = append(obs, Obj{"type": "direct", "tag": "direct"})
	cfg := Obj{
		"log":       Obj{"level": "error"},
		"dns":       tempDNS(),
		"outbounds": obs,
		"route":     egress(Obj{"default_domain_resolver": "d", "final": "direct"}),
	}
	t, err := core.StartTemp(marshal(cfg))
	if err != nil {
		return nil, failf("временный sing-box не запустился: %v", err)
	}
	defer t.Close()

	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 16)
	for _, s := range servers {
		dial, ok := t.Dialer(s.Name)
		if !ok {
			continue
		}
		wg.Add(1)
		go func(s *Server) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			for attempt := 0; attempt < 2; attempt++ {
				if res, ok := traceExit(dial); ok {
					mu.Lock()
					out[s.Key] = res
					mu.Unlock()
					return
				}
			}
		}(s)
	}
	wg.Wait()
	return out, nil
}

// classify — страна и попадание в общий пул. Обновляет кеш проверок.
func classify(servers []*Server, st Settings, probe map[string]probeResult, probed bool) {
	cache := map[string]probeResult{}
	readJSON(ProbeCachePath, &cache)
	now := time.Now().Unix()
	for k, v := range probe {
		v.TS = now
		cache[k] = v
	}
	excl := map[string]bool{}
	for _, c := range st.PoolExclude.Countries {
		excl[strings.ToUpper(c)] = true
	}
	for _, s := range servers {
		p, hasP := probe[s.Key]
		c, hasC := cache[s.Key]
		if probed {
			a := hasP
			s.Alive = &a
		} else {
			s.Alive = nil
		}
		src := probeResult{}
		if hasP {
			src = p
		} else if hasC {
			src = c
		}
		s.Exit, s.Warp = src.Exit, src.Warp
		s.Country = s.Exit
		if s.Country == "" {
			s.Country = s.Flag
		}
		reasons := []string{}
		if s.Country == "" && s.Source != OwnSource { // свой сервер добавлен человеком сам — годится и так
			reasons = append(reasons, "страна неизвестна")
		}
		if s.Warp {
			reasons = append(reasons, "WARP")
		}
		if s.Flag != "" && s.Exit != "" && s.Flag != s.Exit {
			reasons = append(reasons, fmt.Sprintf("флаг %s ≠ выход %s", s.Flag, s.Exit))
		}
		if s.Country != "" && excl[s.Country] {
			reasons = append(reasons, "исключена страна "+s.Country)
		}
		low := strings.ToLower(s.Name)
		for _, n := range st.PoolExclude.Names {
			if n != "" && strings.Contains(low, strings.ToLower(n)) {
				reasons = append(reasons, "исключён по названию")
				break
			}
		}
		s.Excluded = reasons
		s.InPool = len(reasons) == 0
	}
	keep := map[string]probeResult{}
	for _, s := range servers {
		if v, ok := cache[s.Key]; ok {
			keep[s.Key] = v
		}
	}
	writeJSON(ProbeCachePath, keep, 0o644)
}
