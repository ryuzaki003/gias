package gias

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"gias/internal/core"
)

// ---------------------------------------------------------------- API sing-box (clash)

type clashClient struct{ secret string }

var clashHTTP = &http.Client{Transport: &http.Transport{Proxy: nil}}

type apiError struct{ code int }

func (e apiError) Error() string { return fmt.Sprintf("API sing-box: код %d", e.code) }

func (c clashClient) call(method, path string, body any, timeout time.Duration, out any) error {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(marshal(body))
	}
	req, _ := http.NewRequest(method, "http://"+ClashAddr+path, rd)
	req.Header.Set("Authorization", "Bearer "+c.secret)
	req.Header.Set("Content-Type", "application/json")
	cl := *clashHTTP
	cl.Timeout = timeout
	resp, err := cl.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 400 {
		return apiError{resp.StatusCode}
	}
	if out != nil && len(bytes.TrimSpace(raw)) > 0 {
		return json.Unmarshal(raw, out)
	}
	return nil
}

func q(tag string) string { return url.PathEscape(tag) }

type proxyInfo struct {
	Type    string   `json:"type"`
	Now     string   `json:"now"`
	All     []string `json:"all"`
	History []struct {
		Delay int `json:"delay"`
	} `json:"history"`
}

func (c clashClient) proxies() (map[string]proxyInfo, error) {
	var r struct {
		Proxies map[string]proxyInfo `json:"proxies"`
	}
	err := c.call("GET", "/proxies", nil, 8*time.Second, &r)
	return r.Proxies, err
}

// lastDelay — последний замер сервера; nil — замера нет (не ответил) или сервер в карантине
// (у него замер-заглушка core.QuarantineDelay, а не настоящая задержка).
func lastDelay(p map[string]proxyInfo, name string) *int {
	h := p[name].History
	if len(h) == 0 {
		return nil
	}
	d := h[len(h)-1].Delay
	if d >= core.QuarantineDelay {
		return nil
	}
	return &d
}

// GroupView — общий пул и группы пар в едином виде.
type GroupView struct {
	Group
	Pool bool `json:"pool"`
}

func allGroups(st *State) []GroupView {
	auto := st.PoolAuto
	out := []GroupView{{Group: Group{Tag: st.Pool, Auto: &auto, Services: []string{"всё остальное"},
		Servers: len(st.PoolMembers), Members: st.PoolMembers}, Pool: true}}
	if st.Pool == "" {
		return nil
	}
	for _, g := range st.Groups {
		out = append(out, GroupView{Group: g})
	}
	return out
}

// LiveGroup — группа с текущим выбором.
type LiveGroup struct {
	GroupView
	Mode    *string `json:"mode"` // auto | manual
	Current *string `json:"current"`
	Delay   *int    `json:"delay"`
	Bad     string  `json:"bad,omitempty"` // выбран вручную и не возит трафик: почему
}

func groupsLive(st *State, p map[string]proxyInfo) []LiveGroup {
	out := []LiveGroup{}
	for _, g := range allGroups(st) {
		row := LiveGroup{GroupView: g}
		if sel, ok := p[g.Tag]; ok && p != nil {
			now := sel.Now
			var mode, cur string
			if g.Auto != nil && now == *g.Auto {
				mode, cur = "auto", p[now].Now
			} else {
				mode, cur = "manual", now
			}
			row.Mode = &mode
			if cur != "" {
				row.Current = &cur
				row.Delay = lastDelay(p, cur)
			}
		}
		out = append(out, row)
	}
	return out
}

// shortChain — цепочка без служебных urltest-звеньев: «🌍 Все / сервер».
func shortChain(chains []string) string {
	var parts []string
	for i := len(chains) - 1; i >= 0; i-- {
		if !strings.HasSuffix(chains[i], AutoSuffix) {
			parts = append(parts, chains[i])
		}
	}
	return strings.Join(parts, " / ")
}

// ConnRow — соединения, сгруппированные по (адрес, цепочка).
type ConnRow struct {
	Host    string `json:"host"`
	Chain   string `json:"chain"`
	Proc    string `json:"proc"`
	N       int    `json:"n"`
	Bytes   int64  `json:"bytes"`
	Rule    string `json:"rule"`
	Network string `json:"network"`
}

type connsResp struct {
	Connections []struct {
		Metadata struct {
			Host          string `json:"host"`
			DestinationIP string `json:"destinationIP"`
			ProcessPath   string `json:"processPath"`
			Network       string `json:"network"`
		} `json:"metadata"`
		Chains      []string  `json:"chains"`
		Rule        string    `json:"rule"`
		RulePayload string    `json:"rulePayload"`
		Upload      int64     `json:"upload"`
		Download    int64     `json:"download"`
		Start       time.Time `json:"start"`
	} `json:"connections"`
	UploadTotal   int64 `json:"uploadTotal"`
	DownloadTotal int64 `json:"downloadTotal"`
}

func (c clashClient) conns() (*connsResp, error) {
	var r connsResp
	err := c.call("GET", "/connections", nil, 8*time.Second, &r)
	return &r, err
}

func (c clashClient) collectConns(filters []string) ([]ConnRow, map[string]int64, error) {
	data, err := c.conns()
	if err != nil {
		return nil, nil, err
	}
	rows := map[[2]string]*ConnRow{}
	for _, x := range data.Connections {
		m := x.Metadata
		host := or(m.Host, m.DestinationIP, "?")
		chain := shortChain(x.Chains)
		proc := m.ProcessPath
		if i := strings.LastIndexAny(proc, `/\`); i >= 0 {
			proc = proc[i+1:]
		}
		text := strings.ToLower(fmt.Sprintf("%s %s %s %s", host, m.DestinationIP, chain, proc))
		if len(filters) > 0 {
			hit := false
			for _, f := range filters {
				if strings.Contains(text, f) {
					hit = true
					break
				}
			}
			if !hit {
				continue
			}
		}
		rule := x.Rule
		if x.RulePayload != "" {
			rule += " " + x.RulePayload
		}
		k := [2]string{host, chain}
		r := rows[k]
		if r == nil {
			r = &ConnRow{Host: host, Chain: chain, Proc: proc, Rule: rule, Network: m.Network}
			rows[k] = r
		}
		r.N++
		r.Bytes += x.Upload + x.Download
	}
	out := make([]ConnRow, 0, len(rows))
	for _, r := range rows {
		out = append(out, *r)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Chain != out[j].Chain {
			return out[i].Chain < out[j].Chain
		}
		return out[i].Host < out[j].Host
	})
	return out, map[string]int64{"up": data.UploadTotal, "down": data.DownloadTotal}, nil
}

// retestGroups — перемерить все группы сейчас (sing-box сразу выберет самый быстрый сервер).
// Возвращает {группа: [живых, всего]}.
func (c clashClient) retestGroups(st *State) map[string][2]int {
	var groups []GroupView
	for _, g := range allGroups(st) {
		if g.Auto != nil {
			groups = append(groups, g)
		}
	}
	var wg sync.WaitGroup
	for _, g := range groups {
		wg.Add(1)
		go func(g GroupView) {
			defer wg.Done()
			var r map[string]any
			err := c.call("GET", fmt.Sprintf("/group/%s/delay?url=%s&timeout=6000", q(*g.Auto), url.QueryEscape(TestURL)),
				nil, 30*time.Second, &r)
			if err == nil && len(r) == 0 { // замер уже шёл (по таймеру sing-box) — дождаться его
				time.Sleep(7 * time.Second)
			}
		}(g)
	}
	wg.Wait()
	// итог — по замерам sing-box: неудачный замер он стирает, остаются только живые
	p, _ := c.proxies()
	out := map[string][2]int{}
	for _, g := range groups {
		members := p[*g.Auto].All
		if len(members) == 0 {
			members = g.Members
		}
		alive := 0
		for _, m := range members {
			if d := lastDelay(p, m); d != nil && *d > 0 {
				alive++
			}
		}
		out[g.Tag] = [2]int{alive, len(members)}
	}
	return out
}

// groupDead — работает ли группа. Ничего не перемеряет: читает замеры, которые sing-box делает
// сам (неудачный замер он стирает). При ручном выборе проверяется один выбранный сервер.
func (c clashClient) groupDead(g GroupView, p map[string]proxyInfo) (dead bool, known bool) {
	if g.Auto == nil {
		return false, false
	}
	if sel := p[g.Tag].Now; sel != "" && sel != *g.Auto {
		var r struct {
			Delay int `json:"delay"`
		}
		err := c.call("GET", fmt.Sprintf("/proxies/%s/delay?url=%s&timeout=6000", q(sel), url.QueryEscape(TestURL)),
			nil, 15*time.Second, &r)
		if _, isAPI := err.(apiError); err != nil && !isAPI {
			return false, false
		}
		return err != nil || r.Delay == 0, true
	}
	for _, m := range p[*g.Auto].All {
		if d := lastDelay(p, m); d != nil && *d > 0 {
			return false, true
		}
	}
	return true, true
}
