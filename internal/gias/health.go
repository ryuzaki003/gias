package gias

// Карантин серверов, которые проходят пробный замер, но не возят трафик.
//
// Автовыбор sing-box судит о сервере по одной пробной ссылке раз в 30 секунд, а таймауты
// настоящих соединений не считает поломкой сервера. Поэтому сервер, который отвечает на
// пробу, но не открывает соединения, остаётся выбранным минутами. Служба читает ошибки
// соединений из журнала sing-box и, если через сервер подряд не открываются соединения
// к разным адресам, а запасной сервер работает, — отправляет сервер в карантин
// (core.Quarantine): группа сразу переключается, сервер не выбирается 5 минут (повторно
// за час — дольше, до 30).

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"gias/internal/core"
)

const (
	qWindow   = 30 * time.Second // за какое время считаются ошибки
	qMinFails = 6                // сколько соединений не открылось
	qMinDests = 3                // к скольким разным адресам (один недоступный сайт — не вина сервера)
	qBase     = 5 * time.Minute  // первый карантин
	qMax      = 30 * time.Minute // самый долгий
	qMemory   = time.Hour        // повторный карантин в течение часа — вдвое дольше
	qWarnGap  = 10 * time.Minute // предупреждение о сервере, выбранном вручную, — не чаще
	qBadShow  = time.Minute      // пометка «не возит трафик» гаснет, если ошибок больше нет
)

// ---------------------------------------------------------------- разбор журнала

// Ошибка соединения в журнале sing-box (после core.Clean), например:
//
//	ERROR [1554063610 15.5s] connection: open connection to 91.108.56.168:443 using outbound/vless[🇪🇪 Estonia]: context deadline exceeded
//	ERROR [2777137496 15.6s] connection: listen packet connection using outbound/vless[🇪🇪 Estonia]: context deadline exceeded
var connFailRe = regexp.MustCompile(`connection: (?:open connection to (\S+)|listen packet connection) using outbound/([a-z0-9_-]+)\[(.+?)\]: (.+)$`)

type connFailure struct {
	Server string // tag исходящего: имя сервера
	Dest   string // адрес назначения без порта; "udp" — для UDP без адреса
}

// не серверы: группы и служебные исходящие
var notServer = map[string]bool{"urltest": true, "selector": true, "direct": true, "block": true, "dns": true}

// parseFailure — строка журнала об истёкшем ожидании соединения через сервер.
// Другие ошибки (отказ, сброс) sing-box обрабатывает сам: сразу убирает сервер из выбора.
func parseFailure(line string) (connFailure, bool) {
	m := connFailRe.FindStringSubmatch(line)
	if m == nil || notServer[m[2]] || !isTimeout(m[4]) {
		return connFailure{}, false
	}
	dest := m[1]
	if dest == "" {
		dest = "udp"
	} else if h, _, err := net.SplitHostPort(dest); err == nil {
		dest = h // :443 и :80 одного адреса — один адрес
	}
	return connFailure{Server: m[3], Dest: dest}, true
}

func isTimeout(e string) bool {
	e = strings.ToLower(e)
	for _, s := range []string{"deadline exceeded", "timeout", "timed out", "did not properly respond"} {
		if strings.Contains(e, s) {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------- учёт ошибок

type failAt struct {
	t    time.Time
	dest string
}

type health struct {
	mu       sync.Mutex
	fails    map[string][]failAt    // сервер → ошибки за последние qWindow
	checking map[string]bool        // проверка уже идёт
	strikes  map[string][]time.Time // когда сервер попадал в карантин
	reasons  map[string]string      // почему в карантине (для интерфейса)
	warned   map[string]time.Time   // когда предупреждали о сервере, выбранном вручную
	bad      map[string]badMark     // выбранный вручную сервер не возит трафик (для интерфейса)
}

type badMark struct {
	at     time.Time
	reason string
}

func newHealth() *health {
	return &health{fails: map[string][]failAt{}, checking: map[string]bool{}, strikes: map[string][]time.Time{},
		reasons: map[string]string{}, warned: map[string]time.Time{}, bad: map[string]badMark{}}
}

// tally — сколько ошибок и к скольким адресам за окно; с какого времени окно.
func tally(list []failAt) (n, dests int, since time.Time) {
	seen := map[string]bool{}
	for _, f := range list {
		seen[f.dest] = true
	}
	if len(list) > 0 {
		since = list[0].t
	}
	return len(list), len(seen), since
}

// observe записывает ошибку. true — набралось на карантин и проверка ещё не идёт:
// вызывающий запускает её и по окончании вызывает done.
func (h *health) observe(f connFailure, now time.Time) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	list := append(h.fails[f.Server], failAt{now, f.Dest})
	i := 0
	for i < len(list) && now.Sub(list[i].t) > qWindow {
		i++
	}
	list = list[i:]
	h.fails[f.Server] = list
	n, dests, _ := tally(list)
	if n < qMinFails || dests < qMinDests || h.checking[f.Server] {
		return false
	}
	h.checking[f.Server] = true
	return true
}

func (h *health) done(server string) {
	h.mu.Lock()
	delete(h.checking, server)
	h.mu.Unlock()
}

func (h *health) snapshot(server string) (n, dests int, since time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return tally(h.fails[server])
}

func (h *health) forget(server string) {
	h.mu.Lock()
	delete(h.fails, server)
	h.mu.Unlock()
}

// strike — срок нового карантина: 5 минут, за каждый карантин в последний час — вдвое дольше.
func (h *health) strike(server, reason string, now time.Time) time.Duration {
	h.mu.Lock()
	defer h.mu.Unlock()
	recent := slices.DeleteFunc(h.strikes[server], func(t time.Time) bool { return now.Sub(t) > qMemory })
	d := qBase << len(recent)
	if d > qMax || d <= 0 {
		d = qMax
	}
	h.strikes[server] = append(recent, now)
	h.reasons[server] = reason
	delete(h.fails, server)
	return d
}

func (h *health) reason(server string) string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.reasons[server]
}

// markBad — выбранный вручную сервер не возит трафик. Пока ошибки идут, пометка обновляется.
func (h *health) markBad(server, reason string, now time.Time) {
	h.mu.Lock()
	h.bad[server] = badMark{now, reason}
	h.mu.Unlock()
}

// badReason — почему сервер помечен «не возит трафик» ("" — не помечен или ошибок давно нет).
func (h *health) badReason(server string, now time.Time) string {
	h.mu.Lock()
	defer h.mu.Unlock()
	m, ok := h.bad[server]
	if !ok || now.Sub(m.at) > qBadShow {
		return ""
	}
	return m.reason
}

// clearBad — человек сменил выбор: старые пометки больше не про текущий выбор.
func (h *health) clearBad() {
	h.mu.Lock()
	clear(h.bad)
	h.mu.Unlock()
}

// warnOnce — пора ли снова предупредить о сервере, выбранном вручную.
func (h *health) warnOnce(server string, now time.Time) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if now.Sub(h.warned[server]) < qWarnGap {
		return false
	}
	h.warned[server] = now
	return true
}

// ---------------------------------------------------------------- решение

// onSingBoxLine — каждая строка журнала sing-box (вызывается из его горутин: быстро и без блокировок).
func (d *Daemon) onSingBoxLine(line string) {
	if f, ok := parseFailure(line); ok && d.health.observe(f, time.Now()) {
		go d.considerQuarantine(f.Server)
	}
}

// considerQuarantine — проверить сервер, через который не открываются соединения,
// и, если он и правда не возит трафик, отправить в карантин.
func (d *Daemon) considerQuarantine(server string) {
	defer d.health.done(server)
	if !d.active() {
		return
	}
	if _, in := d.core.Quarantined()[server]; in {
		return
	}
	st, ok := LoadState()
	if !ok {
		return
	}
	n, dests, since := d.health.snapshot(server)

	// 1. через сервер открываются и рабочие соединения — значит, виноваты адреса, а не сервер
	if r, err := d.clash.conns(); err == nil {
		for _, c := range r.Connections {
			if slices.Contains(c.Chains, server) && c.Start.After(since) && c.Download > 0 {
				log.Printf("gias: %s: %d соединений не открылись, но другие работают — не трогаю", server, n)
				d.health.forget(server)
				return
			}
		}
	}

	// 2. в каких группах сервер выбран сейчас: автовыбором или вручную
	p, err := d.clash.proxies()
	if err != nil {
		return
	}
	quar := d.core.Quarantined()
	var auto []GroupView
	var manual []string
	for _, g := range allGroups(st) {
		if g.Auto == nil || !slices.Contains(g.Members, server) {
			continue
		}
		switch now := p[g.Tag].Now; {
		case now == *g.Auto && p[*g.Auto].Now == server:
			auto = append(auto, g)
		case now == server:
			manual = append(manual, g.Tag)
		}
	}
	what := fmt.Sprintf("за %d с через сервер не открылись %d соединений к %d адресам", int(qWindow.Seconds()), n, dests)
	if len(auto) == 0 {
		if len(manual) > 0 {
			d.health.markBad(server, what, time.Now())
		}
		if len(manual) > 0 && d.health.warnOnce(server, time.Now()) {
			d.event("Сервер, выбранный вручную, не возит трафик",
				fmt.Sprintf("«%s» (%s): %s. Выберите другой сервер или «Авто».", server, strings.Join(manual, ", "), what))
		}
		return
	}

	// 3. есть ли куда переключиться и работает ли интернет вообще: запрос через лучший другой сервер.
	// Не ответил — скорее всего, пропала связь у самого компьютера, и сервер ни при чём.
	alt := bestAlternative(auto[0], p, server, quar)
	if alt == "" {
		log.Printf("gias: %s: %s, но других живых серверов в группе нет — оставляю", server, what)
		return
	}
	dial, ok := d.core.Dialer(alt)
	if !ok || !reachable(dial) {
		log.Printf("gias: %s: %s, но и через «%s» нет связи — похоже, пропал интернет; не трогаю", server, what, alt)
		return
	}

	// 4. карантин
	now := time.Now()
	dur := d.health.strike(server, what, now)
	until := now.Add(dur)
	d.core.Quarantine(server, until)
	var moved []string
	for _, g := range auto {
		if cur := d.core.Selected(*g.Auto); cur != "" && cur != server {
			moved = append(moved, fmt.Sprintf("%s → «%s»", g.Tag, cur))
		}
	}
	text := fmt.Sprintf("«%s»: %s. Сервер не будет выбираться до %s.", server, what, until.Format("15:04"))
	if len(moved) > 0 {
		text += " Переключено: " + strings.Join(moved, ", ") + "."
	}
	d.event(fmt.Sprintf("Сервер в карантине на %d мин", int(dur.Minutes())), text)
}

// bestAlternative — самый быстрый живой сервер группы, кроме server и тех, что в карантине.
func bestAlternative(g GroupView, p map[string]proxyInfo, server string, quar map[string]time.Time) string {
	best, bestDelay := "", 0
	for _, m := range g.Members {
		if m == server {
			continue
		}
		if _, in := quar[m]; in {
			continue
		}
		if dl := lastDelay(p, m); dl != nil && *dl > 0 && (best == "" || *dl < bestDelay) {
			best, bestDelay = m, *dl
		}
	}
	return best
}

// reachable — открывается ли пробная ссылка через dial (6 секунд).
func reachable(dial core.DialFunc) bool {
	tr := &http.Transport{DialContext: dial}
	defer tr.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", TestURL, nil)
	resp, err := (&http.Client{Transport: tr}).Do(req)
	if err != nil {
		return false
	}
	resp.Body.Close()
	return resp.StatusCode < 500
}
