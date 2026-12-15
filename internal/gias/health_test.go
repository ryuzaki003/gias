package gias

import (
	"bufio"
	"os"
	"strings"
	"testing"
	"time"

	"gias/internal/core"
)

const (
	estonia     = "🇪🇪 ♾️ АВТО | Estonia | 💎"
	netherlands = "🇳🇱 ♾️ Netherlands | 10 Гбит 🚀"
)

func TestParseFailure(t *testing.T) {
	cases := []struct {
		line string
		ok   bool
		want connFailure
	}{
		{"22:18:28 ERROR [1 15.4s] connection: open connection to 203.0.113.5:443 using outbound/vless[" + estonia + "]: context deadline exceeded",
			true, connFailure{estonia, "203.0.113.5"}},
		{"22:18:28 ERROR [1 15.7s] connection: open connection to [2001:db8::a]:80 using outbound/vless[" + estonia + "]: context deadline exceeded",
			true, connFailure{estonia, "2001:db8::a"}},
		{"22:18:29 ERROR [1 15.6s] connection: listen packet connection using outbound/vless[" + estonia + "]: context deadline exceeded",
			true, connFailure{estonia, "udp"}},
		{"22:13:18 ERROR [1 5.0s] connection: open connection to 203.0.113.9:443 using outbound/vless[" + netherlands + "]: dial tcp 203.0.113.2:443: i/o timeout",
			true, connFailure{netherlands, "203.0.113.9"}},
		{"22:13:18 ERROR [1 5.0s] connection: open connection to example.com:443 using outbound/trojan[x]: dial tcp 203.0.113.2:443: operation timed out",
			true, connFailure{"x", "example.com"}},
		// не таймаут — sing-box сам убирает такой сервер из выбора
		{"22:13:18 ERROR [1 0.1s] connection: open connection to 203.0.113.9:443 using outbound/vless[x]: dial tcp 203.0.113.2:443: connect: connection refused", false, connFailure{}},
		// группа, а не сервер
		{"22:20:25 ERROR [1 9.96s] connection: open connection to 203.0.113.9:443 using outbound/urltest[🌍 Все · авто]: context deadline exceeded", false, connFailure{}},
		{"22:20:25 ERROR [1 9.96s] outbound/urltest[🌍 Все · авто]: dial tcp 203.0.113.2:443: i/o timeout", false, connFailure{}},
		{"22:18:25 ERROR [1 10.0s] dns: exchange failed for example.com. IN A: context deadline exceeded", false, connFailure{}},
		{"gias: sing-box 1.14.9 запущен", false, connFailure{}},
	}
	for _, c := range cases {
		got, ok := parseFailure(c.line)
		if ok != c.ok || got != c.want {
			t.Errorf("%s\n  получили %+v %v, ждали %+v %v", c.line, got, ok, c.want, c.ok)
		}
	}
}

// Журнал 15 декабря (адреса заменены): Нидерланды перестали отвечать около 22:12,
// автовыбор в 22:18 ушёл на Эстонию, которая проходила пробу, но соединения не открывала
// до 22:20. Карантин Эстонии должен сработать в первые секунды всплеска, а редкие ошибки
// Нидерландов в 22:12–22:13 — нет.
func TestIncidentReplay(t *testing.T) {
	f, err := os.Open("testdata/incident.log")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	day := time.Date(2026, 12, 15, 0, 0, 0, 0, time.Local)
	h := newHealth()
	first := map[string]time.Time{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		clock, err := time.ParseInLocation("15:04:05", strings.Fields(line)[0], time.Local)
		if err != nil {
			t.Fatal(err)
		}
		now := day.Add(time.Duration(clock.Hour())*time.Hour + time.Duration(clock.Minute())*time.Minute + time.Duration(clock.Second())*time.Second)
		fl, ok := parseFailure(line)
		if !ok {
			continue
		}
		if h.observe(fl, now) {
			if _, seen := first[fl.Server]; !seen {
				first[fl.Server] = now
			}
			h.done(fl.Server)
		}
	}
	ee, ok := first[estonia]
	if !ok {
		t.Fatal("Эстония так и не попала бы в карантин")
	}
	if want := day.Add(22*time.Hour + 18*time.Minute + 30*time.Second); ee.After(want) {
		t.Errorf("карантин Эстонии в %s, ждали не позже %s", ee.Format("15:04:05"), want.Format("15:04:05"))
	}
	if nl, ok := first[netherlands]; ok && nl.Before(day.Add(22*time.Hour+18*time.Minute)) {
		t.Errorf("Нидерланды в карантине уже в %s — по двум-трём ошибкам", nl.Format("15:04:05"))
	}
	t.Logf("карантин: Эстония в %s", ee.Format("15:04:05"))
}

func TestOneDestinationIsNotServerFault(t *testing.T) {
	h := newHealth()
	now := time.Now()
	for i := 0; i < 20; i++ {
		if h.observe(connFailure{"s", "203.0.113.1"}, now.Add(time.Duration(i)*time.Second)) {
			t.Fatal("один недоступный адрес отправил сервер в карантин")
		}
	}
}

func TestWindow(t *testing.T) {
	h := newHealth()
	now := time.Now()
	// по одной ошибке в 10 с: в окно 30 с больше четырёх не попадает
	for i := 0; i < 20; i++ {
		if h.observe(connFailure{"s", strings.Repeat("a", i+1)}, now.Add(time.Duration(i)*10*time.Second)) {
			t.Fatal("редкие ошибки отправили сервер в карантин")
		}
	}
	// шесть ошибок к трём адресам за несколько секунд — карантин, и проверка запускается один раз
	h = newHealth()
	hits := 0
	for i := 0; i < 12; i++ {
		if h.observe(connFailure{"s", []string{"a", "b", "c"}[i%3]}, now.Add(time.Duration(i)*time.Second)) {
			hits++
		}
	}
	if hits != 1 {
		t.Fatalf("проверок запущено %d, ждали одну (вторая — только после done)", hits)
	}
}

func TestStrikeDurations(t *testing.T) {
	h := newHealth()
	now := time.Now()
	want := []time.Duration{5, 10, 20, 30, 30}
	for i, w := range want {
		if got := h.strike("s", "", now.Add(time.Duration(i)*time.Minute)); got != w*time.Minute {
			t.Errorf("карантин №%d: %v, ждали %v", i+1, got, w*time.Minute)
		}
	}
	if got := h.strike("s", "", now.Add(3*time.Hour)); got != qBase {
		t.Errorf("через час без карантинов: %v, ждали %v", got, qBase)
	}
}

func TestLastDelayHidesQuarantine(t *testing.T) {
	p := map[string]proxyInfo{}
	pi := proxyInfo{}
	pi.History = append(pi.History, struct {
		Delay int `json:"delay"`
	}{core.QuarantineDelay})
	p["q"] = pi
	if d := lastDelay(p, "q"); d != nil {
		t.Fatalf("заглушка карантина показана как задержка %d", *d)
	}
}

func TestBadMark(t *testing.T) {
	h := newHealth()
	now := time.Now()
	h.markBad("s", "6 соединений", now)
	if h.badReason("s", now.Add(30*time.Second)) == "" {
		t.Fatal("пометка пропала, пока ошибки свежие")
	}
	if h.badReason("s", now.Add(2*time.Minute)) != "" {
		t.Fatal("пометка осталась, хотя ошибок давно нет")
	}
	h.markBad("s", "6 соединений", now)
	h.clearBad()
	if h.badReason("s", now) != "" {
		t.Fatal("пометка осталась после смены выбора")
	}
}
