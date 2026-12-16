package core

import (
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
)

// сервер AmneziaWG «w» (endpoint) рядом с direct «a» в одной группе автовыбора. Ключи
// фиктивные, адрес сервера недоступен: рукопожатия не будет, но endpoint запускается.
var (
	fakePriv = base64.StdEncoding.EncodeToString([]byte(strings.Repeat("\x11", 32)))
	fakePub  = base64.StdEncoding.EncodeToString([]byte(strings.Repeat("\x22", 32)))
)

var awgCfg = `{
  "log": {"disabled": true},
  "endpoints": [
    {"type": "amneziawg", "tag": "w", "address": ["10.8.1.4/32"], "private_key": "` + fakePriv + `", "mtu": 1280,
     "jc": 4, "jmin": 40, "jmax": 70, "s1": 15, "s2": 18, "s3": 20, "s4": 16,
     "h1": "100000-100999", "h2": 200000, "h3": "300000", "h4": "400000-400999",
     "i1": "<b 0xc0ffee><r 16>", "content_padding_addition": "0-24",
     "peers": [{"address": "127.0.0.1", "port": 9, "public_key": "` + fakePub + `",
                "allowed_ips": ["0.0.0.0/0"], "persistent_keepalive_interval": "20-30"}]}
  ],
  "outbounds": [
    {"type": "urltest", "tag": "auto", "outbounds": ["a", "w"], "url": "http://127.0.0.1:9/",
     "interval": "1h", "idle_timeout": "2h", "tolerance": 150, "interrupt_exist_connections": true},
    {"type": "selector", "tag": "sel", "outbounds": ["auto", "a", "w"], "default": "auto"},
    {"type": "direct", "tag": "a"}
  ],
  "route": {"final": "sel"}
}`

func TestCheckAWG(t *testing.T) {
	if err := Check([]byte(awgCfg)); err != nil {
		t.Fatalf("конфиг с endpoint amneziawg: %v", err)
	}
	for name, bad := range map[string]string{
		"нет ключа":       strings.Replace(awgCfg, fakePriv, "", 1),
		"плохой ключ":     strings.Replace(awgCfg, fakePriv, "AAAA", 1),
		"jmin > jmax":     strings.Replace(awgCfg, `"jmin": 40`, `"jmin": 90`, 1),
		"плохой H1":       strings.Replace(awgCfg, `"100000-100999"`, `"9-1"`, 1),
		"нет allowed_ips": strings.Replace(awgCfg, `"allowed_ips": ["0.0.0.0/0"], `, "", 1),
		"опечатка":        strings.Replace(awgCfg, `"jc": 4`, `"jcc": 4`, 1),
	} {
		err := Check([]byte(bad))
		if err == nil {
			t.Errorf("%s: принят", name)
		} else if strings.Contains(err.Error(), fakePriv) {
			t.Errorf("%s: ключ в ошибке: %v", name, err)
		}
	}
}

// Endpoint в группах: автовыбор, селектор, замеры между перезапусками и карантин по его тегу.
func TestEndpointInGroups(t *testing.T) {
	c := New(nil)
	if err := c.Start([]byte(awgCfg)); err != nil {
		t.Fatal(err)
	}
	defer c.Stop()
	if _, ok := c.Dialer("w"); !ok {
		t.Fatal("endpoint не находится по тегу")
	}
	time.Sleep(500 * time.Millisecond) // первый плановый замер группы (адрес недоступен)
	now := time.Now()
	c.history.StoreURLTestHistory("a", &adapter.URLTestHistory{Time: now, Delay: 400})
	c.history.StoreURLTestHistory("w", &adapter.URLTestHistory{Time: now, Delay: 100})
	perform(c)
	waitSelected(t, c, "w")
	if d := c.Delays()["w"]; d.Delay != 100 {
		t.Fatalf("замер endpoint'а не сохраняется между запусками: %+v", c.Delays())
	}
	c.Quarantine("w", time.Now().Add(time.Minute))
	waitSelected(t, c, "a")
	c.Release("w")
	c.history.StoreURLTestHistory("w", &adapter.URLTestHistory{Time: time.Now(), Delay: 100})
	perform(c)
	waitSelected(t, c, "w")
	// перезапуск: замер endpoint'а переносится, автовыбор сразу берёт его
	if err := c.Start([]byte(awgCfg)); err != nil {
		t.Fatal(err)
	}
	if got := c.Selected("auto"); got != "w" {
		t.Fatalf("после перезапуска выбран %q, ждали w", got)
	}
}

// Адрес сервера — домен: разрешается при запуске (после DNS sing-box), запуск не падает.
func TestEndpointDomainPeer(t *testing.T) {
	cfg := strings.Replace(awgCfg, `"address": "127.0.0.1"`, `"address": "localhost"`, 1)
	c := New(nil)
	if err := c.Start([]byte(cfg)); err != nil {
		t.Fatalf("сервер по имени: %v", err)
	}
	c.Stop()
	bad := strings.Replace(awgCfg, `"address": "127.0.0.1"`, `"address": "nonexistent.invalid"`, 1)
	if err := c.Start([]byte(bad)); err == nil {
		c.Stop()
		t.Fatal("неразрешимый адрес сервера: запуск без ошибки")
	}
}
