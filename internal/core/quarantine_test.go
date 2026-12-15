package core

import (
	"os"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
)

// группа автовыбора из двух «серверов» (direct): замеры пишем сами, сети тест не трогает
const testCfg = `{
  "log": {"disabled": true},
  "outbounds": [
    {"type": "urltest", "tag": "auto", "outbounds": ["a", "b"], "url": "http://127.0.0.1:9/",
     "interval": "1h", "idle_timeout": "2h", "tolerance": 150, "interrupt_exist_connections": true},
    {"type": "direct", "tag": "a"},
    {"type": "direct", "tag": "b"}
  ],
  "route": {"final": "auto"}
}`

// sing-box сам заводит файл кеша (cache.db) в текущей папке — тесты работают во временной
func TestMain(m *testing.M) {
	dir, _ := os.MkdirTemp("", "gias-core-test")
	os.Chdir(dir)
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

func waitSelected(t *testing.T, c *Core, want string) {
	t.Helper()
	for i := 0; i < 100; i++ {
		if c.Selected("auto") == want {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("автовыбор: %q, ждали %q (a=%+v b=%+v)", c.Selected("auto"), want,
		c.history.LoadURLTestHistory("a"), c.history.LoadURLTestHistory("b"))
}

func perform(c *Core) {
	ob, _ := c.inst.Outbound().Outbound("auto")
	ob.(urlTestGroup).PerformUpdateCheck()
}

func TestQuarantine(t *testing.T) {
	c := New(nil)
	if err := c.Start([]byte(testCfg)); err != nil {
		t.Fatal(err)
	}
	defer c.Stop()
	// sing-box сразу после запуска сам перемеряет группу (адрес недоступен — стирает замеры);
	// дождаться, чтобы он не стёр замеры теста
	time.Sleep(500 * time.Millisecond)
	now := time.Now()
	c.history.StoreURLTestHistory("a", &adapter.URLTestHistory{Time: now, Delay: 400})
	c.history.StoreURLTestHistory("b", &adapter.URLTestHistory{Time: now, Delay: 100})
	perform(c)
	waitSelected(t, c, "b")

	// карантин переключает группу сразу
	c.Quarantine("b", now.Add(5*time.Minute))
	waitSelected(t, c, "a")
	if _, ok := c.Quarantined()["b"]; !ok {
		t.Fatal("b нет в списке карантина")
	}

	// принудительный замер затёр заглушку — сторож возвращает её, группа остаётся на a
	c.history.StoreURLTestHistory("b", &adapter.URLTestHistory{Time: time.Now(), Delay: 50})
	time.Sleep(100 * time.Millisecond)
	if h := c.history.LoadURLTestHistory("b"); h == nil || h.Delay != QuarantineDelay {
		t.Fatalf("заглушка не вернулась: %+v", h)
	}
	perform(c)
	waitSelected(t, c, "a")

	// живых, кроме сервера в карантине, нет — лучше он, чем ничего
	c.history.DeleteURLTestHistory("a")
	perform(c)
	waitSelected(t, c, "b")

	// снятие: заглушка стёрта, сервер ждёт обычного замера
	c.Release("b")
	if h := c.history.LoadURLTestHistory("b"); h != nil {
		t.Fatalf("после снятия осталась заглушка: %+v", h)
	}
	if len(c.Quarantined()) != 0 {
		t.Fatal("после снятия список карантина не пуст")
	}
}

func TestQuarantineSurvivesRestart(t *testing.T) {
	c := New(nil)
	if err := c.Start([]byte(testCfg)); err != nil {
		t.Fatal(err)
	}
	defer c.Stop()
	c.Quarantine("b", time.Now().Add(5*time.Minute))
	if err := c.Start([]byte(testCfg)); err != nil { // перезапуск: новое хранилище замеров
		t.Fatal(err)
	}
	for i := 0; i < 100; i++ {
		c.mu.Lock()
		h := c.history.LoadURLTestHistory("b")
		c.mu.Unlock()
		if h != nil && h.Delay == QuarantineDelay {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("после перезапуска sing-box заглушка не поставлена")
}

func TestQuarantineExpires(t *testing.T) {
	c := New(nil)
	c.Quarantine("b", time.Now().Add(-time.Second)) // без sing-box: только учёт
	if len(c.Quarantined()) != 0 {
		t.Fatal("истёкший карантин в списке")
	}
}

// Замеры переживают перезапуск: автовыбор сразу берёт лучший известный сервер, а не первый
// по списку. Время замеров — «сейчас», чтобы плановый замер при запуске их не перемерял.
func TestDelaysCarryOver(t *testing.T) {
	c := New(nil)
	c.SeedDelays(map[string]Delay{"a": {time.Now(), 400}, "b": {time.Now(), 100}})
	if err := c.Start([]byte(testCfg)); err != nil {
		t.Fatal(err)
	}
	defer c.Stop()
	if got := c.Selected("auto"); got != "b" {
		t.Fatalf("после запуска с замерами выбран %q, ждали b", got)
	}
	// перезапуск (обновление подписки): замеры переносятся сами
	c.history.StoreURLTestHistory("a", &adapter.URLTestHistory{Time: time.Now(), Delay: 50})
	if err := c.Start([]byte(testCfg)); err != nil {
		t.Fatal(err)
	}
	if got := c.Selected("auto"); got != "a" {
		t.Fatalf("после перезапуска выбран %q, ждали a", got)
	}
	// заглушки карантина в сохранённые замеры не попадают
	c.Quarantine("a", time.Now().Add(time.Minute))
	if d, ok := c.Delays()["a"]; ok {
		t.Fatalf("заглушка карантина в замерах: %+v", d)
	}
	if d := c.Delays()["b"]; d.Delay != 100 {
		t.Fatalf("замер b: %+v", d)
	}
}
