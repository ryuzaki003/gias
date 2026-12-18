// gias — VPN-подписка → встроенный sing-box (TUN, маршрутизация по странам, kill switch).
package main

import (
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"gias/internal/core"
	"gias/internal/gias"
	"gias/internal/platform"
)

const usage = `gias — VPN-подписка → встроенный sing-box %s

Команды:
  daemon                 служба: sing-box, kill switch, обновления, веб-интерфейс (запускает система)
  setup <ссылка>         добавить подписку и собрать конфиг (администратор)
  update                 обновить подписку, списки и конфиг
      --no-probe         не проверять страны выхода
      --offline          ничего не качать: собрать из сохранённых копий
  on | off               включить / выключить VPN (выключенный не поднимется и после перезагрузки)
  status [-s]            состояние (-s — все серверы)
  conns [-r] [-w] [фильтр…]  открытые соединения: куда и через что идут
  retest                 перемерить задержку серверов и выбрать самые быстрые
  recover                пропал интернет: диагностика и порядок действий
      --wifi-login       снять защиту, чтобы войти в публичный Wi-Fi
      --protect          вернуть защиту
  killswitch on|off      включить / выключить kill switch
  dns on|off             macOS: DNS системы через VPN (по умолчанию выключено);
                         sudo gias dns off — вернуть обычный DNS и без службы
  token [--install-for USER]  ключ доступа к службе
  watch                  уведомления о сбоях (от пользователя)
  service install [--user ИМЯ] | uninstall
                         служба Windows / launchd (на Linux — dist/linux/install.sh);
                         --user — сразу выдать пользователю ключ доступа
  version                версии gias и sing-box
`

func out(s string) { fmt.Println(s) }

var stdout = gias.Out{Line: out}

func main() {
	if len(os.Args) < 2 {
		fmt.Printf(usage, core.Version())
		os.Exit(2)
	}
	cmd, args := os.Args[1], os.Args[2:]
	var err error
	switch cmd {
	case "daemon":
		err = gias.RunDaemon()
	case "setup":
		err = cmdSetup(args)
	case "update":
		err = cmdUpdate(args)
	case "on", "off":
		err = cmdVPN(cmd)
	case "status":
		err = cmdStatus(args)
	case "conns":
		err = cmdConns(args)
	case "retest":
		err = cmdRetest()
	case "recover":
		err = cmdRecover(args)
	case "killswitch":
		err = cmdKillSwitch(args)
	case "dns":
		err = cmdSystemDNS(args)
	case "token":
		err = cmdToken(args)
	case "watch":
		err = cmdWatch(args)
	case "service":
		err = cmdService(args)
	case "version", "--version":
		fmt.Printf("gias %s, sing-box %s (встроен)\n", gias.Version, core.Version())
	case "help", "-h", "--help":
		fmt.Printf(usage, core.Version())
	default:
		err = fmt.Errorf("неизвестная команда %q — gias help", cmd)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "✗ "+err.Error())
		os.Exit(1)
	}
}

func needAdmin() error {
	if !platform.IsAdmin() && platform.Prefix == "" {
		return errors.New("нужны права администратора: " + platform.AsAdmin("gias …"))
	}
	return nil
}

func client() (*gias.Client, error) { return gias.NewClient() }

// ---------------------------------------------------------------- setup / update

func cmdSetup(args []string) error {
	if err := needAdmin(); err != nil {
		return err
	}
	if len(args) != 1 || !strings.HasPrefix(args[0], "http") {
		return errors.New("использование: " + platform.AsAdmin("gias setup <ссылка на подписку>"))
	}
	st, err := gias.LoadSettings()
	if err != nil {
		st = gias.DefaultSettings()
	}
	added := true
	for _, x := range st.Subscriptions {
		added = added && x.URL != args[0]
	}
	if added {
		st.Subscriptions = append(st.Subscriptions, gias.NewSubscription(args[0]))
		if err := gias.SaveSettings(st); err != nil {
			return err
		}
		out(fmt.Sprintf("→ подписка добавлена в %s (подписок: %d)", gias.SettingsPath, len(st.Subscriptions)))
	} else {
		out("→ такая подписка уже есть")
	}
	return runUpdate(gias.UpdateOpts{}, "update_full")
}

func cmdUpdate(args []string) error {
	fs := flag.NewFlagSet("update", flag.ExitOnError)
	noProbe := fs.Bool("no-probe", false, "не проверять страны выхода")
	offline := fs.Bool("offline", false, "собрать из сохранённых копий")
	fs.Parse(args)
	action := "update_full"
	if *offline {
		action = "update_offline"
	} else if *noProbe {
		action = "update"
	}
	return runUpdate(gias.UpdateOpts{NoProbe: *noProbe || *offline, Offline: *offline}, action)
}

// runUpdate — через службу (она перезапустит sing-box), а если служба не запущена — здесь.
func runUpdate(opts gias.UpdateOpts, action string) error {
	if c, err := client(); err == nil && c.Up() {
		var r struct {
			Job *gias.Job `json:"job"`
		}
		if err := c.Action(action, &r); err != nil {
			return err
		}
		return c.Follow(r.Job.ID, out)
	}
	if err := needAdmin(); err != nil {
		return err
	}
	out("→ служба gias не запущена — обновляю здесь; sing-box поднимется при запуске службы")
	if _, err := gias.Update(stdout, opts); err != nil {
		return err
	}
	out("✓ готово")
	return nil
}

// ---------------------------------------------------------------- on / off

func cmdVPN(cmd string) error {
	c, err := client()
	if err != nil {
		return err
	}
	if !c.Up() {
		return errors.New("служба gias не отвечает — запустите её: " + platform.ServiceStart)
	}
	if cmd == "off" {
		if err := c.Action("vpn_off", nil); err != nil {
			return err
		}
		out("✓ VPN выключен: трафик идёт напрямую. Включить: gias on")
		return nil
	}
	out("→ включаю VPN…")
	if err := c.Action("vpn_on", nil); err != nil {
		return err
	}
	out("✓ VPN включён")
	return nil
}

// ---------------------------------------------------------------- status

type status struct {
	Services struct {
		SingBox    struct{ Active string } `json:"sing-box"`
		KillSwitch struct{ Active string } `json:"killswitch"`
		Tun        bool                    `json:"tun"`
	} `json:"services"`
	API        bool             `json:"api"`
	NextUpdate int64            `json:"next_update"`
	Updated    int64            `json:"updated"`
	Info       gias.Info        `json:"info"`
	RuSource   string           `json:"ru_source"`
	Problems   []string         `json:"problems"`
	Groups     []gias.LiveGroup `json:"groups"`
	Down       []string         `json:"down"`
	VPNOff     bool             `json:"vpn_off"`
	Configured bool             `json:"configured"`
	Events     []gias.Event     `json:"events"`
	Version    map[string]string
	Proxy      struct {
		Host string `json:"host"`
		Port int    `json:"port"`
	} `json:"proxy"`
}

func ts(t int64) string {
	if t == 0 {
		return "—"
	}
	return time.Unix(t, 0).Format("02.01 15:04")
}

func gb(n int64) float64 { return float64(n) / (1 << 30) }

func cmdStatus(args []string) error {
	c, err := client()
	if err != nil {
		return err
	}
	var s status
	if err := c.Get("/api/status", &s); err != nil {
		return err
	}
	if s.VPNOff {
		fmt.Print("VPN ВЫКЛЮЧЕН: трафик идёт напрямую, без туннеля и kill switch. Включить: gias on\n\n")
	}
	fmt.Printf("Подписка: %s\n", or(s.Info.Title, "—"))
	if ui := s.Info.Userinfo; len(ui) > 0 {
		exp := "—"
		if ui["expire"] != 0 {
			exp = time.Unix(ui["expire"], 0).Format("02.01.2006")
		}
		fmt.Printf("  трафик %.1f / %.0f ГБ, до %s\n", gb(ui["upload"]+ui["download"]), gb(ui["total"]), exp)
	}
	src := "публичные списки"
	if s.RuSource == "provider" {
		src = "провайдер"
	}
	fmt.Printf("  обновлено: %s, следующее: %s, российские сайты: %s\n", ts(s.Updated), ts(s.NextUpdate), src)
	fmt.Printf("  sing-box %s (встроен): %s, туннель: %v; kill switch: %s\n", s.Version["sing_box"],
		s.Services.SingBox.Active, s.Services.Tun, s.Services.KillSwitch.Active)
	if s.Proxy.Port != 0 {
		note := ""
		switch {
		case s.VPNOff:
			note = " — не работает, пока VPN выключен"
		case s.Services.SingBox.Active != "active":
			note = " — не работает, пока sing-box не запущен"
		}
		fmt.Printf("  Локальный прокси: %s (SOCKS5/HTTP)%s\n", net.JoinHostPort(s.Proxy.Host, strconv.Itoa(s.Proxy.Port)), note)
	}
	for _, p := range s.Problems {
		fmt.Println("  ⚠️ ", p)
	}
	fmt.Println()
	if !s.API {
		fmt.Print("API sing-box недоступен (sing-box не запущен?)\n\n")
	}
	fmt.Printf("%-18s %-8s %-42s %-9s %s\n", "Группа", "режим", "сервер сейчас", "задержка", "сервисы")
	for _, g := range s.Groups {
		cur := "—"
		if g.Current != nil {
			cur = *g.Current
		} else if g.Servers == 0 {
			cur = "НЕТ СЕРВЕРОВ"
		}
		mode := "—"
		if g.Mode != nil {
			mode = map[string]string{"auto": "авто", "manual": "вручную"}[*g.Mode]
		}
		delay := "—"
		if g.Delay != nil {
			delay = "✗"
			if *g.Delay > 0 {
				delay = fmt.Sprintf("%d ms", *g.Delay)
			}
		}
		fmt.Printf("%-18s %-8s %-42s %-9s %s\n", cut(g.Tag, 18), mode, cut(cur, 42), delay, strings.Join(g.Services, ", "))
	}
	if len(args) > 0 && (args[0] == "-s" || args[0] == "--servers") {
		var r struct {
			Servers []gias.Server `json:"servers"`
		}
		if err := c.Get("/api/servers", &r); err != nil {
			return err
		}
		fmt.Printf("\n  %-40s %-24s %-4s %-6s пул\n", "Сервер", "протокол", "флаг", "выход")
		for _, sv := range r.Servers {
			mark := "✓"
			if !sv.InPool {
				mark = "✗ " + strings.Join(sv.Excluded, "; ")
			}
			if sv.Alive != nil && !*sv.Alive {
				mark += " (нет ответа)"
			}
			fmt.Printf("  %-40s %-24s %-4s %-6s %s\n", cut(sv.Name, 40), cut(or(sv.Proto, "—"), 24), or(sv.Flag, "—"), or(sv.Exit, "?"), mark)
		}
	}
	return nil
}

func cut(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[:n])
	}
	return s
}

func or(a ...string) string {
	for _, x := range a {
		if x != "" {
			return x
		}
	}
	return ""
}

// ---------------------------------------------------------------- conns / retest

func human(n int64) string {
	f := float64(n)
	for _, u := range []string{"Б", "КБ", "МБ", "ГБ"} {
		if f < 1024 || u == "ГБ" {
			if u == "Б" {
				return fmt.Sprintf("%.0f %s", f, u)
			}
			return fmt.Sprintf("%.1f %s", f, u)
		}
		f /= 1024
	}
	return ""
}

func cmdConns(args []string) error {
	fs := flag.NewFlagSet("conns", flag.ExitOnError)
	rule := fs.Bool("r", false, "показать сработавшее правило")
	watch := fs.Bool("w", false, "обновлять каждые 2 секунды")
	fs.Parse(args)
	c, err := client()
	if err != nil {
		return err
	}
	filters := strings.Join(fs.Args(), " ")
	for {
		var r struct {
			Conns []gias.ConnRow `json:"conns"`
		}
		if err := c.Get("/api/conns?q="+urlQuery(filters), &r); err != nil {
			return err
		}
		if *watch {
			fmt.Print("\033[2J\033[H")
		}
		if len(r.Conns) == 0 {
			msg := "нет открытых соединений"
			if filters != "" {
				msg += " по фильтру: " + filters
			}
			fmt.Println(msg)
		}
		for _, x := range r.Conns {
			extra, proc := "", ""
			if x.N > 1 {
				extra = fmt.Sprintf("  ×%d", x.N)
			}
			if x.Proc != "" {
				proc = "  [" + x.Proc + "]"
			}
			fmt.Printf("%s  →  %s  (%s%s)%s\n", x.Host, x.Chain, human(x.Bytes), extra, proc)
			if *rule {
				fmt.Println("    правило: " + cut(x.Rule, 150))
			}
		}
		if !*watch {
			return nil
		}
		time.Sleep(2 * time.Second)
	}
}

func urlQuery(s string) string {
	return strings.NewReplacer("%", "%25", "&", "%26", "+", "%2B", " ", "+", "#", "%23", "?", "%3F").Replace(s)
}

func cmdRetest() error {
	c, err := client()
	if err != nil {
		return err
	}
	out("→ замеряю задержку всех серверов…")
	var r struct {
		Alive map[string]int `json:"alive"`
	}
	if err := c.Action("retest", &r); err != nil {
		return err
	}
	var s status
	if err := c.Get("/api/status", &s); err != nil {
		return err
	}
	for _, g := range s.Groups {
		cur, mode, delay := "—", "", "нет ответа"
		if g.Current != nil {
			cur = *g.Current
		}
		if g.Mode != nil && *g.Mode == "manual" {
			mode = " (выбран вручную)"
		}
		if g.Delay != nil && *g.Delay > 0 {
			delay = fmt.Sprintf("%d ms", *g.Delay)
		}
		fmt.Printf("  %-18s живых %2d из %-3d → %s%s, %s\n", g.Tag, r.Alive[g.Tag], g.Servers, cur, mode, delay)
	}
	return nil
}

// ---------------------------------------------------------------- recover / killswitch / token

func cmdRecover(args []string) error {
	c, err := client()
	if err == nil && !c.Up() {
		err = errors.New("служба gias не отвечает")
	}
	if err != nil {
		fmt.Println("Служба gias недоступна:", err)
		fmt.Println("Перезапустить службу:          " + platform.ServiceRestart)
		fmt.Println("Интернет без VPN прямо сейчас: " + platform.AsAdmin("gias killswitch off"))
		return nil
	}
	if len(args) > 0 {
		action := map[string]string{"--wifi-login": "wifi_login", "--protect": "protect"}[args[0]]
		if action == "" {
			return errors.New("использование: gias recover [--wifi-login | --protect]")
		}
		var r struct{ Message string }
		if err := c.Action(action, &r); err != nil {
			return err
		}
		out(r.Message)
		return nil
	}
	var i struct {
		Version     string            `json:"version"`
		SingBox     string            `json:"sing_box"`
		Tun         bool              `json:"tun"`
		KillSwitch  string            `json:"killswitch"`
		ConfigError *string           `json:"config_error"`
		Alert       *gias.Alert       `json:"alert"`
		Wifi        *platform.Network `json:"wifi"`
		Journal     []string          `json:"journal"`
	}
	if err := c.Get("/api/recovery", &i); err != nil {
		return err
	}
	up := i.SingBox == "active" && i.Tun
	state := "НЕ работает"
	if up {
		state = "работает"
	}
	ks := "выключен"
	if i.KillSwitch == "active" {
		ks = "включён"
	}
	line := fmt.Sprintf("sing-box %s: %s, kill switch: %s", i.Version, state, ks)
	if i.Wifi != nil {
		line += ", сеть: " + i.Wifi.Name
	}
	out(line)
	if i.Alert != nil {
		out("⚠️  " + i.Alert.Text)
	}
	if i.ConfigError != nil {
		out("⚠️  sing-box не запускается: " + *i.ConfigError)
	}
	fmt.Printf(`
Порядок действий, если пропал интернет:
 1. sing-box не работает:                 %s
                                          журнал: %s
 2. Конфиг не запускается:                %s   (из сохранённых копий, без интернета)
 3. Публичный Wi-Fi со страницей входа:  gias recover --wifi-login
    войти через браузер (http://neverssl.com), затем:  gias recover --protect
 4. sing-box работает, сайты нет:         gias retest;  gias update
 5. Крайний случай, интернет без VPN:     gias killswitch off
`, platform.ServiceRestart, platform.ServiceLog, platform.AsAdmin("gias update --offline"))
	if !up && len(i.Journal) > 0 {
		fmt.Println("\nЖурнал sing-box:")
		for _, l := range i.Journal {
			fmt.Println("  " + l)
		}
	}
	return nil
}

func cmdKillSwitch(args []string) error {
	if len(args) != 1 {
		return errors.New("использование: gias killswitch on|off")
	}
	if args[0] == "boot" { // при загрузке, раньше сети: закрыть всё, если так настроено
		st, err := gias.LoadSettings()
		if err != nil || !st.KillSwitch || gias.VPNOff() {
			return nil
		}
		return platform.NewKillSwitch().Enable(gias.TunName)
	}
	action := map[string]string{"on": "killswitch_on", "off": "killswitch_off"}[args[0]]
	if action == "" {
		return errors.New("использование: gias killswitch on|off")
	}
	if c, err := client(); err == nil && c.Up() {
		return c.Action(action, nil)
	}
	// служба недоступна — напрямую (нужны права администратора)
	if err := needAdmin(); err != nil {
		return err
	}
	on := args[0] == "on"
	ks := platform.NewKillSwitch()
	var err error
	if on {
		err = ks.Enable(gias.TunName)
	} else {
		err = ks.Disable()
	}
	if err != nil {
		return err
	}
	if st, e := gias.LoadSettings(); e == nil && st.KillSwitch != on { // запомнить для загрузки
		st.KillSwitch = on
		return gias.SaveSettings(st)
	}
	return nil
}

func cmdToken(args []string) error {
	if err := needAdmin(); err != nil {
		return err
	}
	tok, err := gias.EnsureWebToken()
	if err != nil {
		return err
	}
	if len(args) == 2 && args[0] == "--install-for" {
		path, err := platform.InstallToken(args[1], tok)
		if err != nil {
			return err
		}
		out("ключ доступа к службе записан в " + path)
		return nil
	}
	out(tok)
	return nil
}

// cmdSystemDNS — «DNS через VPN» (macOS): через службу, а если она не отвечает,
// «off» снимает подмену напрямую (нужны права администратора).
func cmdSystemDNS(args []string) error {
	if len(args) != 1 || (args[0] != "on" && args[0] != "off") {
		return errors.New("использование: gias dns on|off")
	}
	if !platform.SystemDNSSupported {
		return errors.New("DNS через VPN нужен только на macOS: здесь DNS и так идёт через туннель")
	}
	on := args[0] == "on"
	if c, err := client(); err == nil && c.Up() {
		return c.Action(map[bool]string{true: "system_dns_on", false: "system_dns_off"}[on], nil)
	}
	if on {
		return errors.New("служба gias не отвечает — без неё DNS через VPN не включить")
	}
	if err := needAdmin(); err != nil {
		return err
	}
	if err := platform.ClearSystemDNS(); err != nil {
		return err
	}
	if st, e := gias.LoadSettings(); e == nil && st.SystemDNS { // и не ставить снова при запуске службы
		st.SystemDNS = false
		return gias.SaveSettings(st)
	}
	return nil
}

// ---------------------------------------------------------------- watch

func cmdWatch(args []string) error {
	fs := flag.NewFlagSet("watch", flag.ExitOnError)
	interval := fs.Int("interval", 60, "секунд между проверками")
	fs.Parse(args)
	c, err := client()
	if err != nil {
		return err
	}
	notify := func(title, body string, urgent bool) {
		out(title + ": " + body)
		platform.Notify(title, body, urgent)
	}
	down := map[string]bool{}
	sbDown, svcDown := false, false
	// сбой подтверждается повторной проверкой через recheck: служба могла только запускаться
	// (вход в систему раньше службы, перезапуск установщиком), sing-box — перезапускаться с новым конфигом
	svcSuspect, sbSuspect := false, false
	ks, ksKnown := false, false // kill switch по последнему ответу службы: от него зависит, закрыт ли интернет
	var alertSeen int64
	var eventSeen int64
	events := func(list []gias.Event) { // сторож службы: карантин и замена сервера, срочное обновление
		for _, e := range list {
			if e.TS > eventSeen {
				if eventSeen != 0 {
					notify(e.Title, e.Text, false)
				}
				eventSeen = e.TS
			}
		}
		if eventSeen == 0 {
			eventSeen = 1 // старые события при запуске не показывать
		}
	}
	offline := func() string { // что с интернетом, пока VPN не работает
		switch {
		case !ksKnown:
			return "Интернет может быть закрыт kill switch'ем"
		case ks:
			return "Интернет закрыт kill switch'ем"
		default:
			return "Kill switch выключен — трафик идёт мимо VPN, с настоящим IP"
		}
	}
	// события — каждые 3 секунды (уведомление не должно отставать от окна),
	// полное состояние — раз в interval
	const eventsEvery = 3 * time.Second
	const recheck = 10 * time.Second
	every := time.Duration(*interval) * time.Second
	var lastFull time.Time
	soon := func() { lastFull = time.Now().Add(recheck - every) } // следующая полная проверка — через recheck
	for {
		if time.Since(lastFull) < every {
			var ev struct {
				Events []gias.Event `json:"events"`
			}
			if c.Get("/api/events", &ev) == nil {
				events(ev.Events)
			}
			time.Sleep(eventsEvery)
			continue
		}
		lastFull = time.Now()
		var s status
		if err := c.Get("/api/status", &s); err != nil {
			switch {
			case svcDown:
			case !svcSuspect:
				svcSuspect = true
				soon()
			default:
				notify("gias не отвечает", "Служба gias не запущена. "+offline(), true)
				svcDown = true
			}
		} else {
			if svcDown {
				notify("gias снова работает", "служба отвечает", false)
			}
			svcDown, svcSuspect = false, false
			ks, ksKnown = s.Services.KillSwitch.Active == "active", true
			var al struct {
				Alert *gias.Alert `json:"alert"`
			}
			if c.Get("/api/recovery", &al) == nil && al.Alert != nil && al.Alert.TS != alertSeen {
				if !s.VPNOff { // VPN выключен — sing-box и не запускается, старая тревога не нужна
					notify("sing-box не запускается", al.Alert.Text+" — откройте gias → «Нет сети?»", true)
				}
				alertSeen = al.Alert.TS
			}
			// выключен намеренно или подписки ещё нет (конфига нет — sing-box и не должен работать) — не тревога
			up := s.Services.SingBox.Active == "active" || s.VPNOff || !s.Configured
			switch {
			case up:
				if sbDown {
					notify("sing-box снова работает", "VPN восстановлен", false)
				}
				sbDown, sbSuspect = false, false
			case sbDown:
			case !sbSuspect:
				sbSuspect = true
				soon()
			default:
				notify("sing-box не работает", offline()+". Служба перезапустит его сама", true)
				sbDown = true
			}
			events(s.Events)
			now := map[string]bool{}
			for _, t := range s.Down {
				now[t] = true
			}
			for _, g := range s.Groups {
				if now[g.Tag] && !down[g.Tag] {
					notify(g.Tag+": нет связи", "Не работают: "+strings.Join(g.Services, ", "), true)
				} else if !now[g.Tag] && down[g.Tag] {
					notify(g.Tag+": восстановлено", strings.Join(g.Services, ", "), false)
				}
			}
			down = now
		}
		time.Sleep(eventsEvery)
	}
}

// ---------------------------------------------------------------- service

func cmdService(args []string) error {
	if err := needAdmin(); err != nil {
		return err
	}
	usage := errors.New("использование: gias service install [--user ИМЯ] | uninstall")
	if len(args) == 0 {
		return usage
	}
	switch args[0] {
	case "install":
		// --user: сразу выдать этому пользователю ключ доступа (окно и установщик ставят службу
		// одним запросом прав администратора)
		var forUser string
		if len(args) == 3 && args[1] == "--user" {
			forUser = args[2]
		} else if len(args) != 1 {
			return usage
		}
		exe, err := os.Executable()
		if err != nil {
			return err
		}
		if err := platform.SecureDir(gias.EtcDir); err != nil {
			return err
		}
		if forUser != "" { // ключ — до запуска службы: она прочитает тот же
			// не вышло (например, нет такого пользователя) — службу всё равно ставим:
			// ключ окно выдаст заново кнопкой «Установить службу»
			if err := cmdToken([]string{"--install-for", forUser}); err != nil {
				out("⚠️  ключ доступа не выдан: " + err.Error())
			}
		}
		if err := platform.InstallService(exe); err != nil {
			return err
		}
		out("служба gias установлена и запущена")
		return nil
	case "uninstall":
		// kill switch — первым и обязательно: на Windows фильтры постоянные, и без программы
		// gias (её удаляют следом) снять их было бы нечем
		if err := platform.NewKillSwitch().Disable(); err != nil {
			return fmt.Errorf("kill switch не снят, служба не удалена: %v", err)
		}
		if err := platform.UninstallService(); err != nil {
			return err
		}
		out("служба gias удалена, kill switch снят")
		return nil
	}
	return usage
}
