package gias

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"gias/internal/core"
	"gias/internal/platform"
)

// ---------------------------------------------------------------- фоновые операции

// Job — одна фоновая операция (обновление и т.п.), вывод копится построчно.
type Job struct {
	ID       int      `json:"id"`
	Title    string   `json:"title"`
	Running  bool     `json:"running"`
	RC       *int     `json:"rc"`
	Lines    []string `json:"lines"`
	Started  int64    `json:"started"`
	Finished *int64   `json:"finished"`
}

type Jobs struct {
	mu  sync.Mutex
	cur *Job
	seq int
}

// Start запускает fn в фоне. Одна операция за раз.
func (j *Jobs) Start(title string, fn func(o Out) error) (*Job, error) {
	j.mu.Lock()
	if j.cur != nil && j.cur.Running {
		t := j.cur.Title
		j.mu.Unlock()
		return nil, failf("уже выполняется: %s", t)
	}
	j.seq++
	job := &Job{ID: j.seq, Title: title, Running: true, Lines: []string{}, Started: time.Now().Unix()}
	j.cur = job
	j.mu.Unlock()
	out := Out{Line: func(s string) {
		log.Print(s)
		j.mu.Lock()
		job.Lines = append(job.Lines, s)
		if len(job.Lines) > 500 {
			job.Lines = job.Lines[len(job.Lines)-500:]
		}
		j.mu.Unlock()
	}}
	go func() {
		rc := 0
		if err := fn(out); err != nil {
			out.Line("✗ " + err.Error())
			rc = 1
		}
		j.mu.Lock()
		now := time.Now().Unix()
		job.Running, job.RC, job.Finished = false, &rc, &now
		j.mu.Unlock()
	}()
	return j.View(), nil
}

// View — копия текущей операции.
func (j *Jobs) View() *Job {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.cur == nil {
		return nil
	}
	c := *j.cur
	c.Lines = append([]string{}, j.cur.Lines...) // пустой журнал — [], а не null: окно перебирает строки
	return &c
}

func (j *Job) Brief() map[string]any {
	if j == nil {
		return nil
	}
	return map[string]any{"id": j.ID, "title": j.Title, "running": j.Running, "rc": j.RC, "started": j.Started, "finished": j.Finished}
}

// ---------------------------------------------------------------- служба

// Alert — тревога: sing-box не запускается с конфигом.
type Alert struct {
	Kind string `json:"kind"`
	Text string `json:"text"`
	TS   int64  `json:"ts"`
}

type Daemon struct {
	core   *core.Core
	ks     platform.KillSwitch
	jobs   Jobs
	clash  clashClient
	token  string
	mu     sync.Mutex
	paused bool // sing-box остановлен намеренно (вход в публичный Wi-Fi)
	next   time.Time
	down   map[string]bool // группы без связи (по двум замерам подряд)
	misses map[string]int
	// сторож
	lastRescue time.Time // последнее обновление из-за группы без связи (не чаще раза в 30 минут)
	events     []Event   // для уведомлений gias watch
	health     *health   // карантин серверов, которые не возят трафик
}

// Event — событие сторожа, о котором стоит уведомить пользователя.
type Event struct {
	TS    int64  `json:"ts"`
	Title string `json:"title"`
	Text  string `json:"text"`
}

func (d *Daemon) event(title, text string) {
	log.Printf("gias: %s — %s", title, text)
	d.mu.Lock()
	d.events = append(d.events, Event{time.Now().UnixNano(), title, text})
	if len(d.events) > 20 {
		d.events = d.events[len(d.events)-20:]
	}
	d.mu.Unlock()
}

func (d *Daemon) eventList() []Event {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]Event{}, d.events...)
}

// active — VPN включён, sing-box работает и не остановлен для входа в Wi-Fi.
func (d *Daemon) active() bool {
	d.mu.Lock()
	paused := d.paused
	d.mu.Unlock()
	return !paused && !VPNOff() && d.core.Running()
}

// setAlert — тревога для окна и сторожа. Та же тревога (служба повторяет запуск sing-box
// каждые 10 секунд) время не меняет: новое время — новое уведомление.
func setAlert(kind, text string) {
	if a := readAlert(); a != nil && a.Kind == kind && a.Text == text {
		return
	}
	writeJSON(AlertPath, Alert{kind, text, time.Now().Unix()}, 0o644)
}

func clearAlert() { os.Remove(AlertPath) }

func readAlert() *Alert {
	var a Alert
	if !readJSON(AlertPath, &a) {
		return nil
	}
	return &a
}

// RunDaemon — служба gias: sing-box, kill switch, обновления, веб-интерфейс.
func RunDaemon() error {
	if !platform.IsAdmin() && platform.Prefix == "" {
		return Fail{"служба работает с правами администратора"}
	}
	log.SetFlags(0)
	if lf := platform.LogFile(); lf != "" && platform.Prefix == "" {
		// служба Windows без консоли: журнал в файл; больше 5 МБ — начать заново
		os.MkdirAll(filepath.Dir(lf), 0o755)
		if fi, err := os.Stat(lf); err == nil && fi.Size() > 5<<20 {
			os.Rename(lf, lf+".old")
		}
		if f, err := os.OpenFile(lf, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644); err == nil {
			log.SetOutput(f)
			log.SetFlags(log.LstdFlags)
		}
	}
	for _, dir := range []string{EtcDir, StateDir, RulesDir} {
		os.MkdirAll(dir, 0o755)
	}
	if err := platform.SecureDir(EtcDir); err != nil {
		log.Printf("⚠️  права на %s: %v", EtcDir, err)
	}
	d := &Daemon{ks: platform.NewKillSwitch(), down: map[string]bool{}, misses: map[string]int{}, health: newHealth()}
	d.core = core.New(func(line string) {
		log.Print("sing-box: " + line)
		d.onSingBoxLine(line)
	})
	var delays map[string]core.Delay
	if readJSON(DelaysPath, &delays) {
		d.core.SeedDelays(delays)
	}
	d.clash = clashClient{ClashSecret()}
	tok, err := EnsureWebToken()
	if err != nil {
		return err
	}
	d.token = tok

	st, _ := LoadSettings()
	if (VPNOff() || !st.KillSwitch) && d.ks.Active() {
		// остался от прошлого запуска (Windows: фильтры постоянные), а сейчас не нужен
		log.Print("gias: kill switch выключен — снимаю оставшиеся правила")
		if err := d.ks.Disable(); err != nil {
			log.Printf("⚠️  kill switch не снялся: %v", err)
		}
	}
	if VPNOff() {
		log.Print("gias: VPN выключен пользователем — туннель и kill switch не поднимаю")
	} else if st.KillSwitch && exists(ConfigPath) && platform.Prefix == "" {
		// сначала закрыть всё, потом поднимать туннель — без окна, в которое уйдёт трафик мимо VPN
		if err := d.ks.Enable(TunName); err != nil {
			log.Printf("⚠️  kill switch не включился: %v", err)
		}
	}
	if !VPNOff() {
		d.startCore()
	}
	d.applySystemDNS() // и снять подмену, оставшуюся от прошлого запуска, если она не нужна
	if platform.SystemDNSSupported {
		go d.watchSystemDNS()
	}
	go d.supervise()
	go d.scheduler()
	go d.watchGroups()
	go d.watchExits()
	if platform.KillSwitchRefresh {
		go d.refreshKillSwitch()
	}

	return platform.Serve(func(stop <-chan struct{}) error {
		errc := make(chan error, 1)
		go func() { errc <- d.serveWeb() }()
		select {
		case <-stop:
			log.Print("gias: остановка")
		case err = <-errc:
		}
		d.saveDelays()
		if platform.SystemDNSActive() { // без службы sing-box не ответит — вернуть прежний DNS
			platform.ClearSystemDNS()
		}
		d.core.Stop() // kill switch остаётся: без службы трафик мимо VPN не уходит
		return err
	})
}

// startCore запускает sing-box с текущим конфигом. Ошибку запоминает как тревогу.
func (d *Daemon) startCore() error {
	cfg, err := os.ReadFile(ConfigPath)
	if err != nil {
		return Fail{"конфига ещё нет — задайте ссылку на подписку в настройках"}
	}
	if err := d.core.Start(cfg); err != nil {
		setAlert("start", "sing-box "+core.Version()+" не запускается с конфигом: "+err.Error())
		return err
	}
	if a := readAlert(); a != nil && a.Kind == "start" {
		clearAlert()
	}
	if d.ks.Active() && !platform.UseMark {
		d.ks.Enable(TunName) // Windows: фильтр туннеля привязан к адаптеру, он новый после перезапуска
	} else if !d.ks.Active() && platform.Prefix == "" && !VPNOff() {
		// первая настройка подписки из окна: при запуске службы конфига ещё не было, kill switch не включался
		d.mu.Lock()
		paused := d.paused
		d.mu.Unlock()
		if st, err := LoadSettings(); err == nil && st.KillSwitch && !paused {
			if err := d.ks.Enable(TunName); err != nil {
				log.Printf("⚠️  kill switch не включился: %v", err)
			}
		}
	}
	return nil
}

// supervise — как Restart=always: если sing-box не работает и не остановлен намеренно — поднять.
func (d *Daemon) supervise() {
	for range time.Tick(10 * time.Second) {
		d.mu.Lock()
		paused := d.paused
		d.mu.Unlock()
		if !paused && !VPNOff() && !d.core.Running() && exists(ConfigPath) {
			d.startCore()
		}
	}
}

// scheduler — обновление подписки каждые 6 часов (первое — через 5 минут после запуска).
func (d *Daemon) scheduler() {
	d.setNext(5 * time.Minute)
	for {
		time.Sleep(time.Until(d.nextTime()))
		if exists(SettingsPath) && !VPNOff() { // выключенный VPN — никаких запросов в сеть
			d.startUpdate("Обновление по расписанию", UpdateOpts{})
		}
		d.setNext(UpdateEvery)
	}
}

func (d *Daemon) setNext(after time.Duration) {
	d.mu.Lock()
	d.next = time.Now().Add(after)
	d.mu.Unlock()
}

func (d *Daemon) nextTime() time.Time {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.next
}

// startUpdate — обновление фоновой операцией; если конфиг изменился — перезапуск sing-box.
func (d *Daemon) startUpdate(title string, opts UpdateOpts) (*Job, error) {
	return d.jobs.Start(title, func(o Out) error {
		changed, err := Update(o, opts)
		if err != nil {
			return err
		}
		d.mu.Lock()
		paused := d.paused
		d.mu.Unlock()
		if paused {
			o.Log("→ sing-box остановлен для входа в Wi-Fi — новый конфиг применится, когда вернёте защиту")
			return nil
		}
		if VPNOff() {
			o.Log("✓ готово. VPN выключен — новый конфиг применится, когда вы его включите")
			return nil
		}
		if changed || !d.core.Running() {
			o.Log("→ перезапускаю sing-box с новым конфигом")
			if err := d.startCore(); err != nil {
				return failf("sing-box не запустился с новым конфигом: %v", err)
			}
		}
		o.Log("✓ готово")
		return nil
	})
}

// watchGroups — раз в минуту: какие группы без связи. «Нет связи» — только два раза подряд:
// после перезапуска первые замеры ещё не готовы, а одиночный сбой — не повод для тревоги.
func (d *Daemon) watchGroups() {
	for range time.Tick(60 * time.Second) {
		d.saveDelays()
		st, ok := LoadState()
		if !ok || !d.core.Running() {
			continue
		}
		p, err := d.clash.proxies()
		if err != nil {
			continue
		}
		var newlyDown []string
		for _, g := range allGroups(st) {
			dead, known := d.clash.groupDead(g, p)
			if !known {
				continue
			}
			d.mu.Lock()
			if dead {
				d.misses[g.Tag]++
			} else {
				d.misses[g.Tag] = 0
			}
			was := d.down[g.Tag]
			d.down[g.Tag] = d.misses[g.Tag] >= 2
			if d.down[g.Tag] && !was {
				newlyDown = append(newlyDown, g.Tag)
			}
			d.mu.Unlock()
		}
		if len(newlyDown) > 0 {
			d.rescue(newlyDown)
		}
	}
}

// saveDelays — запомнить замеры серверов до следующего запуска службы.
func (d *Daemon) saveDelays() {
	if m := d.core.Delays(); len(m) > 0 {
		writeJSON(DelaysPath, m, 0o600)
	}
}

// rescue — в группе не осталось живых серверов: скорее всего, провайдер сменил адреса.
// Скачать подписку сразу, не дожидаясь расписания. Не чаще раза в 30 минут.
func (d *Daemon) rescue(groups []string) {
	if !d.active() || !exists(SettingsPath) {
		return
	}
	d.mu.Lock()
	if time.Since(d.lastRescue) < 30*time.Minute {
		d.mu.Unlock()
		return
	}
	d.mu.Unlock()
	title := "Нет связи в группе " + strings.Join(groups, ", ") + " — обновление подписки"
	if _, err := d.startUpdate(title, UpdateOpts{NoProbe: true}); err != nil {
		return // уже идёт другое обновление — оно и скачает подписку
	}
	d.mu.Lock()
	d.lastRescue = time.Now()
	d.mu.Unlock()
	d.event(strings.Join(groups, ", ")+": обновляю подписку",
		"В группе не отвечает ни один сервер — возможно, провайдер сменил адреса")
}

// watchExits — каждые 15 минут: выходит ли сервер, выбранный сейчас в паре со страной,
// именно в этой стране. Если нет — перепроверить его и пересобрать группы без него.
func (d *Daemon) watchExits() {
	time.Sleep(3 * time.Minute)
	for {
		d.checkExits()
		time.Sleep(15 * time.Minute)
	}
}

func (d *Daemon) checkExits() {
	set, err := LoadSettings()
	if err != nil || !set.Probe || !d.active() {
		return
	}
	if j := d.jobs.View(); j != nil && j.Running {
		return
	}
	st, ok := LoadState()
	if !ok {
		return
	}
	p, err := d.clash.proxies()
	if err != nil {
		return
	}
	want := map[string]string{} // группа → страна
	for _, pair := range set.Pairs {
		if pair.Target.Type == "country" {
			want[targetLabel(pair.Target, st.Subs)] = strings.ToUpper(pair.Target.Value)
		}
	}
	var wrong []string
	for _, g := range groupsLive(st, p) {
		cc, ok := want[g.Tag]
		if !ok || g.Current == nil {
			continue
		}
		dial, ok := d.core.Dialer(*g.Current)
		if !ok {
			continue
		}
		res, ok := traceExit(dial)
		if !ok || res.Exit == cc { // не ответил — не повод для выводов: это дело проверки связи
			continue
		}
		wrong = append(wrong, *g.Current)
		d.event(fmt.Sprintf("%s: сервер выходит в %s %s — заменяю", g.Tag, ccToFlag(res.Exit), res.Exit),
			fmt.Sprintf("«%s» должен выходить в %s, а выходит в %s. Группа переключится на другой сервер.", *g.Current, cc, res.Exit))
	}
	if len(wrong) > 0 {
		d.startUpdate("Сервер пары выходит не в той стране — перепроверка", UpdateOpts{NoProbe: true, Recheck: wrong})
	}
}

func (d *Daemon) downGroups() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := []string{}
	for k, v := range d.down {
		if v {
			out = append(out, k)
		}
	}
	return out
}

// ---------------------------------------------------------------- действия

func (d *Daemon) tunUp(timeout time.Duration) bool {
	end := time.Now().Add(timeout)
	for {
		if d.core.Running() && platform.TunExists(TunName) {
			return true
		}
		if time.Now().After(end) {
			return false
		}
		time.Sleep(500 * time.Millisecond)
	}
}

func (d *Daemon) setKillSwitch(on bool) error {
	if on && VPNOff() {
		return Fail{"VPN выключен — сначала включите его"}
	}
	if on && !platform.TunExists(TunName) {
		return Fail{"sing-box не работает — kill switch оставил бы систему без сети"}
	}
	var err error
	if on {
		err = d.ks.Enable(TunName)
	} else {
		err = d.ks.Disable()
	}
	if err != nil {
		return err
	}
	if st, e := LoadSettings(); e == nil && st.KillSwitch != on {
		st.KillSwitch = on
		SaveSettings(st)
	}
	return nil
}

// wantSystemDNS — нужна ли сейчас подмена DNS (macOS): включена в настройках, VPN работает,
// sing-box и туннель есть. Без sing-box подмена оставила бы систему без DNS.
func (d *Daemon) wantSystemDNS() bool {
	if !platform.SystemDNSSupported || platform.Prefix != "" {
		return false
	}
	st, _ := LoadSettings()
	d.mu.Lock()
	paused := d.paused
	d.mu.Unlock()
	return st.SystemDNS && !VPNOff() && !paused && d.core.Running() && platform.TunExists(TunName) && configHasDNSIn()
}

var (
	sysDNSMu      sync.Mutex
	sysDNSLastErr string
)

// applySystemDNS ставит или снимает подмену DNS по wantSystemDNS. Ошибку пишет в журнал
// один раз, а не при каждой проверке.
func (d *Daemon) applySystemDNS() error {
	if !platform.SystemDNSSupported {
		return nil
	}
	sysDNSMu.Lock()
	defer sysDNSMu.Unlock()
	var err error
	if d.wantSystemDNS() {
		err = platform.SetSystemDNS(SystemDNSAddr)
	} else if platform.SystemDNSActive() {
		err = platform.ClearSystemDNS()
	}
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	if msg != "" && msg != sysDNSLastErr {
		log.Printf("⚠️  DNS через VPN: %s", msg)
	}
	sysDNSLastErr = msg
	return err
}

// watchSystemDNS — раз в 5 секунд: подмену могла переписать система (новая сеть, DHCP),
// а sing-box — остановиться.
func (d *Daemon) watchSystemDNS() {
	for range time.Tick(5 * time.Second) {
		d.applySystemDNS()
	}
}

// setSystemDNS — настройка «DNS через VPN» (macOS).
func (d *Daemon) setSystemDNS(on bool) error {
	if !platform.SystemDNSSupported {
		return Fail{"DNS через VPN нужен только на macOS: здесь DNS и так идёт через туннель"}
	}
	st, err := LoadSettings()
	if err != nil {
		return err
	}
	changed := st.SystemDNS != on
	if changed {
		st.SystemDNS = on
		if err := SaveSettings(st); err != nil {
			return err
		}
	}
	// выключение: подмена снимается сразу; включение: подмена встанет, когда sing-box
	// с приёмом DNS перезапустится (проверка раз в 5 секунд)
	if err := d.applySystemDNS(); err != nil {
		return Fail{err.Error()}
	}
	if changed || on && !configHasDNSIn() {
		if _, err := d.startUpdate("DNS через VPN: сборка конфига", UpdateOpts{NoProbe: true, Offline: true}); err != nil {
			return err
		}
	}
	return nil
}

// vpnOff — выключить VPN: остановить sing-box, снять kill switch, запомнить (до включения).
// Настройка kill switch не меняется — при включении VPN он вернётся, как был.
func (d *Daemon) vpnOff() error {
	if err := os.WriteFile(VPNOffPath, nil, 0o644); err != nil {
		return err
	}
	if err := d.ks.Disable(); err != nil { // сначала kill switch: без sing-box он оставил бы без сети
		return err
	}
	d.core.Stop()
	d.mu.Lock()
	d.paused = false
	d.down, d.misses = map[string]bool{}, map[string]int{}
	d.mu.Unlock()
	d.applySystemDNS() // VPN выключен — прежний DNS
	return nil
}

// vpnOn — включить VPN: kill switch (если включён в настройках), затем sing-box.
func (d *Daemon) vpnOn() error {
	if !exists(ConfigPath) {
		return Fail{"конфига ещё нет — задайте ссылку на подписку в настройках"}
	}
	os.Remove(VPNOffPath)
	d.mu.Lock()
	d.paused = false
	d.mu.Unlock()
	st, _ := LoadSettings()
	if st.KillSwitch && platform.Prefix == "" {
		if err := d.ks.Enable(TunName); err != nil {
			return failf("kill switch не включился: %v", err)
		}
	}
	if err := d.startCore(); err != nil {
		return failf("sing-box не запустился: %v", err)
	}
	if !d.tunUp(15 * time.Second) {
		return Fail{"sing-box запущен, но туннель не поднялся — смотрите «Нет сети?»"}
	}
	d.applySystemDNS()
	return nil
}

// wifiLogin — сеть со страницей входа: VPN не пробьётся, пока не войдёте.
func (d *Daemon) wifiLogin() (string, error) {
	d.mu.Lock()
	d.paused = true
	d.mu.Unlock()
	if err := d.ks.Disable(); err != nil {
		return "", err
	}
	d.core.Stop()
	d.applySystemDNS() // страница входа в Wi-Fi работает через DNS этой сети
	return "Защита снята до входа в сеть: kill switch и sing-box остановлены. Откройте в браузере " +
		"http://neverssl.com — появится страница входа в Wi-Fi. Затем нажмите «Вернуть защиту».", nil
}

func (d *Daemon) protect() (string, error) {
	d.mu.Lock()
	d.paused = false
	d.mu.Unlock()
	if !d.core.Running() {
		d.startCore()
	}
	if !d.tunUp(15 * time.Second) {
		return "", Fail{"sing-box не поднялся — kill switch не включаю, чтобы не оставить без сети. Смотрите журнал ниже."}
	}
	if err := d.setKillSwitch(true); err != nil {
		return "", err
	}
	return "Защита возвращена: sing-box работает, kill switch включён.", nil
}

func (d *Daemon) restart() error {
	if VPNOff() {
		return Fail{"VPN выключен — сначала включите его"}
	}
	d.mu.Lock()
	d.paused = false
	d.mu.Unlock()
	return d.startCore()
}

// ---------------------------------------------------------------- «Нет сети?»

func (d *Daemon) recoveryInfo() map[string]any {
	running := d.core.Running()
	sb := "inactive"
	if running {
		sb = "active"
	}
	ks := "inactive"
	if d.ks.Active() {
		ks = "active"
	}
	var cfgErr any
	if !running && d.core.LastError() != "" {
		cfgErr = d.core.LastError()
	}
	var sub any
	if set, err := LoadSettings(); err == nil { // самая свежая сохранённая копия подписок
		var newest int64
		for _, x := range set.Subscriptions {
			if t := mtime(subCachePath(x.ID)); t > newest {
				newest = t
			}
		}
		if newest != 0 {
			sub = newest
		}
	}
	var al any
	if a := readAlert(); a != nil {
		al = a
	}
	var wifi any
	if n := platform.ActiveNetwork(TunName); n != nil {
		wifi = n
	}
	return map[string]any{
		"version": core.Version(), "gias_version": Version, "prev": nil, "pkg": nil, "rollback_cmd": nil,
		"sing_box": sb, "tun": platform.TunExists(TunName), "killswitch": ks,
		"killswitch_how": d.ks.Describe(), "config_error": cfgErr, "alert": al, "sub_cache": sub,
		"journal": d.core.Logs(12), "wifi": wifi, "vpn_off": VPNOff(),
		"os": runtime.GOOS, // команды «если окно не открывается» — для этой системы
	}
}

// refreshKillSwitch — macOS: правила kill switch пропускают DNS к серверам из настроек
// сети, а они меняются со сменой сети. Пока kill switch включён — держать их свежими
// (перезагружаются, только если изменились).
func (d *Daemon) refreshKillSwitch() {
	for range time.Tick(10 * time.Second) {
		if platform.Prefix == "" && !VPNOff() && d.ks.Active() {
			if err := d.ks.Enable(TunName); err != nil {
				log.Printf("⚠️  kill switch не обновился: %v", err)
			}
		}
	}
}
