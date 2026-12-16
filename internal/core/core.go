// Package core — встроенный sing-box: основной экземпляр (TUN, маршрутизация) и временные
// экземпляры для проверки серверов. sing-box собран внутрь gias, поэтому его версия
// зафиксирована и не меняется от обновлений системы.
package core

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"gias/internal/core/awg"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/common/srs"
	"github.com/sagernet/sing-box/common/urltest"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/experimental/deprecated"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"
)

// Version — версия встроенного sing-box.
func Version() string { return C.Version }

// baseContext — контекст sing-box со всеми типами, как include.Context, плюс свой endpoint
// amneziawg. Registry создаются заново на каждый экземпляр (основной, временные, Check).
func baseContext() context.Context {
	ctx := service.ContextWith(context.Background(), deprecated.NewStderrManager(log.StdLogger()))
	endpoints := include.EndpointRegistry()
	awg.Register(endpoints)
	return box.Context(ctx, include.InboundRegistry(), include.OutboundRegistry(), endpoints,
		include.DNSTransportRegistry(), include.ServiceRegistry(), include.CertificateProviderRegistry())
}

func parse(ctx context.Context, cfg []byte) (option.Options, error) {
	return json.UnmarshalExtendedContext[option.Options](ctx, cfg)
}

var ansi = regexp.MustCompile(`\x1b\[[0-9;]*m`)

// Clean убирает цветовые коды из сообщений sing-box.
func Clean(s string) string { return strings.TrimSpace(ansi.ReplaceAllString(s, "")) }

// Check проверяет конфиг так же, как `sing-box check`: разбирает и создаёт экземпляр, не запуская.
func Check(cfg []byte) error {
	ctx, cancel := context.WithCancel(baseContext())
	defer cancel()
	opts, err := parse(ctx, cfg)
	if err != nil {
		return fmt.Errorf("%s", Clean(err.Error()))
	}
	inst, err := box.New(box.Options{Context: ctx, Options: opts})
	if err != nil {
		return fmt.Errorf("%s", Clean(err.Error()))
	}
	inst.Close()
	return nil
}

// ---------------------------------------------------------------- журнал

type ring struct {
	mu    sync.Mutex
	lines []string
	tee   func(string)
}

func (r *ring) WriteMessage(level log.Level, msg string) {
	if level > log.LevelWarn { // как в конфиге: только предупреждения и ошибки
		return
	}
	r.add(time.Now().Format("15:04:05") + " " + Clean(msg))
}

func (r *ring) add(line string) {
	r.mu.Lock()
	r.lines = append(r.lines, line)
	if len(r.lines) > 300 {
		r.lines = r.lines[len(r.lines)-300:]
	}
	tee := r.tee
	r.mu.Unlock()
	if tee != nil {
		tee(line)
	}
}

func (r *ring) tail(n int) []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if n > len(r.lines) {
		n = len(r.lines)
	}
	return append([]string(nil), r.lines[len(r.lines)-n:]...)
}

// ---------------------------------------------------------------- основной экземпляр

// Core — основной sing-box. Безопасен для вызова из разных горутин.
type Core struct {
	// op — запуск и остановка по очереди; mu — только поля. Запуск и остановка sing-box
	// могут идти секундами (на macOS — туннель и маршруты), и всё это время служба должна
	// отвечать окну: состояние читается под mu, который на это время не держится.
	op      sync.Mutex
	mu      sync.Mutex
	inst    *box.Box
	cancel  context.CancelFunc
	started time.Time
	lastErr string
	log     ring
	history *urltest.HistoryStorage // замеры автовыбора работающего экземпляра
	seed    map[string]Delay        // замеры для следующего запуска (SeedDelays, перезапуск)

	qmu  sync.Mutex
	quar map[string]time.Time // карантин: сервер → до какого времени (переживает перезапуск sing-box)
}

func New(tee func(string)) *Core { return &Core{log: ring{tee: tee}} }

// Start запускает sing-box с конфигом (если уже работает — перезапускает).
func (c *Core) Start(cfg []byte) error {
	c.op.Lock()
	defer c.op.Unlock()
	c.stop()
	c.mu.Lock()
	seed := c.seed
	c.mu.Unlock()
	ctx, cancel := context.WithCancel(baseContext())
	// своё хранилище замеров: через него ставится карантин серверов
	history := urltest.NewHistoryStorage()
	seedHistory(history, seed) // последние известные замеры: сразу выбрать лучший сервер
	ctx = service.ContextWithPtr(ctx, history)
	opts, err := parse(ctx, cfg)
	if err == nil {
		var inst *box.Box
		inst, err = box.New(box.Options{Context: ctx, Options: opts, PlatformLogWriter: &c.log})
		if err == nil {
			if err = inst.Start(); err != nil {
				closeSlow(inst, &c.log)
			} else {
				c.mu.Lock()
				c.inst, c.cancel, c.started, c.lastErr, c.history = inst, cancel, time.Now(), "", history
				c.mu.Unlock()
				c.log.add("gias: sing-box " + Version() + " запущен")
				go c.guardQuarantine(ctx, history)
				// карантин, назначенный до перезапуска, действует и в новом экземпляре
				go c.applyQuarantine()
				return nil
			}
		}
	}
	cancel()
	c.mu.Lock()
	c.lastErr = Clean(err.Error())
	msg := c.lastErr
	c.mu.Unlock()
	c.log.add("gias: sing-box не запустился: " + msg)
	return fmt.Errorf("%s", msg)
}

// stop — остановить работающий экземпляр (вызывать под op). Состояние меняется сразу,
// а сама остановка идёт без mu.
func (c *Core) stop() {
	c.mu.Lock()
	inst, cancel := c.inst, c.cancel
	if inst != nil {
		c.seed = c.delaysLocked() // следующему запуску — замеры этого
		c.inst, c.cancel, c.history = nil, nil, nil
	}
	c.mu.Unlock()
	if inst == nil {
		return
	}
	closeSlow(inst, &c.log)
	cancel()
	c.log.add("gias: sing-box остановлен")
}

// closeSlow закрывает sing-box; если это затянулось — пишет в журнал (для разбора).
func closeSlow(inst *box.Box, l *ring) {
	done := make(chan struct{})
	go func() {
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			l.add("gias: sing-box останавливается дольше 5 секунд…")
		}
	}()
	t := time.Now()
	inst.Close()
	close(done)
	if d := time.Since(t); d > 5*time.Second {
		l.add(fmt.Sprintf("gias: sing-box остановился за %.0f с", d.Seconds()))
	}
}

func (c *Core) Stop() {
	c.op.Lock()
	defer c.op.Unlock()
	c.stop()
}

func (c *Core) Running() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.inst != nil
}

// LastError — почему sing-box не запустился в последний раз ("" — запустился).
func (c *Core) LastError() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.lastErr
}

func (c *Core) Started() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.started
}

func (c *Core) Logs(n int) []string { return c.log.tail(n) }

// ---------------------------------------------------------------- временный экземпляр

// Temp — sing-box без TUN: только исходящие подключения. Для проверки серверов
// и скачивания через VPN, когда основной sing-box не работает.
type Temp struct {
	inst   *box.Box
	cancel context.CancelFunc
}

func StartTemp(cfg []byte) (*Temp, error) {
	ctx, cancel := context.WithCancel(baseContext())
	opts, err := parse(ctx, cfg)
	if err != nil {
		cancel()
		return nil, err
	}
	if opts.Log == nil {
		opts.Log = &option.LogOptions{}
	}
	opts.Log.Disabled = true
	inst, err := box.New(box.Options{Context: ctx, Options: opts})
	if err != nil {
		cancel()
		return nil, fmt.Errorf("%s", Clean(err.Error()))
	}
	if err := inst.Start(); err != nil {
		inst.Close()
		cancel()
		return nil, fmt.Errorf("%s", Clean(err.Error()))
	}
	return &Temp{inst: inst, cancel: cancel}, nil
}

// DialFunc — функция подключения через исходящий tag (для http.Transport).
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// Dialer — подключение через исходящий tag работающего sing-box (в обход туннеля, как сам sing-box).
func (c *Core) Dialer(tag string) (DialFunc, bool) {
	c.mu.Lock()
	inst := c.inst
	c.mu.Unlock()
	if inst == nil {
		return nil, false
	}
	ob, ok := inst.Outbound().Outbound(tag)
	if !ok {
		return nil, false
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		return ob.DialContext(ctx, network, M.ParseSocksaddr(addr))
	}, true
}

func (t *Temp) Dialer(tag string) (DialFunc, bool) {
	ob, ok := t.inst.Outbound().Outbound(tag)
	if !ok {
		return nil, false
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		return ob.DialContext(ctx, network, M.ParseSocksaddr(addr))
	}, true
}

func (t *Temp) Close() {
	t.inst.Close()
	t.cancel()
}

// CompileRuleSet пишет бинарный rule-set (.srs) из списков доменов и адресов.
func CompileRuleSet(path string, domain, suffix, keyword, regex, cidr []string) error {
	rule := option.HeadlessRule{Type: C.RuleTypeDefault, DefaultOptions: option.DefaultHeadlessRule{
		Domain: domain, DomainSuffix: suffix, DomainKeyword: keyword, DomainRegex: regex, IPCIDR: cidr,
	}}
	f, err := os.CreateTemp(filepath.Dir(path), ".*.srs")
	if err != nil {
		return err
	}
	err = srs.Write(f, option.PlainRuleSet{Rules: []option.HeadlessRule{rule}}, C.RuleSetVersion3)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		os.Chmod(f.Name(), 0o644)
		err = os.Rename(f.Name(), path)
	}
	if err != nil {
		os.Remove(f.Name())
	}
	return err
}
