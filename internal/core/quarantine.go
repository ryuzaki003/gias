package core

// Карантин сервера: автовыбор (urltest) его не выбирает, пока карантин не кончится.
//
// sing-box выбирает сервер по общему хранилищу замеров. Удалить замер мало: через полминуты
// плановый замер вернёт сервер (он может отвечать на пробную ссылку, но не возить трафик),
// и группа тут же на него переключится, оборвав соединения. Поэтому серверу записывается
// замер-заглушка: задержка 60000 мс, время — конец карантина. С ней сервер:
//   - не выбирается, пока есть хоть один живой сервер (а если живых нет — выбирается: лучше
//     сомнительный сервер, чем никакого);
//   - не перемеряется по расписанию: замер «из будущего» sing-box считает свежим.
// Через полминуты после конца карантина плановый замер перезапишет заглушку настоящим числом.
// Принудительный замер («Перемерить») заглушку затирает — сторож ставит её обратно.

import (
	"context"
	"slices"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/urltest"
	"github.com/sagernet/sing/common/observable"
)

// QuarantineDelay — задержка в замере-заглушке. Настоящий замер такой не бывает (sing-box
// обрывает его через 15 с), поэтому по ней заглушку и узнают. Не 65535: sing-box сравнивает
// «задержка + допуск» в uint16, и 65535 + 150 переполнилось бы в 149 — сервер в карантине
// оказался бы самым быстрым. 60000 оставляет запас для допуска до 5535 мс.
const QuarantineDelay = 60000

// urlTestGroup — автовыбор sing-box (group.URLTest): члены и «выбрать заново сейчас».
type urlTestGroup interface {
	All() []string
	PerformUpdateCheck()
}

// Quarantine — не выбирать сервер tag до until. Повторный вызов продлевает или сокращает срок.
func (c *Core) Quarantine(tag string, until time.Time) {
	c.qmu.Lock()
	if c.quar == nil {
		c.quar = map[string]time.Time{}
	}
	c.quar[tag] = until
	c.qmu.Unlock()
	c.applyQuarantine()
}

// Release — снять карантин сейчас: заглушка стирается, сервер перемерят в ближайший замер.
func (c *Core) Release(tag string) {
	c.qmu.Lock()
	delete(c.quar, tag)
	c.qmu.Unlock()
	c.mu.Lock()
	h := c.history
	c.mu.Unlock()
	if h != nil {
		if old := h.LoadURLTestHistory(tag); old != nil && old.Delay == QuarantineDelay {
			h.DeleteURLTestHistory(tag)
		}
	}
}

// Quarantined — серверы в карантине и до какого времени.
func (c *Core) Quarantined() map[string]time.Time {
	c.qmu.Lock()
	defer c.qmu.Unlock()
	out := map[string]time.Time{}
	now := time.Now()
	for tag, until := range c.quar {
		if until.After(now) {
			out[tag] = until
		} else {
			delete(c.quar, tag)
		}
	}
	return out
}

// Selected — какой сервер выбрал сейчас автовыбор group ("" — нет такой группы или выбора).
func (c *Core) Selected(group string) string {
	c.mu.Lock()
	inst := c.inst
	c.mu.Unlock()
	if inst == nil {
		return ""
	}
	ob, ok := inst.Outbound().Outbound(group)
	if !ok {
		return ""
	}
	g, ok := ob.(interface {
		Selected(network string) adapter.Outbound
	})
	if !ok {
		return ""
	}
	if s := g.Selected("tcp"); s != nil {
		return s.Tag()
	}
	return ""
}

// applyQuarantine ставит заглушки серверам в карантине и, если что-то поменялось,
// просит группы с этими серверами выбрать заново (переключение — сразу, не через минуту).
func (c *Core) applyQuarantine() {
	c.mu.Lock()
	inst, h := c.inst, c.history
	c.mu.Unlock()
	if inst == nil || h == nil {
		return
	}
	var changed []string
	for tag, until := range c.Quarantined() {
		old := h.LoadURLTestHistory(tag)
		if old != nil && old.Delay == QuarantineDelay && old.Time.Equal(until) {
			continue
		}
		h.StoreURLTestHistory(tag, &adapter.URLTestHistory{Time: until, Delay: QuarantineDelay})
		changed = append(changed, tag)
	}
	if len(changed) == 0 {
		return
	}
	for _, ob := range inst.Outbound().Outbounds() {
		g, ok := ob.(urlTestGroup)
		if !ok {
			continue
		}
		if slices.ContainsFunc(g.All(), func(m string) bool { return slices.Contains(changed, m) }) {
			g.PerformUpdateCheck()
		}
	}
}

// guardQuarantine — после каждого обновления замеров вернуть заглушки, если их затёр
// принудительный замер. Свои же записи сторож узнаёт и второй раз не пишет.
func (c *Core) guardQuarantine(ctx context.Context, h *urltest.HistoryStorage) {
	sub := observable.NewSubscriber[struct{}](1)
	h.AddUpdateHook(sub)
	ch, done := sub.Subscription()
	defer sub.Close()
	for {
		select {
		case <-ctx.Done():
			return
		case <-done:
			return
		case <-ch:
			c.applyQuarantine()
		}
	}
}

// ---------------------------------------------------------------- замеры между запусками

// Delay — замер сервера (как его хранит sing-box), для сохранения между запусками.
type Delay struct {
	Time  time.Time `json:"time"`
	Delay uint16    `json:"delay"`
}

// Delays — последние замеры серверов работающего sing-box (без заглушек карантина).
func (c *Core) Delays() map[string]Delay {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.delaysLocked()
}

func (c *Core) delaysLocked() map[string]Delay {
	out := map[string]Delay{}
	if c.inst == nil || c.history == nil {
		return out
	}
	for _, tag := range allTags(c.inst) {
		if h := c.history.LoadURLTestHistory(tag); h != nil && h.Delay != QuarantineDelay {
			out[tag] = Delay{h.Time, h.Delay}
		}
	}
	return out
}

// allTags — теги исходящих и endpoint'ов (серверы AmneziaWG — endpoint'ы, в Outbounds() их нет).
func allTags(inst *box.Box) []string {
	var tags []string
	for _, ob := range inst.Outbound().Outbounds() {
		tags = append(tags, ob.Tag())
	}
	for _, ep := range inst.Endpoint().Endpoints() {
		tags = append(tags, ep.Tag())
	}
	return tags
}

// SeedDelays — замеры, с которыми стартует следующий sing-box: автовыбор сразу берёт
// лучший известный сервер, а не первый по списку, пока идёт первый замер (до минуты).
// Перезапуск внутри службы переносит замеры сам; это — для запуска службы.
func (c *Core) SeedDelays(m map[string]Delay) {
	c.mu.Lock()
	c.seed = m
	c.mu.Unlock()
}

func seedHistory(h *urltest.HistoryStorage, m map[string]Delay) {
	stored := map[string]*adapter.URLTestHistory{}
	for tag, d := range m {
		if d.Delay > 0 && d.Delay != QuarantineDelay {
			stored[tag] = &adapter.URLTestHistory{Time: d.Time, Delay: d.Delay}
		}
	}
	h.UpdateURLTestHistory(stored, nil)
}
