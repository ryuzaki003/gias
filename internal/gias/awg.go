package gias

// Серверы AmneziaWG: профиль .conf ([Interface] + [Peer]) и ссылка vpn:// из Amnezia.
// В конфиге sing-box такой сервер — endpoint amneziawg (internal/core/awg), а не outbound:
// он кладётся в секцию endpoints, но по тегу работает так же — в группах, парах, проверках.

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"gias/internal/core/awg"
)

// AWGType — тип сервера AmneziaWG в конфиге sing-box.
const AWGType = awg.Type

// isEndpoint — сервер живёт в секции endpoints конфига sing-box, а не в outbounds.
func isEndpoint(ob Obj) bool { return ds(ob["type"]) == AWGType }

// placeServers раскладывает объекты серверов по секциям конфига sing-box:
// AmneziaWG — в endpoints, остальные — в outbounds (после extra).
func placeServers(cfg Obj, extra []any, obs []Obj) Obj {
	outbounds := append([]any{}, extra...)
	var endpoints []any
	for _, ob := range obs {
		if isEndpoint(ob) {
			endpoints = append(endpoints, ob)
		} else {
			outbounds = append(outbounds, ob)
		}
	}
	cfg["outbounds"] = outbounds
	if len(endpoints) > 0 {
		cfg["endpoints"] = endpoints
	}
	return cfg
}

func serverObjs(servers []*Server) []Obj {
	out := make([]Obj, 0, len(servers))
	for _, s := range servers {
		out = append(out, s.Outbound)
	}
	return out
}

// awgPeer — пир сервера AmneziaWG (nil — не AmneziaWG).
func awgPeer(ob Obj) Obj {
	if !isEndpoint(ob) {
		return nil
	}
	return dm(firstOr(ob["peers"], Obj{}))
}

// obServer — адрес и порт сервера: у outbound — server/server_port, у AmneziaWG — в пире.
func obServer(ob Obj) (string, string) {
	if p := awgPeer(ob); p != nil {
		return ds(p["address"]), ds(p["port"])
	}
	return ds(ob["server"]), ds(ob["server_port"])
}

// ---------------------------------------------------------------- .conf

var confSectionRe = regexp.MustCompile(`^\s*\[(\w+)\]\s*$`)

// isConf — текст похож на профиль WireGuard/AmneziaWG.
func isConf(text string) bool {
	for _, line := range strings.Split(text, "\n") {
		if m := confSectionRe.FindStringSubmatch(line); m != nil {
			return strings.EqualFold(m[1], "Interface")
		}
	}
	return false
}

// интерфейс .conf → опция endpoint'а: целые, диапазоны, строки
var (
	awgIntKeys   = map[string]string{"jc": "jc", "jmin": "jmin", "jmax": "jmax", "s1": "s1", "s2": "s2", "s3": "s3", "s4": "s4"}
	awgRangeKeys = map[string]string{"h1": "h1", "h2": "h2", "h3": "h3", "h4": "h4",
		"contentpaddingaddition": "content_padding_addition", "rekeyaftertime": "rekey_after_time",
		"rekeytimeout": "rekey_timeout", "rejectaftertime": "reject_after_time",
		"keepalivetimeout": "keepalive_timeout", "maxhandshakeattempts": "max_handshake_attempts"}
	awgStrKeys  = map[string]string{"i1": "i1", "i2": "i2", "i3": "i3", "i4": "i4", "i5": "i5"}
	awgBoolKeys = map[string]string{"randomtrailers": "random_trailers", "disablecookies": "disable_cookies"}
	// поля wg-quick, которые к встроенному клиенту не относятся: адресами, маршрутами
	// и DNS распоряжается gias
	confIgnored = map[string]bool{"dns": true, "listenport": true, "table": true, "fwmark": true, "saveconfig": true}
	confScripts = map[string]bool{"preup": true, "postup": true, "predown": true, "postdown": true}
)

var rangeRe = regexp.MustCompile(`^\d{1,10}(-\d{1,10})?$`)

func confBool(v string) (bool, error) {
	switch strings.ToLower(v) {
	case "1", "true", "on", "yes":
		return true, nil
	case "", "0", "false", "off", "no":
		return false, nil
	}
	return false, fmt.Errorf("ожидается on/off")
}

// splitList — «a, b,c» → [a b c]
func splitList(v string) []string {
	var out []string
	for _, x := range strings.Split(v, ",") {
		if x = strings.TrimSpace(x); x != "" {
			out = append(out, x)
		}
	}
	return out
}

func prefixes(v string, field string) ([]any, error) {
	var out []any
	for _, x := range splitList(v) {
		if !strings.Contains(x, "/") {
			if a, err := netip.ParseAddr(x); err == nil {
				x = netip.PrefixFrom(a, a.BitLen()).String()
			}
		}
		p, err := netip.ParsePrefix(x)
		if err != nil {
			return nil, fmt.Errorf("%s: неверный адрес «%s»", field, x)
		}
		out = append(out, p.String())
	}
	return out, nil
}

// fromConf — профиль .conf → название и endpoint amneziawg. Название — из первой строки-
// комментария до [Interface] («# Мой сервер»), иначе адрес сервера.
func fromConf(text string) (string, Obj, error) {
	ob := Obj{"type": AWGType}
	peer := Obj{}
	section, name := "", ""
	peers := 0
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(strings.TrimSuffix(raw, "\r"))
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			if section == "" && name == "" {
				c := strings.TrimSpace(strings.TrimLeft(line, "#; "))
				if k, v, ok := strings.Cut(c, "="); ok && strings.EqualFold(strings.TrimSpace(k), "name") {
					c = strings.TrimSpace(v)
				}
				name = c
			}
			continue
		}
		if m := confSectionRe.FindStringSubmatch(line); m != nil {
			section = strings.ToLower(m[1])
			switch section {
			case "interface":
			case "peer":
				if peers++; peers > 1 {
					return "", nil, Fail{"несколько [Peer] — поддерживается профиль с одним сервером"}
				}
			default:
				return "", nil, failf("неизвестная секция [%s]", m[1])
			}
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return "", nil, failf("строка без «=» в секции [%s]", section)
		}
		field := strings.TrimSpace(k)
		key := strings.ToLower(field)
		v = strings.TrimSpace(v)
		if i := strings.Index(v, "#"); i >= 0 && key != "i1" && key != "i2" && key != "i3" && key != "i4" && key != "i5" {
			v = strings.TrimSpace(v[:i]) // комментарий в конце строки (как в wg-quick)
		}
		switch section {
		case "interface":
			if err := confInterface(ob, field, key, v); err != nil {
				return "", nil, err
			}
		case "peer":
			if err := confPeer(peer, field, key, v); err != nil {
				return "", nil, err
			}
		default:
			return "", nil, Fail{"поле до секции [Interface]"}
		}
	}
	if ds(ob["private_key"]) == "" {
		return "", nil, Fail{"нет PrivateKey"}
	}
	if ob["address"] == nil {
		return "", nil, Fail{"нет Address"}
	}
	if peers == 0 {
		return "", nil, Fail{"нет секции [Peer]"}
	}
	if ds(peer["public_key"]) == "" || ds(peer["address"]) == "" {
		return "", nil, Fail{"в [Peer] нет PublicKey или Endpoint"}
	}
	if peer["allowed_ips"] == nil {
		return "", nil, Fail{"в [Peer] нет AllowedIPs"}
	}
	if ob["mtu"] == nil {
		ob["mtu"] = 1376 // как у клиента Amnezia на компьютере
	}
	ob["peers"] = []any{peer}
	if name == "" {
		name = ds(peer["address"])
	}
	return name, ob, nil
}

func confInterface(ob Obj, field, key, v string) error {
	if confScripts[key] {
		return failf("%s: профиль запускает команды — такие не принимаются", field)
	}
	if confIgnored[key] || v == "" {
		return nil // пустое значение — как будто поля нет (так пишет шаблон Amnezia)
	}
	switch key {
	case "privatekey":
		ob["private_key"] = v
	case "address":
		p, err := prefixes(v, field)
		if err != nil {
			return err
		}
		ob["address"] = p
	case "mtu":
		n, err := strconv.Atoi(v)
		if err != nil || n < 576 || n > 65535 {
			return failf("MTU: неверное значение")
		}
		ob["mtu"] = n
	case "headerprotectionkey":
		ob["header_protection_key"] = v
	default:
		if o, ok := awgIntKeys[key]; ok {
			n, err := strconv.ParseUint(v, 10, 32)
			if err != nil {
				return failf("%s: нужно целое число", field)
			}
			ob[o] = int(n)
		} else if o, ok := awgRangeKeys[key]; ok {
			if !rangeRe.MatchString(v) || !awg.Range(v).Valid() {
				return failf("%s: нужно число или диапазон a-b", field)
			}
			ob[o] = v
		} else if o, ok := awgStrKeys[key]; ok {
			ob[o] = v
		} else if o, ok := awgBoolKeys[key]; ok {
			b, err := confBool(v)
			if err != nil {
				return failf("%s: %v", field, err)
			}
			if b {
				ob[o] = true
			}
		} else {
			return failf("поле %s не поддерживается", field)
		}
	}
	return nil
}

func confPeer(peer Obj, field, key, v string) error {
	if v == "" {
		return nil
	}
	switch key {
	case "publickey":
		peer["public_key"] = v
	case "presharedkey":
		peer["pre_shared_key"] = v
	case "endpoint":
		host, port, err := net.SplitHostPort(v)
		n, perr := strconv.Atoi(port)
		if err != nil || perr != nil || n < 1 || n > 65535 || host == "" {
			return failf("Endpoint: нужен адрес:порт")
		}
		peer["address"], peer["port"] = host, n
	case "allowedips":
		p, err := prefixes(v, field)
		if err != nil {
			return err
		}
		peer["allowed_ips"] = p
	case "persistentkeepalive":
		if strings.EqualFold(v, "off") {
			v = "0"
		}
		if !rangeRe.MatchString(v) || !awg.Range(v).Valid() {
			return failf("PersistentKeepalive: нужно число или диапазон a-b")
		}
		if v != "0" {
			peer["persistent_keepalive_interval"] = v
		}
	default:
		return failf("поле %s в [Peer] не поддерживается", field)
	}
	return nil
}

// ---------------------------------------------------------------- vpn:// (Amnezia)

// fromAmneziaVPN — ссылка vpn:// клиента Amnezia: base64url(qCompress(JSON)), где qCompress —
// 4 байта длины (big-endian) и поток zlib; бывает и без сжатия. Внутри — либо готовый
// профиль .conf, либо конфиг Amnezia: containers[].awg.last_config — JSON-строка, где
// config — профиль .conf клиента (amnezia-client: ImportController, AwgProtocolConfig).
func fromAmneziaVPN(rest string) (string, Obj, error) {
	body, _, _ := strings.Cut(rest, "#")
	raw, err := b64decodeAny(strings.TrimSpace(body))
	if err != nil {
		return "", nil, Fail{"ссылка vpn:// не разобрана (не base64)"}
	}
	data := raw
	if len(raw) > 4 {
		if z, err := zlib.NewReader(bytes.NewReader(raw[4:])); err == nil {
			if out, err := io.ReadAll(io.LimitReader(z, 1<<20)); err == nil &&
				uint32(len(out)) == binary.BigEndian.Uint32(raw[:4]) {
				data = out
			}
		}
	}
	text := string(data)
	if isConf(text) {
		return fromConf(text)
	}
	var cfg Obj
	if json.Unmarshal(data, &cfg) != nil {
		return "", nil, Fail{"ссылка vpn:// не разобрана"}
	}
	if cfg["api_key"] != nil || cfg["auth_data"] != nil || cfg["api_config"] != nil {
		return "", nil, Fail{"ключ vpn:// от сервиса Amnezia — его настройки выдаёт сервис Amnezia, подключайте через приложение Amnezia"}
	}
	var lastErr error = Fail{"в ссылке vpn:// нет профиля AmneziaWG или WireGuard (поддерживаются только они)"}
	def := ds(cfg["defaultContainer"])
	containers := da(cfg["containers"])
	// контейнер по умолчанию — первым
	for i, c := range containers {
		if ds(dm(c)["container"]) == def && i > 0 {
			containers = append([]any{c}, append(append([]any{}, containers[:i]...), containers[i+1:]...)...)
			break
		}
	}
	for _, c := range containers {
		cm := dm(c)
		var proto Obj
		switch ds(cm["container"]) {
		case "amnezia-awg", "amnezia-awg2":
			proto = dm(cm["awg"])
		case "amnezia-wireguard":
			proto = dm(cm["wireguard"])
		default:
			continue
		}
		var last Obj
		if json.Unmarshal([]byte(ds(proto["last_config"])), &last) != nil {
			lastErr = Fail{"в ссылке vpn:// нет настроек клиента (last_config)"}
			continue
		}
		conf := ds(last["config"])
		if !isConf(conf) {
			lastErr = Fail{"в ссылке vpn:// нет профиля клиента"}
			continue
		}
		name, ob, err := fromConf(conf)
		if err != nil {
			lastErr = err
			continue
		}
		// в профиле Amnezia бывают подстановки ($SERVER_IP_ADDRESS…): адрес и порт — из настроек
		peer := awgPeer(ob)
		if h := or(ds(last["hostName"]), ds(cfg["hostName"])); h != "" && strings.Contains(ds(peer["address"]), "$") {
			peer["address"] = h
		}
		if d := strings.TrimSpace(ds(cfg["description"])); d != "" {
			name = d
		}
		return name, ob, nil
	}
	return "", nil, lastErr
}

// ---------------------------------------------------------------- свои серверы: записи

// splitEntries — текст своих серверов → записи: ссылка — одна строка, профиль .conf —
// от [Interface] до следующей ссылки или следующего профиля. Комментарии прямо перед
// [Interface] («# Мой сервер») относятся к нему — это его название.
func splitEntries(text string) []string {
	var out, conf, held, pending []string // held — пустые строки и комментарии внутри профиля
	flush := func() {
		if len(conf) > 0 {
			out = append(out, strings.TrimSpace(strings.Join(conf, "\n")))
		}
		conf, held = nil, nil
	}
	isComment := func(l string) bool { return strings.HasPrefix(l, "#") || strings.HasPrefix(l, ";") }
	for _, raw := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(raw)
		switch {
		case confSectionRe.MatchString(line) && strings.EqualFold(strings.Trim(line, "[] \t"), "Interface"):
			next := pending
			if len(conf) > 0 { // комментарии после пустой строки в конце профиля — название следующего
				next = nil
				for k := len(held) - 1; k >= 0 && isComment(held[k]); k-- {
					next = append([]string{held[k]}, next...)
				}
				held = held[:len(held)-len(next)]
			}
			flush()
			conf, pending = append(next, line), nil
		case len(conf) > 0 && confSectionRe.MatchString(line):
			conf = append(append(conf, held...), line)
			held = nil
		case line == "" || isComment(line):
			if len(conf) > 0 {
				held = append(held, line)
			} else if line == "" {
				pending = nil
			} else {
				pending = append(pending, line)
			}
		case schemeRe.MatchString(strings.ToLower(line)):
			flush()
			pending = nil
			out = append(out, line)
		case len(conf) > 0:
			conf = append(append(conf, held...), line)
			held = nil
		default:
			pending = nil
			out = append(out, line) // не ссылка и не профиль — validServers скажет, что не так
		}
	}
	flush()
	return out
}

// parseEntry — одна запись своих серверов или подписки: ссылка или профиль .conf.
func parseEntry(e string) (string, Obj, error) {
	if isConf(e) {
		return fromConf(e)
	}
	return fromLink(e)
}

// entryLabel — как назвать запись в сообщении: без секретов (профиль .conf и vpn://
// целиком — сплошные ключи).
func entryLabel(e string) string {
	if isConf(e) || strings.HasPrefix(strings.ToLower(e), "vpn://") {
		if name, ob, err := parseEntry(e); err == nil {
			h, p := obServer(ob)
			return fmt.Sprintf("AmneziaWG «%s», %s", name, net.JoinHostPort(h, p))
		}
		if isConf(e) {
			return "профиль [Interface]"
		}
		return "ссылка vpn://"
	}
	if r := []rune(e); len(r) > 40 {
		return string(r[:40]) + "…"
	}
	return e
}

// ---------------------------------------------------------------- секреты в интерфейсе

// HiddenSecret — что видно в интерфейсе вместо секрета профиля AmneziaWG.
const HiddenSecret = "<скрыто>"

var confSecretRe = regexp.MustCompile(`(?im)^(\s*(?:PrivateKey|PresharedKey|HeaderProtectionKey)\s*=\s*)(\S.*)$`)

// redactEntry — запись своих серверов для показа: в профиле .conf ключи заменены на
// <скрыто>; ссылка vpn:// (base64 с ключами внутри) показывается профилем .conf без ключей.
func redactEntry(e string) string {
	if strings.HasPrefix(strings.ToLower(e), "vpn://") {
		name, ob, err := fromAmneziaVPN(e[len("vpn://"):])
		if err != nil {
			return "vpn://" + HiddenSecret
		}
		return confText(name, ob, true)
	}
	if isConf(e) {
		return confSecretRe.ReplaceAllString(e, "${1}"+HiddenSecret)
	}
	return e
}

// RedactServers — свои серверы для веб-интерфейса и API.
func RedactServers(list []string) []string {
	out := make([]string, len(list))
	for i, e := range list {
		out[i] = redactEntry(e)
	}
	return out
}

// restoreEntries — записи из интерфейса: где вместо ключей <скрыто>, вернуть сохранённую
// запись. Сначала — точно такая же скрытая запись (не меняли), потом — тот же сервер
// (адрес, порт, ключ пира): тогда ключи берутся из сохранённой, остальное — из нового текста.
func restoreEntries(entries, saved []string) ([]string, error) {
	byText := map[string]string{}
	byKey := map[string]string{}
	for _, s := range saved {
		byText[normEntry(redactEntry(s))] = s
		if _, ob, err := parseEntry(s); err == nil && isEndpoint(ob) {
			byKey[serverKey(ob)] = s
		}
	}
	out := make([]string, 0, len(entries))
	for i, e := range entries {
		if !strings.Contains(e, HiddenSecret) {
			out = append(out, e)
			continue
		}
		if s, ok := byText[normEntry(e)]; ok {
			out = append(out, s)
			continue
		}
		fail := failf("свой сервер %d: ключи скрыты, а сохранённого профиля с этим сервером нет — вставьте профиль целиком", i+1)
		if !isConf(e) {
			return nil, fail
		}
		probe := confSecretRe.ReplaceAllString(e, "${1}AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
		_, ob, err := fromConf(probe)
		if err != nil {
			return nil, fail
		}
		s, ok := byKey[serverKey(ob)]
		if !ok {
			return nil, fail
		}
		_, old, err := parseEntry(s)
		if err != nil {
			return nil, fail
		}
		oldPeer := awgPeer(old)
		secrets := map[string]string{"privatekey": ds(old["private_key"]), "presharedkey": ds(oldPeer["pre_shared_key"]),
			"headerprotectionkey": ds(old["header_protection_key"])}
		var bad bool
		e = confSecretRe.ReplaceAllStringFunc(e, func(line string) string {
			m := confSecretRe.FindStringSubmatch(line)
			if strings.TrimSpace(m[2]) != HiddenSecret {
				return line
			}
			k := strings.ToLower(strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(m[1]), "=")))
			if secrets[k] == "" {
				bad = true
				return line
			}
			return m[1] + secrets[k]
		})
		if bad {
			return nil, fail
		}
		out = append(out, e)
	}
	return out, nil
}

// normEntry — запись без пустых строк и отступов: окно их не сохраняет.
func normEntry(e string) string {
	var lines []string
	for _, l := range strings.Split(e, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			lines = append(lines, l)
		}
	}
	return strings.Join(lines, "\n")
}

// confText — endpoint amneziawg обратно в профиль .conf (для показа ссылки vpn://).
func confText(name string, ob Obj, hide bool) string {
	secret := func(v string) string {
		if hide && v != "" {
			return HiddenSecret
		}
		return v
	}
	var b strings.Builder
	if name != "" {
		b.WriteString("# " + name + "\n")
	}
	b.WriteString("[Interface]\nPrivateKey = " + secret(ds(ob["private_key"])) + "\n")
	b.WriteString("Address = " + joinAny(ob["address"]) + "\n")
	if v := ds(ob["mtu"]); v != "" {
		b.WriteString("MTU = " + v + "\n")
	}
	for _, k := range []struct{ conf, opt string }{
		{"Jc", "jc"}, {"Jmin", "jmin"}, {"Jmax", "jmax"}, {"S1", "s1"}, {"S2", "s2"}, {"S3", "s3"}, {"S4", "s4"},
		{"H1", "h1"}, {"H2", "h2"}, {"H3", "h3"}, {"H4", "h4"}, {"I1", "i1"}, {"I2", "i2"}, {"I3", "i3"}, {"I4", "i4"}, {"I5", "i5"},
		{"HeaderProtectionKey", "header_protection_key"}, {"ContentPaddingAddition", "content_padding_addition"},
		{"RekeyAfterTime", "rekey_after_time"}, {"RekeyTimeout", "rekey_timeout"}, {"RejectAfterTime", "reject_after_time"},
		{"KeepaliveTimeout", "keepalive_timeout"}, {"MaxHandshakeAttempts", "max_handshake_attempts"},
		{"RandomTrailers", "random_trailers"}, {"DisableCookies", "disable_cookies"},
	} {
		v := ds(ob[k.opt])
		if v == "" {
			continue
		}
		if k.opt == "header_protection_key" {
			v = secret(v)
		}
		b.WriteString(k.conf + " = " + v + "\n")
	}
	p := awgPeer(ob)
	b.WriteString("\n[Peer]\nPublicKey = " + ds(p["public_key"]) + "\n")
	if v := ds(p["pre_shared_key"]); v != "" {
		b.WriteString("PresharedKey = " + secret(v) + "\n")
	}
	b.WriteString("AllowedIPs = " + joinAny(p["allowed_ips"]) + "\n")
	b.WriteString("Endpoint = " + net.JoinHostPort(ds(p["address"]), ds(p["port"])) + "\n")
	if v := ds(p["persistent_keepalive_interval"]); v != "" {
		b.WriteString("PersistentKeepalive = " + v + "\n")
	}
	return strings.TrimRight(b.String(), "\n")
}

func joinAny(v any) string {
	var parts []string
	for _, x := range da(v) {
		parts = append(parts, ds(x))
	}
	return strings.Join(parts, ", ")
}

// awgObfuscated — у профиля есть маскировка AmneziaWG; без неё это обычный WireGuard
// (H1–H4 = 1–4 — заголовки WireGuard).
func awgObfuscated(ob Obj) bool {
	for _, k := range []string{"jc", "s1", "s2", "s3", "s4"} {
		if v := ds(ob[k]); v != "" && v != "0" {
			return true
		}
	}
	for i, k := range []string{"h1", "h2", "h3", "h4"} {
		if v := ds(ob[k]); v != "" && v != strconv.Itoa(i+1) {
			return true
		}
	}
	for _, k := range []string{"i1", "i2", "i3", "i4", "i5", "header_protection_key", "content_padding_addition"} {
		if v := ds(ob[k]); v != "" && v != "0" {
			return true
		}
	}
	return false
}
