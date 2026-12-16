package gias

import (
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Obj — JSON-объект конфига sing-box.
type Obj = map[string]any

// Server — сервер из подписки.
type Server struct {
	Name     string   `json:"name"`
	Flag     string   `json:"flag"`    // страна по флагу/названию
	Exit     string   `json:"exit"`    // страна реального выхода (проверка)
	Warp     bool     `json:"warp"`    // выход через Cloudflare WARP
	Alive    *bool    `json:"alive"`   // nil — проверки не было
	Country  string   `json:"country"` // итоговая страна
	InPool   bool     `json:"in_pool"`
	Excluded []string `json:"excluded"`
	Source   string   `json:"source"` // ID подписки или OwnSource
	Proto    string   `json:"proto"`  // протокол для показа: «VLESS · Reality», «AmneziaWG»
	Outbound Obj      `json:"-"`
	Key      string   `json:"-"`
}

// ---------------------------------------------------------------- динамический JSON

func dm(v any) Obj {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return Obj{}
}

func ds(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case int:
		return strconv.Itoa(x)
	case bool:
		return strconv.FormatBool(x)
	}
	return ""
}

func da(v any) []any {
	a, _ := v.([]any)
	return a
}

func dint(v any, def int) int {
	switch x := v.(type) {
	case float64:
		return int(x)
	case string:
		if n, err := strconv.Atoi(strings.TrimSpace(x)); err == nil {
			return n
		}
	}
	return def
}

// firstOr: (list or [fallback])[0]
func firstOr(list any, fallback Obj) Obj {
	if a := da(list); len(a) > 0 {
		return dm(a[0])
	}
	return fallback
}

// b64decodeAny — base64 обоих алфавитов, с переносами строк и без дополнения.
func b64decodeAny(s string) ([]byte, error) {
	var b strings.Builder
	for _, c := range s {
		switch {
		case c == '-':
			b.WriteByte('+')
		case c == '_':
			b.WriteByte('/')
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '+', c == '/':
			b.WriteRune(c)
		}
	}
	t := b.String()
	if len(t)%4 == 1 {
		return nil, fmt.Errorf("не base64")
	}
	t += strings.Repeat("=", (4-len(t)%4)%4)
	return base64.StdEncoding.DecodeString(t)
}

// ---------------------------------------------------------------- блоки outbound

type tlsOpts struct {
	security, sni, fp, pbk, sid string
	alpn                        any
	insecure, fragment          bool
}

func tlsBlock(o tlsOpts) Obj {
	if o.security != "tls" && o.security != "reality" && o.security != "xtls" {
		return nil
	}
	t := Obj{"enabled": true}
	if o.sni != "" {
		t["server_name"] = o.sni
	}
	if o.insecure {
		t["insecure"] = true
	}
	switch a := o.alpn.(type) {
	case []any:
		if len(a) > 0 {
			t["alpn"] = a
		}
	case string:
		var list []any
		for _, x := range strings.Split(a, ",") {
			if x != "" {
				list = append(list, x)
			}
		}
		if len(list) > 0 {
			t["alpn"] = list
		}
	}
	if o.security == "reality" {
		fp := o.fp
		if fp == "" {
			fp = "chrome"
		}
		t["utls"] = Obj{"enabled": true, "fingerprint": fp}
		r := Obj{"enabled": true, "public_key": o.pbk}
		if o.sid != "" {
			r["short_id"] = o.sid
		}
		t["reality"] = r
	} else if o.fp != "" {
		t["utls"] = Obj{"enabled": true, "fingerprint": o.fp}
	}
	if o.fragment {
		t["fragment"] = true
	}
	return t
}

var edRe = regexp.MustCompile(`[?&]ed=(\d+)`)

func transportBlock(network, path, host, service string) (Obj, error) {
	network = strings.ToLower(network)
	switch network {
	case "tcp", "raw", "":
		return nil, nil
	case "ws":
		if path == "" {
			path = "/"
		}
		t := Obj{"type": "ws", "path": path}
		if m := edRe.FindStringSubmatch(path); m != nil {
			n, _ := strconv.Atoi(m[1])
			t["max_early_data"] = n
			t["early_data_header_name"] = "Sec-WebSocket-Protocol"
			p := edRe.ReplaceAllString(path, "")
			if p == "" {
				p = "/"
			}
			t["path"] = p
		}
		if host != "" {
			t["headers"] = Obj{"Host": host}
		}
		return t, nil
	case "grpc":
		if service == "" {
			service = path
		}
		return Obj{"type": "grpc", "service_name": service}, nil
	case "httpupgrade":
		if path == "" {
			path = "/"
		}
		t := Obj{"type": "httpupgrade", "path": path}
		if host != "" {
			t["host"] = host
		}
		return t, nil
	case "h2", "http":
		if path == "" {
			path = "/"
		}
		t := Obj{"type": "http", "path": path}
		if host != "" {
			var hs []any
			for _, h := range strings.Split(host, ",") {
				if h != "" {
					hs = append(hs, h)
				}
			}
			t["host"] = hs
		}
		return t, nil
	}
	return nil, fmt.Errorf("транспорт «%s» не поддерживается sing-box", network)
}

func finish(ob, tls, tr Obj) Obj {
	if tls != nil {
		ob["tls"] = tls
	}
	if tr != nil {
		ob["transport"] = tr
	}
	return ob
}

// ---------------------------------------------------------------- xray JSON

func fromXrayOutbound(o Obj) (Obj, error) {
	proto := ds(o["protocol"])
	s := dm(o["settings"])
	ss := dm(o["streamSettings"])
	switch proto {
	case "vless", "vmess", "trojan", "shadowsocks", "hysteria", "hysteria2":
	default:
		return nil, nil
	}
	network := ds(ss["network"])
	if network == "" {
		network = "tcp"
	}
	sec := ds(ss["security"])
	if sec == "" {
		sec = "none"
	}
	frag := false
	for _, m := range da(dm(ss["finalmask"])["tcp"]) {
		if ds(dm(m)["type"]) == "fragment" {
			frag = true
		}
	}
	if ds(dm(ss["sockopt"])["dialerProxy"]) != "" {
		frag = true // старый способ xray: dialerProxy → freedom с fragment
	}
	tlsS := dm(ss["tlsSettings"])
	rea := dm(ss["realitySettings"])
	var tls Obj
	if sec == "reality" {
		tls = tlsBlock(tlsOpts{security: "reality", sni: ds(rea["serverName"]), fp: ds(rea["fingerprint"]),
			pbk: ds(rea["publicKey"]), sid: ds(rea["shortId"]), fragment: frag})
	} else {
		ins, _ := tlsS["allowInsecure"].(bool)
		tls = tlsBlock(tlsOpts{security: sec, sni: ds(tlsS["serverName"]), fp: ds(tlsS["fingerprint"]),
			alpn: tlsS["alpn"], insecure: ins, fragment: frag})
	}

	var ob Obj
	switch proto {
	case "vless", "vmess":
		v := firstOr(s["vnext"], s)
		u := firstOr(v["users"], v)
		ob = Obj{"type": proto, "server": ds(v["address"]), "server_port": dint(v["port"], 443), "uuid": ds(u["id"])}
		if proto == "vless" {
			if f := ds(u["flow"]); f != "" {
				ob["flow"] = f
			}
			ob["packet_encoding"] = "xudp"
		} else {
			sec := ds(u["security"])
			if sec == "" {
				sec = "auto"
			}
			ob["security"] = sec
			ob["alter_id"] = dint(u["alterId"], 0)
		}
	case "trojan", "shadowsocks":
		v := firstOr(s["servers"], s)
		ob = Obj{"type": proto, "server": ds(v["address"]), "server_port": dint(v["port"], 443), "password": ds(v["password"])}
		if proto == "shadowsocks" {
			ob["method"] = ds(v["method"])
		}
	default: // hysteria (xray, version 2) / hysteria2
		hs := dm(ss["hysteriaSettings"])
		ver := dint(s["version"], dint(hs["version"], 2))
		if ver != 2 {
			return nil, fmt.Errorf("Hysteria v1 не поддерживается")
		}
		pw := ds(hs["auth"])
		if pw == "" {
			pw = ds(s["password"])
		}
		ob = Obj{"type": "hysteria2", "server": ds(s["address"]), "server_port": dint(s["port"], 443), "password": pw}
		if tls != nil {
			delete(tls, "utls")
			delete(tls, "fragment")
		}
		return finish(ob, tls, nil), nil
	}

	var tr Obj
	if proto != "shadowsocks" {
		nset := dm(ss[network+"Settings"])
		if (network == "tcp" || network == "raw") && ds(dm(nset["header"])["type"]) == "http" {
			return nil, fmt.Errorf("tcp+http-обфускация не поддерживается")
		}
		var host string
		switch h := nset["host"].(type) {
		case string:
			host = h
		case []any:
			var parts []string
			for _, x := range h {
				parts = append(parts, ds(x))
			}
			host = strings.Join(parts, ",")
		}
		if host == "" {
			host = ds(dm(nset["headers"])["Host"])
		}
		var err error
		if tr, err = transportBlock(network, ds(nset["path"]), host, ds(nset["serviceName"])); err != nil {
			return nil, err
		}
	}
	return finish(ob, tls, tr), nil
}

// ---------------------------------------------------------------- ссылки

func query(raw string) map[string]string {
	q := map[string]string{}
	vals, _ := url.ParseQuery(raw)
	for k, v := range vals {
		if len(v) > 0 && v[0] != "" {
			q[k] = v[0]
		}
	}
	return q
}

func or(a ...string) string {
	for _, x := range a {
		if x != "" {
			return x
		}
	}
	return ""
}

func fromLink(link string) (string, Obj, error) {
	scheme, rest, _ := strings.Cut(link, "://")
	scheme = strings.ToLower(scheme)

	if scheme == "vmess" {
		body, _, _ := strings.Cut(rest, "#")
		dec, err := b64decodeAny(body)
		if err != nil {
			return "", nil, err
		}
		var j Obj
		if err := json.Unmarshal(dec, &j); err != nil {
			return "", nil, err
		}
		name := or(ds(j["ps"]), ds(j["add"]))
		ob := Obj{"type": "vmess", "server": ds(j["add"]), "server_port": dint(j["port"], 0), "uuid": ds(j["id"]),
			"security": or(ds(j["scy"]), "auto"), "alter_id": dint(j["aid"], 0)}
		tls := tlsBlock(tlsOpts{security: ds(j["tls"]), sni: or(ds(j["sni"]), ds(j["host"])), fp: ds(j["fp"]), alpn: j["alpn"]})
		tr, err := transportBlock(ds(j["net"]), ds(j["path"]), ds(j["host"]), ds(j["path"]))
		if err != nil {
			return "", nil, err
		}
		return name, finish(ob, tls, tr), nil
	}

	if scheme == "ss" {
		return fromSS(rest)
	}
	if scheme == "vpn" {
		return fromAmneziaVPN(rest)
	}
	if scheme == "happ" {
		return "", nil, fmt.Errorf("зашифрованная ссылка happ:// — её может прочитать только Happ")
	}

	u, err := url.Parse(link)
	if err != nil {
		return "", nil, fmt.Errorf("ссылка не разобрана")
	}
	q := query(u.RawQuery)
	host := u.Hostname()
	port, _ := strconv.Atoi(u.Port())
	name := or(u.Fragment, host)
	user, pass, hasPass := "", "", false
	if u.User != nil {
		user = u.User.Username()
		pass, hasPass = u.User.Password()
	}
	ins := or(q["allowInsecure"], q["insecure"])
	insecure := ins == "1" || ins == "true"
	_, frag := q["fragment"]
	def := func(p, d int) int {
		if p == 0 {
			return d
		}
		return p
	}

	switch scheme {
	case "vless", "trojan":
		sec := q["security"]
		if sec == "" {
			sec = "none"
			if scheme == "trojan" {
				sec = "tls"
			}
		}
		sniHost := ""
		if sec == "tls" {
			sniHost = host
		}
		tls := tlsBlock(tlsOpts{security: sec, sni: or(q["sni"], q["peer"], sniHost), fp: q["fp"], alpn: q["alpn"],
			pbk: q["pbk"], sid: q["sid"], insecure: insecure, fragment: frag})
		network := or(q["type"], "tcp")
		if (network == "tcp" || network == "raw") && q["headerType"] == "http" {
			return "", nil, fmt.Errorf("tcp+http-обфускация не поддерживается")
		}
		tr, err := transportBlock(network, q["path"], q["host"], q["serviceName"])
		if err != nil {
			return "", nil, err
		}
		var ob Obj
		if scheme == "vless" {
			ob = Obj{"type": "vless", "server": host, "server_port": def(port, 443), "uuid": user, "packet_encoding": "xudp"}
			if q["flow"] != "" {
				ob["flow"] = q["flow"]
			}
		} else {
			ob = Obj{"type": "trojan", "server": host, "server_port": def(port, 443), "password": user}
		}
		return name, finish(ob, tls, tr), nil

	case "hysteria2", "hy2":
		auth := user
		if hasPass {
			auth = user + ":" + pass
		}
		ob := Obj{"type": "hysteria2", "server": host, "server_port": def(port, 443), "password": auth}
		if q["obfs"] == "salamander" {
			ob["obfs"] = Obj{"type": "salamander", "password": q["obfs-password"]}
		}
		tls := tlsBlock(tlsOpts{security: "tls", sni: or(q["sni"], host), alpn: or(q["alpn"], "h3"), insecure: insecure})
		return name, finish(ob, tls, nil), nil

	case "tuic":
		ob := Obj{"type": "tuic", "server": host, "server_port": def(port, 443), "uuid": user, "password": pass,
			"congestion_control": or(q["congestion_control"], "bbr"), "udp_relay_mode": or(q["udp_relay_mode"], "native")}
		tls := tlsBlock(tlsOpts{security: "tls", sni: or(q["sni"], host), alpn: or(q["alpn"], "h3"), insecure: insecure})
		return name, finish(ob, tls, nil), nil
	}
	return "", nil, fmt.Errorf("схема %s:// не поддерживается", scheme)
}

// fromSS — shadowsocks: SIP002 (base64(method:pass)@host:port), method:pass@host:port
// и старый вариант base64(method:pass@host:port).
func fromSS(rest string) (string, Obj, error) {
	body, frag, _ := strings.Cut(rest, "#")
	name, _ := url.PathUnescape(frag)
	body, rawq, _ := strings.Cut(body, "?")
	if query(rawq)["plugin"] != "" {
		return "", nil, fmt.Errorf("shadowsocks-плагины не поддерживаются")
	}
	body = strings.TrimRight(body, "/")
	var method, pw, hostport string
	if i := strings.LastIndex(body, "@"); i >= 0 {
		cred, _ := url.PathUnescape(body[:i])
		hostport = body[i+1:]
		if m, p, ok := strings.Cut(cred, ":"); ok {
			method, pw = m, p
		} else {
			dec, err := b64decodeAny(cred)
			if err != nil {
				return "", nil, err
			}
			method, pw, _ = strings.Cut(string(dec), ":")
		}
	} else {
		dec, err := b64decodeAny(body)
		if err != nil {
			return "", nil, err
		}
		s := string(dec)
		i := strings.LastIndex(s, "@")
		if i < 0 {
			return "", nil, fmt.Errorf("ссылка ss:// не разобрана")
		}
		method, pw, _ = strings.Cut(s[:i], ":")
		hostport = s[i+1:]
	}
	j := strings.LastIndex(hostport, ":")
	if j < 0 {
		return "", nil, fmt.Errorf("ссылка ss:// без порта")
	}
	host := strings.Trim(hostport[:j], "[]")
	port, err := strconv.Atoi(hostport[j+1:])
	if err != nil {
		return "", nil, fmt.Errorf("ссылка ss:// с неверным портом")
	}
	if name == "" {
		name = host
	}
	return name, Obj{"type": "shadowsocks", "server": host, "server_port": port, "method": method, "password": pw}, nil
}

// ---------------------------------------------------------------- подписка целиком

var proxyTypes = map[string]bool{"vless": true, "vmess": true, "trojan": true, "shadowsocks": true,
	"hysteria": true, "hysteria2": true, "tuic": true, "wireguard": true, "anytls": true, "shadowtls": true,
	"ssh": true, "socks": true, "http": true}

var (
	spaceRe  = regexp.MustCompile(`\s+`)
	schemeRe = regexp.MustCompile(`^[a-z0-9]+://`)
)

func validServer(ob Obj) bool {
	h, _ := obServer(ob)
	if h == "" || h == "0.0.0.0" || h == "127.0.0.1" || h == "::" {
		return false
	}
	return strings.ContainsAny(h, ".:") // отсекает «разделители» вроде fdgfdg:1234
}

// ParseServers — любой формат подписки → серверы и список пропущенных.
func ParseServers(body []byte) ([]*Server, []string) {
	text := strings.TrimSpace(strings.ToValidUTF8(string(body), "\uFFFD"))
	type named struct {
		name string
		ob   Obj
	}
	var out []named
	var problems []string
	add := func(name string, ob Obj) {
		name = strings.TrimSpace(spaceRe.ReplaceAllString(name, " "))
		if name == "" {
			name, _ = obServer(ob)
		}
		if validServer(ob) {
			out = append(out, named{name, ob})
		}
	}

	var data any
	if strings.HasPrefix(text, "[") || strings.HasPrefix(text, "{") {
		if json.Unmarshal([]byte(text), &data) != nil {
			data = nil
		}
	}
	if data == nil && !schemeRe.MatchString(text) && !isConf(text) {
		if dec, err := b64decodeAny(text); err == nil && utf8.Valid(dec) {
			if strings.Contains(string(dec), "://") {
				text = strings.TrimSpace(string(dec))
			}
			if strings.HasPrefix(text, "[") || strings.HasPrefix(text, "{") {
				json.Unmarshal([]byte(text), &data)
			}
		}
	}

	root, isObj := data.(map[string]any)
	_, hasOut := root["outbounds"]
	_, hasRemarks := root["remarks"]
	switch {
	case isObj && hasOut && !hasRemarks: // JSON sing-box
		for _, x := range da(root["outbounds"]) {
			ob := dm(x)
			if proxyTypes[ds(ob["type"])] {
				c := Obj{}
				for k, v := range ob {
					if k != "tag" {
						c[k] = v
					}
				}
				add(ds(ob["tag"]), c)
			}
		}
	case data != nil: // JSON xray: один конфиг или массив
		cfgs := da(data)
		if isObj {
			cfgs = []any{root}
		}
		for _, x := range cfgs {
			cfg := dm(x)
			obs := da(cfg["outbounds"])
			var main Obj
			for _, o := range obs {
				if ds(dm(o)["tag"]) == "proxy" {
					main = dm(o)
					break
				}
			}
			if main == nil && len(obs) > 0 {
				main = dm(obs[0])
			}
			if main == nil {
				continue
			}
			ob, err := fromXrayOutbound(main)
			if err != nil {
				problems = append(problems, fmt.Sprintf("%s: %v", ds(cfg["remarks"]), err))
			} else if ob != nil {
				add(ds(cfg["remarks"]), ob)
			}
		}
	default: // ссылки по одной в строке и профили AmneziaWG (.conf)
		for _, e := range splitEntries(text) {
			if !isConf(e) && (!strings.Contains(e, "://") || strings.HasPrefix(e, "happ://routing")) {
				continue
			}
			name, ob, err := parseEntry(e)
			if err != nil {
				problems = append(problems, fmt.Sprintf("%s: %v", entryLabel(e), err))
				continue
			}
			add(name, ob)
		}
	}

	// уникальные теги
	seen := map[string]int{}
	var servers []*Server
	for _, x := range out {
		tag := x.name
		_, dup := seen[x.name]
		if dup || tag == PoolTag || tag == "direct" || tag == "block" {
			n := seen[x.name]
			if n == 0 {
				n = 1
			}
			seen[x.name] = n + 1
			tag = fmt.Sprintf("%s (%d)", x.name, n+1)
		}
		if _, ok := seen[x.name]; !ok {
			seen[x.name] = 1
		}
		x.ob["tag"] = tag
		servers = append(servers, &Server{Name: tag, Outbound: x.ob, Flag: nameCountry(x.name), Key: serverKey(x.ob),
			Proto: protoLabel(x.ob), Excluded: []string{}})
	}
	return servers, problems
}

// serverKey — устойчивый ключ сервера для кеша проверок стран и поиска повторов: тип, адрес,
// порт, учётные данные, SNI. У AmneziaWG — адрес, порт и публичный ключ пира (сервера):
// секреты клиента в ключ не входят.
func serverKey(ob Obj) string {
	cred := ds(ob["uuid"])
	if cred == "" {
		cred = ds(ob["password"])
	}
	if p := awgPeer(ob); p != nil {
		cred = ds(p["public_key"])
	}
	host, port := obServer(ob)
	ident, _ := json.Marshal([]string{ds(ob["type"]), host, port, cred, ds(dm(ob["tls"])["server_name"])})
	h := sha1.Sum(ident)
	return hex.EncodeToString(h[:])[:12]
}

// protoNames — названия протоколов для окна и CLI.
var protoNames = map[string]string{"vless": "VLESS", "vmess": "VMess", "trojan": "Trojan",
	"shadowsocks": "Shadowsocks", "hysteria2": "Hysteria2", "tuic": "TUIC", AWGType: "AmneziaWG"}

// transportNames — транспорт V2Ray поверх TCP.
var transportNames = map[string]string{"ws": "WS", "grpc": "gRPC", "http": "HTTP/2", "httpupgrade": "HTTPUpgrade"}

// protoLabel — протокол сервера для показа: «VLESS · Reality · gRPC», «Hysteria2 · Salamander»,
// «AmneziaWG». AmneziaWG без параметров маскировки — обычный WireGuard. Секретов в метке нет.
func protoLabel(ob Obj) string {
	t := ds(ob["type"])
	if t == AWGType && !awgObfuscated(ob) {
		return "WireGuard"
	}
	name := protoNames[t]
	if name == "" {
		return t
	}
	parts := []string{name}
	if tls := dm(ob["tls"]); ds(tls["enabled"]) == "true" {
		if ds(dm(tls["reality"])["enabled"]) == "true" {
			parts = append(parts, "Reality")
		} else if t != "hysteria2" && t != "tuic" { // у QUIC-протоколов TLS есть всегда
			parts = append(parts, "TLS")
		}
	}
	if tr := ds(dm(ob["transport"])["type"]); tr != "" {
		parts = append(parts, or(transportNames[tr], tr))
	}
	if ds(dm(ob["obfs"])["type"]) == "salamander" {
		parts = append(parts, "Salamander")
	}
	return strings.Join(parts, " · ")
}
