package gias

import (
	"bytes"
	"compress/zlib"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"strings"
	"testing"

	"gias/internal/core"
)

// фиктивные ключи: 32 одинаковых байта в base64 — ни к какому серверу не подходят
func fakeKey(b byte) string { return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{b}, 32)) }

var (
	kPriv = fakeKey(0x11)
	kPub  = fakeKey(0x22)
	kPSK  = fakeKey(0x33)
	kHPK  = fakeKey(0x44)
)

func awgConf(name, host string) string {
	return `# ` + name + `
[Interface]
PrivateKey = ` + kPriv + `
Address = 10.8.1.4/32
DNS = 1.1.1.1, 1.0.0.1
MTU = 1280
Jc = 4
Jmin = 40
Jmax = 70
S1 = 15
S2 = 18
S3 = 20
S4 = 16
H1 = 100000-100999
H2 = 200000-200999
H3 = 300000-300999
H4 = 400000-400999
I1 = <b 0xc0ffee><r 16><t>
I2 =
HeaderProtectionKey = ` + kHPK + `
ContentPaddingAddition = 0-24
RandomTrailers = off

[Peer]
PublicKey = ` + kPub + `
PresharedKey = ` + kPSK + `
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = ` + host + `:443
PersistentKeepalive = 25
`
}

func TestFromConf(t *testing.T) {
	name, ob, err := fromConf(awgConf("Мой AWG", "203.0.113.7"))
	if err != nil {
		t.Fatal(err)
	}
	if name != "Мой AWG" {
		t.Fatalf("название: %q", name)
	}
	want := map[string]any{"type": AWGType, "private_key": kPriv, "mtu": 1280, "jc": 4, "jmin": 40, "jmax": 70,
		"s1": 15, "s4": 16, "h1": "100000-100999", "h4": "400000-400999", "i1": "<b 0xc0ffee><r 16><t>",
		"header_protection_key": kHPK, "content_padding_addition": "0-24"}
	for k, v := range want {
		if ds(ob[k]) != ds(v) {
			t.Errorf("%s = %v, ждали %v", k, ob[k], v)
		}
	}
	for _, k := range []string{"i2", "dns", "random_trailers"} {
		if _, ok := ob[k]; ok {
			t.Errorf("лишнее поле %s", k)
		}
	}
	if joinAny(ob["address"]) != "10.8.1.4/32" {
		t.Errorf("address: %v", ob["address"])
	}
	p := awgPeer(ob)
	if ds(p["address"]) != "203.0.113.7" || ds(p["port"]) != "443" || ds(p["public_key"]) != kPub ||
		ds(p["pre_shared_key"]) != kPSK || joinAny(p["allowed_ips"]) != "0.0.0.0/0, ::/0" ||
		ds(p["persistent_keepalive_interval"]) != "25" {
		t.Errorf("пир: %v", p)
	}
	if h, port := obServer(ob); h != "203.0.113.7" || port != "443" || !validServer(ob) {
		t.Errorf("адрес сервера: %s %s", h, port)
	}
	// без названия — адрес сервера; IPv6 в Endpoint; MTU по умолчанию
	c := strings.Replace(awgConf("x", "[2001:db8::1]"), "# x\n", "", 1)
	c = strings.Replace(c, "MTU = 1280\n", "", 1)
	name, ob, err = fromConf(c)
	if err != nil || name != "2001:db8::1" || ds(ob["mtu"]) != "1376" {
		t.Fatalf("без названия: %q %v %v", name, ob["mtu"], err)
	}
}

func TestFromConfRejects(t *testing.T) {
	base := awgConf("x", "203.0.113.7")
	cases := map[string]string{
		"PostUp":             strings.Replace(base, "MTU = 1280", "MTU = 1280\nPostUp = iptables -A FORWARD", 1),
		"PreDown":            strings.Replace(base, "MTU = 1280", "MTU = 1280\nPreDown = true", 1),
		"два пира":           base + "\n[Peer]\nPublicKey = " + kPub + "\nEndpoint = 1.2.3.4:1\nAllowedIPs = 0.0.0.0/0\n",
		"неизвестное поле":   strings.Replace(base, "MTU = 1280", "MTU = 1280\nJunkFoo = 1", 1),
		"нет ключа":          strings.Replace(base, "PrivateKey = "+kPriv+"\n", "", 1),
		"нет Endpoint":       strings.Replace(base, "Endpoint = 203.0.113.7:443\n", "", 1),
		"плохой Endpoint":    strings.Replace(base, "203.0.113.7:443", "203.0.113.7", 1),
		"плохой диапазон":    strings.Replace(base, "H1 = 100000-100999", "H1 = 9-1", 1),
		"плохое число":       strings.Replace(base, "Jc = 4", "Jc = четыре", 1),
		"чужая секция":       strings.Replace(base, "[Peer]", "[Proxy]", 1),
		"нет AllowedIPs":     strings.Replace(base, "AllowedIPs = 0.0.0.0/0, ::/0\n", "", 1),
		"неизвестное в пире": strings.Replace(base, "PersistentKeepalive = 25", "Foo = 1", 1),
	}
	for name, c := range cases {
		if _, _, err := fromConf(c); err == nil {
			t.Errorf("%s: принят", name)
		} else if strings.Contains(err.Error(), kPriv) {
			t.Errorf("%s: ключ в ошибке: %v", name, err)
		}
	}
}

// vpnLink — ссылка vpn:// как у клиента Amnezia: base64url(qCompress(data)).
func vpnLink(data []byte, compress bool) string {
	if compress {
		var z bytes.Buffer
		w := zlib.NewWriter(&z)
		w.Write(data)
		w.Close()
		data = append(binary.BigEndian.AppendUint32(nil, uint32(len(data))), z.Bytes()...)
	}
	return "vpn://" + base64.RawURLEncoding.EncodeToString(data)
}

func amneziaJSON(container, proto, conf string) []byte {
	last, _ := json.Marshal(map[string]any{"config": conf, "hostName": "203.0.113.9", "port": 443,
		"client_priv_key": kPriv, "server_pub_key": kPub, "psk_key": kPSK, "mtu": "1376"})
	b, _ := json.Marshal(map[string]any{
		"containers": []any{
			map[string]any{"container": "amnezia-xray", "xray": map[string]any{"last_config": "{}"}},
			map[string]any{"container": container, proto: map[string]any{"last_config": string(last), "port": "443"}},
		},
		"defaultContainer": container, "description": "Сервер Amnezia", "hostName": "203.0.113.9",
		"dns1": "1.1.1.1", "dns2": "1.0.0.1",
	})
	return b
}

func TestFromAmneziaVPN(t *testing.T) {
	// конфиг Amnezia; в профиле — подстановка адреса, как в шаблоне сервера
	conf := strings.Replace(awgConf("x", "203.0.113.9"), "203.0.113.9:443", "$SERVER_IP_ADDRESS:443", 1)
	for _, c := range []struct{ container, proto string }{{"amnezia-awg", "awg"}, {"amnezia-awg2", "awg"}, {"amnezia-wireguard", "wireguard"}} {
		name, ob, err := fromLink(vpnLink(amneziaJSON(c.container, c.proto, conf), true))
		if err != nil {
			t.Fatalf("%s: %v", c.container, err)
		}
		if name != "Сервер Amnezia" || ds(awgPeer(ob)["address"]) != "203.0.113.9" || ds(ob["header_protection_key"]) != kHPK {
			t.Fatalf("%s: %q %v", c.container, name, ob)
		}
	}
	// без сжатия и просто профиль .conf внутри
	if _, ob, err := fromLink(vpnLink([]byte(awgConf("x", "203.0.113.5")), false)); err != nil || ds(awgPeer(ob)["address"]) != "203.0.113.5" {
		t.Fatalf("профиль внутри vpn://: %v %v", ob, err)
	}
	if _, ob, err := fromLink(vpnLink([]byte(awgConf("x", "203.0.113.5")), true)); err != nil || !isEndpoint(ob) {
		t.Fatalf("сжатый профиль внутри vpn://: %v", err)
	}
	// отказы
	onlyXray, _ := json.Marshal(map[string]any{"containers": []any{map[string]any{"container": "amnezia-xray"}}, "hostName": "1.2.3.4"})
	api, _ := json.Marshal(map[string]any{"api_key": "x", "containers": []any{}})
	scripts := strings.Replace(awgConf("x", "203.0.113.9"), "MTU = 1280", "MTU = 1280\nPostUp = rm -rf /", 1)
	for name, link := range map[string]string{
		"только xray":    vpnLink(onlyXray, true),
		"сервис Amnezia": vpnLink(api, true),
		"PostUp":         vpnLink(amneziaJSON("amnezia-awg", "awg", scripts), true),
		"не base64":      "vpn://!!!",
		"мусор":          vpnLink([]byte("hello"), true),
	} {
		if _, _, err := fromLink(link); err == nil {
			t.Errorf("%s: принята", name)
		}
	}
}

func TestParseServersAWG(t *testing.T) {
	text := vless("1.2.3.4", "VLESS") + "\n" + awgConf("AWG один", "203.0.113.7") + "\n" +
		awgConf("AWG два", "203.0.113.8") + vpnLink(amneziaJSON("amnezia-awg", "awg", awgConf("x", "203.0.113.9")), true) + "\n"
	servers, problems := ParseServers([]byte(text))
	if len(problems) != 0 || len(servers) != 4 {
		t.Fatalf("серверы: %d, пропущено: %v", len(servers), problems)
	}
	names := names(servers)
	if strings.Join(names, "|") != "VLESS|AWG один|AWG два|Сервер Amnezia" {
		t.Fatalf("названия: %v", names)
	}
	for _, s := range servers[1:] {
		if !isEndpoint(s.Outbound) || s.Outbound["tag"] != s.Name {
			t.Fatalf("%s: %v", s.Name, s.Outbound)
		}
	}
	// ключ дедупликации: сервер, порт, ключ пира — без секретов клиента
	_, a, _ := fromConf(awgConf("a", "203.0.113.7"))
	_, b, _ := fromConf(strings.Replace(awgConf("b", "203.0.113.7"), kPriv, fakeKey(0x55), 1))
	_, c, _ := fromConf(strings.Replace(awgConf("c", "203.0.113.7"), "PublicKey = "+kPub, "PublicKey = "+fakeKey(0x66), 1))
	_, d, _ := fromConf(strings.Replace(awgConf("d", "203.0.113.7"), ":443", ":444", 1))
	if serverKey(a) != serverKey(b) || serverKey(a) == serverKey(c) || serverKey(a) == serverKey(d) {
		t.Fatal("serverKey AmneziaWG: не по серверу, порту и ключу пира")
	}
	// ошибка разбора не выдаёт ключи
	bad := strings.Replace(awgConf("bad", "203.0.113.7"), "Jc = 4", "Jc = x", 1)
	_, problems = ParseServers([]byte(bad))
	if len(problems) != 1 || strings.Contains(problems[0], kPriv) {
		t.Fatalf("проблемы: %v", problems)
	}
}

func TestSplitEntries(t *testing.T) {
	text := "  " + vless("1.2.3.4", "A") + "\n" + awgConf("Первый", "203.0.113.7") + awgConf("Второй", "203.0.113.8") +
		"\n\n" + vless("1.2.3.5", "B")
	got := splitEntries(text)
	if len(got) != 4 || !strings.HasPrefix(got[1], "# Первый\n[Interface]") || !strings.HasPrefix(got[2], "# Второй\n[Interface]") ||
		strings.Contains(got[1], "Второй") || !strings.HasPrefix(got[3], "vless://") {
		t.Fatalf("записи: %q", got)
	}
	// окно присылает строки без пустых — записи те же
	var lines []string
	for _, l := range strings.Split(text, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			lines = append(lines, l)
		}
	}
	got2, err := validServers(lines, nil)
	if err != nil || len(got2) != 4 {
		t.Fatalf("validServers: %v %v", len(got2), err)
	}
	for i := range got {
		if normEntry(got[i]) != normEntry(got2[i]) {
			t.Fatalf("запись %d: %q ≠ %q", i, got[i], got2[i])
		}
	}
	if _, err := validServers([]string{"[Interface]", "PrivateKey = " + kPriv}, nil); err == nil ||
		strings.Contains(err.Error(), kPriv) {
		t.Fatalf("неполный профиль: %v", err)
	}
}

func TestRedactServers(t *testing.T) {
	conf := strings.TrimSpace(awgConf("Мой AWG", "203.0.113.7"))
	link := vpnLink(amneziaJSON("amnezia-awg", "awg", awgConf("x", "203.0.113.9")), true)
	saved := []string{vless("1.2.3.4", "A"), conf, link}
	shown := RedactServers(saved)
	all := strings.Join(shown, "\n")
	for _, k := range []string{kPriv, kPSK, kHPK, link[6:]} {
		if strings.Contains(all, k) {
			t.Fatalf("секрет виден: %s", all)
		}
	}
	if shown[0] != saved[0] || !strings.Contains(shown[1], "PublicKey = "+kPub) || !strings.Contains(shown[2], "Endpoint = 203.0.113.9:443") {
		t.Fatalf("показано: %q", shown)
	}
	for _, e := range saved {
		if l := entryLabel(e); strings.Contains(l, kPriv) || strings.Contains(l, kPSK) || strings.Contains(l, kHPK) {
			t.Fatalf("секрет в подписи: %s", l)
		}
	}
	// не меняли: вернулись сохранённые записи (и ссылка vpn:// осталась ссылкой)
	var lines []string
	for _, l := range strings.Split(strings.Join(shown, "\n\n"), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			lines = append(lines, l)
		}
	}
	got, err := validServers(lines, saved)
	if err != nil || strings.Join(got, "\x00") != strings.Join(saved, "\x00") {
		t.Fatalf("без изменений: %v\n%q", err, got)
	}
	// поменяли MTU, ключи не трогали — ключи из сохранённого профиля
	edited := strings.Replace(shown[1], "MTU = 1280", "MTU = 1300", 1)
	got, err = validServers([]string{edited}, saved)
	if err != nil || len(got) != 1 || !strings.Contains(got[0], "MTU = 1300") || !strings.Contains(got[0], "PrivateKey = "+kPriv) ||
		!strings.Contains(got[0], "HeaderProtectionKey = "+kHPK) || strings.Contains(got[0], HiddenSecret) {
		t.Fatalf("правка: %v %q", err, got)
	}
	// другой сервер со скрытыми ключами — отказ
	other := strings.Replace(shown[1], "203.0.113.7", "203.0.113.70", 1)
	if _, err := validServers([]string{other}, saved); err == nil {
		t.Fatal("скрытые ключи чужого сервера приняты")
	}
}

// Конфиг с серверами AmneziaWG: они в endpoints, группы ссылаются на их теги,
// sing-box принимает конфиг (core.Check).
func TestAWGConfigCheck(t *testing.T) {
	servers, _ := ParseServers([]byte(vless("1.2.3.4", "VLESS") + "\n" + awgConf("AWG", "203.0.113.7")))
	if len(servers) != 2 {
		t.Fatal("серверы не разобраны")
	}
	cfg := placeServers(Obj{"log": Obj{"disabled": true}, "route": Obj{"final": PoolTag}},
		groupOutbounds(PoolTag, servers), serverObjs(servers))
	if eps := da(cfg["endpoints"]); len(eps) != 1 || ds(dm(eps[0])["tag"]) != "AWG" {
		t.Fatalf("endpoints: %v", cfg["endpoints"])
	}
	for _, o := range da(cfg["outbounds"]) {
		if isEndpoint(dm(o)) {
			t.Fatal("AmneziaWG в outbounds")
		}
	}
	if err := core.Check(marshal(cfg)); err != nil {
		t.Fatalf("конфиг с AmneziaWG: %v", err)
	}
	// неверный ключ — sing-box отклоняет, ключа в сообщении нет
	_, bad, _ := fromConf(strings.Replace(awgConf("x", "203.0.113.7"), kPriv, "не-ключ", 1))
	bad["tag"] = "bad"
	err := core.Check(marshal(placeServers(Obj{}, nil, []Obj{bad})))
	if err == nil || !strings.Contains(err.Error(), "private_key") {
		t.Fatalf("неверный ключ: %v", err)
	}
	// защита заголовков требует S1–S4 ≥ 12 — это проверяет amneziawg-go при запуске, не при Check;
	// а jmin > jmax видно сразу
	_, bad, _ = fromConf(strings.Replace(awgConf("x", "203.0.113.7"), "Jmin = 40", "Jmin = 90", 1))
	bad["tag"] = "bad"
	if err := core.Check(marshal(placeServers(Obj{}, nil, []Obj{bad}))); err == nil {
		t.Fatal("jmin > jmax принят")
	}
	// validateOutbounds отбрасывает только плохой
	var warns []string
	r := &run{Out: Out{Line: func(l string) { warns = append(warns, l) }}}
	good := r.validateOutbounds(append(servers, &Server{Name: "bad", Outbound: bad}))
	if len(good) != 2 {
		t.Fatalf("после проверки: %v", names(good))
	}
	if w := strings.Join(warns, "\n"); !strings.Contains(w, "bad") || strings.Contains(w, kPriv) {
		t.Fatalf("предупреждения: %s", w)
	}
}

func TestProtoLabel(t *testing.T) {
	const id = "11111111-2222-3333-4444-555555555555"
	plainWG := "# WG\n[Interface]\nPrivateKey = " + kPriv + "\nAddress = 10.8.1.4/32\n" +
		"[Peer]\nPublicKey = " + kPub + "\nAllowedIPs = 0.0.0.0/0\nEndpoint = 203.0.113.9:51820\n"
	links := strings.Join([]string{
		"vless://" + id + "@203.0.113.1:443?security=reality&sni=example.com&pbk=" + strings.TrimRight(strings.NewReplacer("+", "-", "/", "_").Replace(kPub), "=") + "&sid=ab&type=grpc&serviceName=x#R",
		"vless://" + id + "@203.0.113.2:443?security=tls&sni=example.com&type=ws&path=/w#T",
		"vless://" + id + "@203.0.113.3:80?security=none#N",
		"trojan://secret@203.0.113.4:443?sni=example.com#Tr",
		"hysteria2://secret@203.0.113.5:443?sni=example.com&obfs=salamander&obfs-password=p#H",
		awgConf("AWG", "203.0.113.6"),
		plainWG,
	}, "\n")
	servers, problems := ParseServers([]byte(links))
	if len(problems) > 0 {
		t.Fatalf("проблемы: %v", problems)
	}
	want := map[string]string{
		"R": "VLESS · Reality · gRPC", "T": "VLESS · TLS · WS", "N": "VLESS", "Tr": "Trojan · TLS",
		"H": "Hysteria2 · Salamander", "AWG": "AmneziaWG", "WG": "WireGuard",
	}
	got := map[string]string{}
	for _, s := range servers {
		got[s.Name] = s.Proto
	}
	for name, w := range want {
		if got[name] != w {
			t.Errorf("%s: протокол %q, нужно %q", name, got[name], w)
		}
	}
	for _, s := range servers { // метка — без ключей
		for _, k := range []string{kPriv, kPSK, kHPK, "secret"} {
			if strings.Contains(s.Proto, k) {
				t.Errorf("%s: секрет в метке протокола", s.Name)
			}
		}
	}
}
