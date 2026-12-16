package awg

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
)

// peerConfig — пир после проверки опций.
type peerConfig struct {
	destination  M.Socksaddr    // адрес сервера: IP или домен (домен разрешается при запуске)
	endpoint     netip.AddrPort // заполнен, если адрес — IP
	publicKeyHex string
	pskHex       string
	allowedIPs   []netip.Prefix
	keepalive    Range
}

// decodeKey — ключ в base64 (как в .conf) → hex для UAPI. В ошибке ключа нет: только чей он.
func decodeKey(name, b64 string) (string, error) {
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil || len(b) != 32 {
		return "", E.New(name, ": нужен ключ из 32 байт в base64")
	}
	return hex.EncodeToString(b), nil
}

// deviceIPC — настройки устройства в формате UAPI (без пиров). Секреты в ошибки не попадают.
func deviceIPC(o EndpointOptions) (string, error) {
	if o.PrivateKey == "" {
		return "", E.New("нет private_key")
	}
	priv, err := decodeKey("private_key", o.PrivateKey)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	b.WriteString("private_key=" + priv)
	num := func(k string, v uint32) {
		if v != 0 {
			b.WriteString("\n" + k + "=" + strconv.FormatUint(uint64(v), 10))
		}
	}
	if o.Jmin > o.Jmax {
		return "", E.New("jmin больше jmax")
	}
	num("jc", o.Jc)
	num("jmin", o.Jmin)
	num("jmax", o.Jmax)
	for i, s := range []uint32{o.S1, o.S2, o.S3, o.S4} {
		if s > 65535 {
			return "", E.New("s", i+1, ": больше 65535")
		}
		num("s"+strconv.Itoa(i+1), s)
	}
	rng := func(k string, v Range) error {
		if v == "" {
			return nil
		}
		if !v.Valid() {
			return E.New(k, ": неверный диапазон «", string(v), "»")
		}
		b.WriteString("\n" + k + "=" + string(v))
		return nil
	}
	for i, h := range []Range{o.H1, o.H2, o.H3, o.H4} {
		if err := rng("h"+strconv.Itoa(i+1), h); err != nil {
			return "", err
		}
	}
	for i, p := range []string{o.I1, o.I2, o.I3, o.I4, o.I5} {
		if p = strings.TrimSpace(p); p != "" {
			if strings.ContainsAny(p, "\n\r") {
				return "", E.New("i", i+1, ": перевод строки")
			}
			b.WriteString("\ni" + strconv.Itoa(i+1) + "=" + p)
		}
	}
	if o.HeaderProtectionKey != "" {
		hpk, err := decodeKey("header_protection_key", o.HeaderProtectionKey)
		if err != nil {
			return "", err
		}
		b.WriteString("\nheader_protection_key=" + hpk)
	}
	for _, x := range []struct {
		k string
		v Range
	}{
		{"content_padding_addition", o.ContentPaddingAddition},
		{"rekey_after_time", o.RekeyAfterTime},
		{"rekey_timeout", o.RekeyTimeout},
		{"reject_after_time", o.RejectAfterTime},
		{"keepalive_timeout", o.KeepaliveTimeout},
		{"max_handshake_attempts", o.MaxHandshakeAttempts},
	} {
		if err := rng(x.k, x.v); err != nil {
			return "", err
		}
	}
	if o.RandomTrailers {
		b.WriteString("\nrandom_trailers=true")
	}
	if o.DisableCookies {
		b.WriteString("\ndisable_cookies=true")
	}
	return b.String(), nil
}

// parsePeers проверяет пиров. Без пиров и без allowed_ips endpoint бесполезен.
func parsePeers(peers []PeerOptions) ([]peerConfig, error) {
	if len(peers) == 0 {
		return nil, E.New("нет пиров")
	}
	var out []peerConfig
	for i, p := range peers {
		pc := peerConfig{allowedIPs: p.AllowedIPs, keepalive: p.PersistentKeepaliveInterval}
		if p.Address == "" || p.Port == 0 {
			return nil, E.New("пир ", i, ": нет адреса или порта сервера")
		}
		pc.destination = M.ParseSocksaddrHostPort(p.Address, p.Port)
		if pc.destination.Addr.IsValid() {
			pc.endpoint = pc.destination.AddrPort()
		}
		var err error
		if pc.publicKeyHex, err = decodeKey(fmt.Sprint("пир ", i, ": public_key"), p.PublicKey); err != nil {
			return nil, err
		}
		if p.PreSharedKey != "" {
			if pc.pskHex, err = decodeKey(fmt.Sprint("пир ", i, ": pre_shared_key"), p.PreSharedKey); err != nil {
				return nil, err
			}
		}
		if len(p.AllowedIPs) == 0 {
			return nil, E.New("пир ", i, ": нет allowed_ips")
		}
		if !pc.keepalive.Valid() {
			return nil, E.New("пир ", i, ": неверный persistent_keepalive_interval")
		}
		out = append(out, pc)
	}
	return out, nil
}

// ipcLines — пир в формате UAPI. endpoint — уже разрешённый адрес сервера.
func (c peerConfig) ipcLines(endpoint netip.AddrPort) string {
	var b strings.Builder
	b.WriteString("\npublic_key=" + c.publicKeyHex)
	if endpoint.IsValid() {
		b.WriteString("\nendpoint=" + endpoint.String())
	}
	if c.pskHex != "" {
		b.WriteString("\npreshared_key=" + c.pskHex)
	}
	for _, p := range c.allowedIPs {
		b.WriteString("\nallowed_ip=" + p.String())
	}
	if c.keepalive != "" && c.keepalive != "0" {
		b.WriteString("\npersistent_keepalive_interval=" + string(c.keepalive))
	}
	return b.String()
}
