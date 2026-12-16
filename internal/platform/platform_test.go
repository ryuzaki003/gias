package platform

import (
	"slices"
	"testing"
)

// Вывод `scutil --dns` с Mac: DNS роутера, публичный, IPv6 со ссылкой на зону, адрес
// туннеля gias и повторы в разных resolver-блоках.
const scutilDNS = `DNS configuration

resolver #1
  search domain[0] : lan
  nameserver[0] : 192.168.1.1
  nameserver[1] : 8.8.8.8
  nameserver[2] : fe80::1%en0
  if_index : 14 (en0)
  flags    : Request A records
  reach    : 0x00020002 (Reachable,Directly Reachable Address)

resolver #2
  domain   : local
  options  : mdns

DNS configuration (for scoped queries)

resolver #1
  nameserver[0] : 192.168.1.1
  nameserver[1] : 2001:db8::53
  nameserver[2] : 198.18.0.2
  nameserver[3] : 127.0.0.1
  if_index : 14 (en0)
`

func TestParseResolvers(t *testing.T) {
	got := parseResolvers(scutilDNS)
	want := []string{"192.168.1.1", "8.8.8.8", "2001:db8::53"}
	if !slices.Equal(got, want) {
		t.Errorf("DNS-серверы: %v, ждали %v", got, want)
	}
	if r := parseResolvers(""); len(r) != 0 {
		t.Errorf("пустой вывод: %v", r)
	}
}
