package platform

import (
	"reflect"
	"testing"
)

func TestScutilParse(t *testing.T) {
	global := `<dictionary> {
  Network Signature : IPv4.Router=192.168.1.1
  PrimaryInterface : en0
  PrimaryService : 8A3C1E2F-1234-4ABC-9DEF-0123456789AB
  Router : 192.168.1.1
}
`
	if got := scutilPrimaryService(global); got != "8A3C1E2F-1234-4ABC-9DEF-0123456789AB" {
		t.Fatalf("PrimaryService = %q", got)
	}
	dns := `<dictionary> {
  DomainName : lan
  SearchDomains : <array> {
    0 : lan
  }
  ServerAddresses : <array> {
    0 : 192.168.1.1
    1 : 8.8.8.8
  }
  GiasAbsent : 1
}
`
	if got := scutilArray(dns, "ServerAddresses"); !reflect.DeepEqual(got, []string{"192.168.1.1", "8.8.8.8"}) {
		t.Fatalf("ServerAddresses = %v", got)
	}
	if got := scutilArray(dns, "SearchDomains"); !reflect.DeepEqual(got, []string{"lan"}) {
		t.Fatalf("SearchDomains = %v", got)
	}
	if got := scutilField(dns, "GiasAbsent"); got != "1" {
		t.Fatalf("GiasAbsent = %q", got)
	}
	if got := scutilField(dns, "DomainName"); got != "lan" {
		t.Fatalf("DomainName = %q", got)
	}
	if scutilNoKey(dns) || !scutilNoKey("  No such key\n") {
		t.Fatal("scutilNoKey")
	}
	if scutilPrimaryService("  No such key\n") != "" || scutilArray("  No such key\n", "ServerAddresses") != nil {
		t.Fatal("нет ключа — пусто")
	}
}
