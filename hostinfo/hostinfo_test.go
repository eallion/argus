package hostinfo

import (
	"net"
	"testing"
)

func TestPrivateIPDetection(t *testing.T) {
	cases := []struct {
		ip   string
		want bool
	}{
		{"127.0.0.1", true},
		{"10.0.0.1", true},
		{"172.16.1.1", true},
		{"192.168.1.1", true},
		{"169.254.1.1", true},
		{"::1", true},
		{"fc00::1", true},
		{"1.1.1.1", false},
		{"2606:4700:4700::1111", false},
	}
	for _, c := range cases {
		if got := isPrivateIP(net.ParseIP(c.ip)); got != c.want {
			t.Errorf("isPrivateIP(%s)=%v want %v", c.ip, got, c.want)
		}
	}
}

func TestMatchBrandSuffix(t *testing.T) {
	if got := matchSuffix("cdn.example.com.eo.dnse0.com", cnameBrands); got != "腾讯云 EdgeOne" {
		t.Fatalf("edgeone cname brand = %q", got)
	}
	if got := matchSuffix("example.com.ns.cloudflare.com", nsBrands); got != "Cloudflare" {
		t.Fatalf("cloudflare ns brand = %q", got)
	}
}

func TestASNQueryName(t *testing.T) {
	if got := asnQueryName(net.ParseIP("1.2.3.4")); got != "4.3.2.1.origin.asn.cymru.com" {
		t.Fatalf("ipv4 asn query = %q", got)
	}
	if got := asnQueryName(net.ParseIP("2001:db8::1")); got == "" {
		t.Fatal("ipv6 asn query should not be empty")
	}
}
