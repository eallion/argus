package hostinfo

import (
	"context"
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
		{"100.64.0.1", true},
		{"100.100.100.100", true},
		{"100.127.255.254", true},
		{"::ffff:100.64.0.1", true},
		{"100.63.255.255", false},
		{"100.128.0.0", false},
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
	if got := matchSuffix("www.eallion.cn.pages.dnsoe4.com", cnameBrands); got != "腾讯云 EdgeOne" {
		t.Fatalf("edgeone pages cname brand = %q", got)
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

func TestMatchNSBrand(t *testing.T) {
	cases := []struct {
		host string
		want string
	}{
		{"ns1.cloudflare.com", "Cloudflare"},
		{"f1g1ns1.dnspod.net", "腾讯云 DNSPod"},
		{"ns1.dnsv2.com", "腾讯云 DNSPod"},
		{"dns1.hichina.com", "阿里云 DNS"},
		{"ns-123.awsdns-45.com", "AWS Route 53"},
		{"ns1.eo.dnse0.com", "腾讯云 EdgeOne"},
		{"ns1.qeodns.com", "腾讯云 EdgeOne"},
		{"ns2.qeodns.com", "腾讯云 EdgeOne"},
		{"ns1.edgeone.ai", "腾讯云 EdgeOne"},
		{"kilimanjaro.ns.atrustdns.com", "阿里云 ESA"},
		{"pacific.ns.atrustdns.com", "阿里云 ESA"},
		{"ns1.unknown.example", ""},
	}
	for _, c := range cases {
		if got := matchNSBrand(c.host); got != c.want {
			t.Errorf("matchNSBrand(%q)=%q want %q", c.host, got, c.want)
		}
	}
}

func TestIsPrivateHost(t *testing.T) {
	cases := []struct {
		host string
		want bool
	}{
		{"192.168.1.10", true},
		{"100.64.0.1", true},
		{"1.1.1.1", false},
		{"", false},
	}
	for _, c := range cases {
		if got := IsPrivateHost(context.Background(), c.host); got != c.want {
			t.Errorf("IsPrivateHost(%q)=%v want %v", c.host, got, c.want)
		}
	}
}

func TestContainsPrivateIP(t *testing.T) {
	cases := []struct {
		text string
		want bool
	}{
		{"dial tcp 192.168.0.2:443: i/o timeout", true},
		{"dial tcp 100.64.0.1:443: i/o timeout", true},
		{"dial tcp [fd7a:115c:a1e0::1]:443: i/o timeout", true},
		{"dial tcp 1.1.1.1:443: i/o timeout", false},
		{"remote error: tls: internal error", false},
		{"", false},
	}
	for _, c := range cases {
		if got := ContainsPrivateIP(c.text); got != c.want {
			t.Errorf("ContainsPrivateIP(%q)=%v want %v", c.text, got, c.want)
		}
	}
}
