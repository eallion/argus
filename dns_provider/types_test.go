package dns_provider

import (
	"reflect"
	"testing"
)

func TestFilterBlacklist(t *testing.T) {
	domains := []string{
		"example.com",
		"www.example.com",
		"mail.example.com",
		"smtp.example.com",
		"dev-api.example.com",
		"internal.corp.example.com",
		"test.example.com",
	}

	blacklist := []string{
		"mail",               // prefix match
		"smtp.example.com",   // exact match
		"dev-*",              // prefix wildcard
		"*.corp.example.com", // wildcard sub
	}

	allowed, blocked := FilterBlacklist(domains, "example.com", blacklist)

	expectedAllowed := []string{
		"example.com",
		"www.example.com",
		"test.example.com",
	}

	expectedBlocked := []string{
		"mail.example.com",
		"smtp.example.com",
		"dev-api.example.com",
		"internal.corp.example.com",
	}

	if !reflect.DeepEqual(allowed, expectedAllowed) {
		t.Errorf("allowed mismatch, got %v, want %v", allowed, expectedAllowed)
	}

	if !reflect.DeepEqual(blocked, expectedBlocked) {
		t.Errorf("blocked mismatch, got %v, want %v", blocked, expectedBlocked)
	}
}

func TestIsMonitorableHostname(t *testing.T) {
	cases := []struct {
		name string
		want bool
	}{
		{"example.com", true},
		{"www.example.com", true},
		{"xn--fiqs8s.example.com", true},
		{"_acme-challenge.aigcs.eallion.com", false},
		{"_dmarc.example.com", false},
		{"*.example.com", false},
		{"a_b.example.com", false},
		{"-bad.example.com", false},
		{"", false},
	}
	for _, c := range cases {
		if got := IsMonitorableHostname(c.name); got != c.want {
			t.Errorf("IsMonitorableHostname(%q) = %v, want %v", c.name, got, c.want)
		}
	}
}
