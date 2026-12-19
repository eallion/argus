package renewal

import "testing"

func TestHostMatches(t *testing.T) {
	cases := []struct {
		host, pattern string
		want          bool
	}{
		{"www.example.com", "www.example.com", true},
		{"www.example.com", "*.example.com", true},
		{"a.b.example.com", "*.example.com", false},
		{"example.com", "*.example.com", false},
		{"www.example.com", "example.com", false},
	}
	for _, c := range cases {
		if got := hostMatches(c.host, c.pattern); got != c.want {
			t.Errorf("hostMatches(%q,%q)=%v want %v", c.host, c.pattern, got, c.want)
		}
	}
}

func TestFindAutoCertFlag(t *testing.T) {
	data := map[string]interface{}{
		"data": map[string]interface{}{
			"cert_auto_renew": true,
		},
	}
	flag, key, ok := findAutoCertFlag(data)
	if !ok || !flag || key != "data.cert_auto_renew" {
		t.Fatalf("unexpected flag=%v key=%q ok=%v", flag, key, ok)
	}
}

func TestFailureAlertDays(t *testing.T) {
	if got := FailureAlertDays("cloudflare", 0); got != 7 {
		t.Fatalf("cloudflare default=%d", got)
	}
	if got := FailureAlertDays("dogecloud", 0); got != 5 {
		t.Fatalf("dogecloud default=%d", got)
	}
	if got := FailureAlertDays("cloudflare", 3); got != 3 {
		t.Fatalf("override=%d", got)
	}
}
