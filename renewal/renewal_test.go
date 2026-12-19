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

func TestPermissionErrorDetection(t *testing.T) {
	var err error = &PermissionError{Platform: "cloudflare", Message: "Cloudflare 凭据无权限：需要 SSL and Certificates Read 权限"}
	if !IsPermissionError(err) {
		t.Fatal("expected permission error")
	}
	if IsPermissionError(assertError("boom")) {
		t.Fatal("generic error must not be treated as permission error")
	}
}

type assertError string

func (e assertError) Error() string { return string(e) }
