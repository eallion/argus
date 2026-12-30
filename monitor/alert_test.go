package monitor

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"argus/db"
	"argus/notifier"
	"argus/renewal"
)

func TestEvaluateTargetAlertTierOnce(t *testing.T) {
	tiers := []int{30, 15, 7, 3, 1}
	now := time.Now().UTC()
	should, tier, _, _ := evaluateTargetAlert("healthy", 60, 0, nil, "tier_once", tiers, now)
	if should || tier != 0 {
		t.Fatalf("healthy should reset tier")
	}
	should, tier, _, _ = evaluateTargetAlert("info", 25, 0, nil, "tier_once", tiers, now)
	if !should || tier != 30 {
		t.Fatalf("expected first 30-day alert, got should=%v tier=%d", should, tier)
	}
	should, tier, _, _ = evaluateTargetAlert("info", 24, 30, nil, "tier_once", tiers, now)
	if should || tier != 30 {
		t.Fatalf("same tier must not repeat in tier_once, got should=%v tier=%d", should, tier)
	}
	should, _, _, _ = evaluateTargetAlert("warning", 6, 30, nil, "tier_once", tiers, now)
	if !should {
		t.Fatalf("crossing into smaller tier should alert")
	}
}

func TestParseAlertThresholds(t *testing.T) {
	got := parseAlertThresholds("7,30, 15,7,bad,0")
	want := []int{30, 15, 7}
	if len(got) != len(want) {
		t.Fatalf("got %v want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v want %v", got, want)
		}
	}
}

func TestAutoRenewalDelayedFailureAlert(t *testing.T) {
	database, err := db.InitDB(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	defer database.Close()
	dom, err := database.AddDomain("cdn.example.com", "443", true, false, false, "", false, true, "")
	if err != nil {
		t.Fatalf("AddDomain: %v", err)
	}
	exp := time.Now().UTC().Add(5 * 24 * time.Hour)
	if err := database.UpdateDomainCheckResultWithCert(dom.ID, 5, &exp, "Google Trust Services", "warning", "", "", "", "", false, nil, "", "", "", 0, nil, "skipped", ""); err != nil {
		t.Fatalf("seed result: %v", err)
	}
	now := time.Now().UTC()
	if err := database.UpdateDomainRenewal(dom.ID, "cloudflare", renewal.ModeAuto, renewal.SourceAPI, false, 7, &now, "{}", ""); err != nil {
		t.Fatalf("set renewal: %v", err)
	}
	updated, _ := database.GetDomainByID(dom.ID)
	svc := NewService(database, "test", func(string) *notifier.Notifier { return nil }, nil)
	svc.processDomainAlert(context.Background(), updated)
	_, total, _, err := database.GetNotifications(50, 0, false)
	if err != nil {
		t.Fatalf("notifications: %v", err)
	}
	if total != 1 {
		t.Fatalf("expected 1 delayed-failure notification, got %d", total)
	}
}

func TestPendingDeleteDomainDoesNotAlert(t *testing.T) {
	database, err := db.InitDB(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	defer database.Close()
	dom, err := database.AddDomain("gone.example.com", "443", true, false, false, "", false, false, "")
	if err != nil {
		t.Fatalf("AddDomain: %v", err)
	}
	if err := database.MarkDomainSyncPending(dom.ID, time.Now().UTC(), 1); err != nil {
		t.Fatalf("mark pending: %v", err)
	}
	updated, _ := database.GetDomainByID(dom.ID)
	svc := NewService(database, "test", func(string) *notifier.Notifier { return nil }, nil)
	if _, err := svc.CheckAndAlert(context.Background(), updated); err != nil {
		t.Fatalf("CheckAndAlert: %v", err)
	}
	_, total, _, err := database.GetNotifications(50, 0, false)
	if err != nil || total != 0 {
		t.Fatalf("pending-delete domain must not alert, total=%d err=%v", total, err)
	}
}

func TestRenewalHintForDomain(t *testing.T) {
	cases := []struct {
		name       string
		platform   string
		nsProvider string
		want       string
	}{
		{"platform wins", "Cloudflare", "腾讯云 DNSPod", "cloudflare"},
		{"ns fallback edgeone", "腾讯云 DNSPod", "腾讯云 EdgeOne", "edgeone"},
		{"ns fallback esa", "其他", "阿里云 ESA", "aliyun_esa"},
		{"none", "其他", "其他", ""},
	}
	for _, c := range cases {
		dom := &db.Domain{PlatformName: c.platform, NSProvider: c.nsProvider}
		if got := renewalHintForDomain(dom); got != c.want {
			t.Errorf("%s: got %q want %q", c.name, got, c.want)
		}
	}
}

func TestPrioritizeRenewalCreds(t *testing.T) {
	creds := []renewal.Credential{
		{ProviderType: "aliyun_esa", AuthKey: "a"},
		{ProviderType: "cloudflare", AuthKey: "c"},
		{ProviderType: "edgeone", AuthKey: "e"},
	}
	got := prioritizeRenewalCreds(creds, "edgeone")
	if len(got) != 3 || got[0].ProviderType != "edgeone" {
		t.Fatalf("expected edgeone first, got %+v", got)
	}
	if got := prioritizeRenewalCreds(creds, ""); len(got) != 3 || got[0].ProviderType != "aliyun_esa" {
		t.Fatalf("empty hint should preserve order, got %+v", got)
	}
}

func TestRenewalPlatformHint(t *testing.T) {
	cases := []struct {
		name string
		want string
	}{
		{"腾讯云 EdgeOne", "edgeone"},
		{"阿里云 ESA", "aliyun_esa"},
		{"Cloudflare", "cloudflare"},
		{"腾讯云 DNSPod", ""},
		{"其他", ""},
		{"", ""},
	}
	for _, c := range cases {
		if got := renewalPlatformHint(c.name); got != c.want {
			t.Errorf("renewalPlatformHint(%q)=%q want %q", c.name, got, c.want)
		}
	}
}

func TestSharedCertificateDoesNotAddReminder(t *testing.T) {
	database, err := db.InitDB(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	defer database.Close()
	domA, _ := database.AddDomain("a.example.com", "443", true, false, false, "", false, false, "")
	domB, _ := database.AddDomain("b.example.com", "443", true, false, false, "", false, false, "")
	exp := time.Now().UTC().Add(5 * 24 * time.Hour)
	fp := "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	certJSON := `{"fingerprint":"` + fp + `","dns_names":["*.example.com"]}`
	for _, id := range []int64{domA.ID, domB.ID} {
		if err := database.UpdateDomainCheckResult(id, 5, &exp, "Let's Encrypt", "warning", "", "", fp, certJSON, 0, nil, "skipped", ""); err != nil {
			t.Fatalf("seed result: %v", err)
		}
	}
	updated, _ := database.GetDomainByID(domA.ID)
	svc := NewService(database, "test", func(string) *notifier.Notifier { return nil }, nil)
	_, messages := svc.extractTargetAlertMessages(updated, true, "即将到期", false, "")
	if len(messages) == 0 {
		t.Fatal("expected SSL alert message")
	}
	for _, msg := range messages {
		if strings.Contains(msg, "共用证书") {
			t.Fatalf("shared certificate must not add reminder: %q", msg)
		}
	}
}

func TestPrivateHostDomainDoesNotAlert(t *testing.T) {
	database, err := db.InitDB(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	defer database.Close()
	dom, err := database.AddDomain("192.168.1.10", "443", true, false, false, "", false, false, "")
	if err != nil {
		t.Fatalf("AddDomain: %v", err)
	}
	if err := database.UpdateDomainCheckResultWithCert(dom.ID, 0, nil, "", "error", "dial tcp 192.168.1.10:443: i/o timeout", "", "", "", false, nil, "", "", "", 0, nil, "skipped", ""); err != nil {
		t.Fatalf("seed result: %v", err)
	}
	updated, _ := database.GetDomainByID(dom.ID)
	svc := NewService(database, "test", func(string) *notifier.Notifier { return nil }, nil)
	svc.processDomainAlert(context.Background(), updated)
	_, total, _, err := database.GetNotifications(50, 0, false)
	if err != nil || total != 0 {
		t.Fatalf("private host must not alert, total=%d err=%v", total, err)
	}
}

func TestFlushAggregatedSkipsStoredPrivateDomain(t *testing.T) {
	database, err := db.InitDB(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	defer database.Close()
	dom, err := database.AddDomain("internal.example.com", "443", true, false, false, "", false, false, "")
	if err != nil {
		t.Fatalf("AddDomain: %v", err)
	}
	now := time.Now().UTC()
	if err := database.UpdateDomainPlatform(dom.ID, "内网", "private", "IP: 192.168.0.2", false, &now); err != nil {
		t.Fatalf("set platform: %v", err)
	}
	if err := database.UpsertPendingAlert("internal.example.com", "", []string{"- SSL 证书 [检测失败]: timeout"}, "critical"); err != nil {
		t.Fatalf("UpsertPendingAlert: %v", err)
	}
	svc := NewService(database, "test", func(string) *notifier.Notifier { return nil }, nil)
	count, err := svc.FlushAggregated()
	if err != nil {
		t.Fatalf("FlushAggregated: %v", err)
	}
	if count != 0 {
		t.Fatalf("expected 0 notifications, got %d", count)
	}
	if pending, _ := database.ListPendingAlerts(); len(pending) != 0 {
		t.Fatalf("internal pending alerts should be cleaned, got %d", len(pending))
	}
}

func TestPrivateIPErrorMessageSuppressesAlert(t *testing.T) {
	dbDom := &db.Domain{
		Host:           "public.example.com",
		PlatformSource: "other",
		SSLError:       "dial tcp 192.168.0.2:443: i/o timeout",
	}
	if !isInternalTarget(context.Background(), dbDom) {
		t.Fatal("private IP in SSL error should be treated as internal")
	}
}
