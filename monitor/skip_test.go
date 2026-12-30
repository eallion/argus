package monitor

import (
	"context"
	"path/filepath"
	"testing"

	"argus/db"
	"argus/notifier"
)

func TestClassifySkippedTarget(t *testing.T) {
	cases := []struct {
		host string
		want bool
	}{
		{"_acme-challenge.example.com", true},
		{"mail.example.com", true},
		{"smtp.example.com", true},
		{"verify.example.com", true},
		{"127.0.0.1", true},
		{"192.168.1.10", true},
	}
	for _, c := range cases {
		skip, _ := classifySkippedTarget(context.Background(), &db.Domain{Host: c.host})
		if skip != c.want {
			t.Errorf("classifySkippedTarget(%s) = %v, want %v", c.host, skip, c.want)
		}
	}
}

func TestCheckDomainSkipsNonWebAndClearsPending(t *testing.T) {
	database, err := db.InitDB(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	defer database.Close()

	host := "smtp.example.com"
	dom, err := database.AddDomain(host, "443", true, false, false, "", false, false, "")
	if err != nil {
		t.Fatalf("AddDomain: %v", err)
	}
	if err := database.UpdateDomainCheckResult(dom.ID, 0, nil, "", "error", "dial tcp: timeout", "", "", "", 0, nil, "skipped", ""); err != nil {
		t.Fatalf("seed result: %v", err)
	}
	if err := database.UpsertPendingAlert(host, "", []string{"- SSL 证书 [检测失败]: timeout"}, "critical"); err != nil {
		t.Fatalf("UpsertPendingAlert: %v", err)
	}

	svc := NewService(database, "test", func(string) *notifier.Notifier { return nil }, nil)
	loaded, _ := database.GetDomainByID(dom.ID)
	updated, err := svc.CheckDomain(context.Background(), loaded)
	if err != nil {
		t.Fatalf("CheckDomain: %v", err)
	}
	if updated.SSLStatus != "skipped" || updated.DomainStatus != "skipped" {
		t.Fatalf("expected skipped statuses, got ssl=%q domain=%q", updated.SSLStatus, updated.DomainStatus)
	}
	if pending, _ := database.ListPendingAlerts(); len(pending) != 0 {
		t.Fatalf("skipped target should clear pending alert, got %d", len(pending))
	}
}
