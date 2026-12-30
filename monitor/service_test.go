package monitor

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"argus/db"
	"argus/notifier"
)

func TestCheckDomain_PreservesCertInfoOnErrorAndRecordsHistory(t *testing.T) {
	database, err := db.InitDB(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	defer database.Close()
	_ = database.SetSetting("timeout", "1s")

	dom, err := database.AddDomain("closed-port.example.invalid", "1", true, false, false, "", false, false, "")
	if err != nil {
		t.Fatalf("AddDomain: %v", err)
	}
	oldFP := "abc123"
	oldInfo := `{"fingerprint":"abc123","subject":"old"}`
	exp := time.Now().UTC().Add(48 * time.Hour)
	if err := database.UpdateDomainCheckResult(dom.ID, 2, &exp, "Old CA", "critical", "", "", oldFP, oldInfo, 0, nil, "skipped", ""); err != nil {
		t.Fatalf("seed result: %v", err)
	}

	svc := NewService(database, "test", func(string) *notifier.Notifier { return nil }, nil)
	loaded, _ := database.GetDomainByID(dom.ID)
	updated, err := svc.CheckDomain(context.Background(), loaded)
	if err != nil {
		t.Fatalf("CheckDomain: %v", err)
	}
	if updated.SSLStatus != "error" {
		t.Fatalf("expected error status for closed port, got %q", updated.SSLStatus)
	}
	if updated.SSLCertFingerprint != oldFP || updated.SSLCertInfo != oldInfo {
		t.Errorf("expected old cert metadata preserved, got fp=%q info=%q", updated.SSLCertFingerprint, updated.SSLCertInfo)
	}
	hist, err := database.GetCheckHistory(dom.ID, 5)
	if err != nil || len(hist) != 1 {
		t.Fatalf("expected 1 history row, got %v err=%v", hist, err)
	}
}
