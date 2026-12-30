package monitor

import (
	"context"
	"errors"
	"net"
	"path/filepath"
	"testing"
	"time"

	"argus/db"
	"argus/notifier"
)

func TestIsTransientCheckError(t *testing.T) {
	transient := []error{
		errors.New("dial tcp: lookup a.example.com: i/o timeout"),
		errors.New("lookup a.example.com: no such host"),
		errors.New("context deadline exceeded"),
		errors.New("read tcp: connection reset by peer"),
		errors.New("remote error: tls: internal error"),
		&net.DNSError{Err: "i/o timeout", IsTimeout: true},
	}
	for _, err := range transient {
		if !isTransientCheckError(err) {
			t.Errorf("expected transient: %v", err)
		}
	}

	deterministic := []error{
		errors.New("证书域名不匹配 (SNI 不符): x509: certificate is valid for other.example.com"),
		errors.New("证书已被吊销 (OCSP revoked)"),
		errors.New("x509: certificate has expired or is not yet valid"),
		errors.New("no peer certificates presented"),
		nil,
	}
	for _, err := range deterministic {
		if isTransientCheckError(err) {
			t.Errorf("expected non-transient: %v", err)
		}
	}
}

func TestProcessDomainAlertClearsPendingOnRecovery(t *testing.T) {
	database, err := db.InitDB(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	defer database.Close()

	host := "203.0.113.10"
	if _, err := database.AddDomain(host, "443", true, false, false, "", false, false, ""); err != nil {
		t.Fatalf("AddDomain: %v", err)
	}
	if err := database.UpsertPendingAlert(host, "", []string{"- SSL 证书 [检测失败]: dial tcp: lookup " + host + ": i/o timeout"}, "critical"); err != nil {
		t.Fatalf("UpsertPendingAlert: %v", err)
	}
	svc := NewService(database, "test", func(string) *notifier.Notifier { return nil }, nil)
	updated := &db.Domain{
		Host:           host,
		Port:           "443",
		CheckSSL:       true,
		SSLStatus:      "healthy",
		SSLDetails:     "",
		PlatformSource: "other",
		LastAlertSSLAt: func() *time.Time { now := time.Now().UTC(); return &now }(),
	}
	svc.processDomainAlert(context.Background(), updated)
	if pending, _ := database.ListPendingAlerts(); len(pending) != 0 {
		t.Fatalf("recovered target should clear pending alert, got %d", len(pending))
	}
}

func TestUnrecoveredErrorKeepsPendingAlert(t *testing.T) {
	if targetRecoveredForPending(&db.Domain{CheckSSL: true, SSLStatus: "error", CheckDomain: false}) {
		t.Fatal("error status must not be treated as recovered")
	}
	if !targetRecoveredForPending(&db.Domain{CheckSSL: true, SSLStatus: "healthy", CheckDomain: true, DomainStatus: "skipped"}) {
		t.Fatal("healthy/skipped target should be treated as recovered")
	}
}
