package server

import (
	"path/filepath"
	"testing"

	"argus/db"
	"argus/dns_provider"
)

func TestExecuteDNSSync_MarksNonWebTargetsRecordOnly(t *testing.T) {
	database, err := db.InitDB(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	defer database.Close()

	mock := &mockProvider{
		records: []dns_provider.Record{
			{Name: "example.com", Type: "A", Value: "1.1.1.1"},
			{Name: "www.example.com", Type: "A", Value: "1.1.1.1"},
			{Name: "mail.example.com", Type: "A", Value: "1.1.1.2"},
			{Name: "smtp.example.com", Type: "CNAME", Value: "smtp.gmail.com"},
			{Name: "verify.example.com", Type: "CNAME", Value: "verify.example.net"},
		},
	}
	dns_provider.RegisterProvider(mock, dns_provider.ProviderMeta{Type: "mock_sync_test", Name: "MockSyncTest"})
	srv := &Server{db: database}
	bTrue := true
	cfg := dns_provider.ProviderConfig{ProviderType: "mock_sync_test", AuthKey: "dummy"}
	if _, err := srv.ExecuteDNSSync("example.com", cfg, nil, "443", &bTrue, true, 0); err != nil {
		t.Fatalf("ExecuteDNSSync: %v", err)
	}

	all, _ := database.GetAllDomains()
	got := make(map[string]db.Domain)
	for _, d := range all {
		got[d.Host] = d
	}
	for _, host := range []string{"mail.example.com", "smtp.example.com", "verify.example.com"} {
		d, ok := got[host]
		if !ok {
			t.Fatalf("expected %s to be imported as record-only target", host)
		}
		if d.CheckSSL || d.CheckDomain {
			t.Errorf("%s should skip both checks, got ssl=%v domain=%v", host, d.CheckSSL, d.CheckDomain)
		}
	}
	if d := got["www.example.com"]; !d.CheckSSL {
		t.Error("www.example.com should keep SSL check enabled")
	}
}
