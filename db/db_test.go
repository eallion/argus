package db

import (
	"path/filepath"
	"testing"
	"time"
)

func TestCertFingerprintAndSharedHosts(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "test.db")
	d, err := InitDB(dbPath)
	if err != nil {
		t.Fatalf("Init db: %v", err)
	}
	defer d.Close()

	domA, err := d.AddDomain("api.example.com", "443", true, false, false, "", false, false, "")
	if err != nil {
		t.Fatalf("add domA: %v", err)
	}
	domB, err := d.AddDomain("cdn.example.com", "443", true, false, false, "", false, false, "")
	if err != nil {
		t.Fatalf("add domB: %v", err)
	}
	domC, err := d.AddDomain("edge.other.org", "443", true, false, true, "1.1.1.1", false, false, "")
	if err != nil {
		t.Fatalf("add domC: %v", err)
	}
	domD, err := d.AddDomain("isolated.test", "443", true, false, false, "", false, false, "")
	if err != nil {
		t.Fatalf("add domD: %v", err)
	}

	exp := time.Now().UTC().Add(240 * time.Hour)
	fpShared := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	fpUnique := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	certJSON := `{"fingerprint":"` + fpShared + `","dns_names":["*.example.com","edge.other.org"]}`

	if err := d.UpdateDomainCheckResult(domA.ID, 10, &exp, "Let's Encrypt", "notice", "", "", fpShared, certJSON, 0, nil, "skipped", ""); err != nil {
		t.Fatalf("update domA: %v", err)
	}
	if err := d.UpdateDomainCheckResult(domB.ID, 10, &exp, "Let's Encrypt", "notice", "", "", fpShared, certJSON, 0, nil, "skipped", ""); err != nil {
		t.Fatalf("update domB: %v", err)
	}
	nodeDetails := `[{"type":"A","node":"1.1.1.1","alias":"Node1","days_left":10,"issuer":"Let's Encrypt","fingerprint":"` + fpShared + `","status":"notice"}]`
	if err := d.UpdateDomainCheckResult(domC.ID, 10, &exp, "Let's Encrypt", "notice", "", nodeDetails, "", "", 0, nil, "skipped", ""); err != nil {
		t.Fatalf("update domC: %v", err)
	}
	if err := d.UpdateDomainCheckResult(domD.ID, 90, &exp, "DigiCert", "healthy", "", "", fpUnique, "", 0, nil, "skipped", ""); err != nil {
		t.Fatalf("update domD: %v", err)
	}

	gotDomA, err := d.GetDomainByID(domA.ID)
	if err != nil {
		t.Fatalf("GetDomainByID: %v", err)
	}
	if gotDomA.SSLCertFingerprint != fpShared || gotDomA.SSLCertInfo != certJSON {
		t.Errorf("unexpected stored cert fields: fp=%q info=%q", gotDomA.SSLCertFingerprint, gotDomA.SSLCertInfo)
	}

	shared, err := d.GetSharedCertHosts(fpShared, domA.ID)
	if err != nil {
		t.Fatalf("GetSharedCertHosts: %v", err)
	}
	if len(shared) != 2 || shared[0] != "cdn.example.com" || shared[1] != "edge.other.org" {
		t.Errorf("expected [cdn.example.com edge.other.org], got %v", shared)
	}
}
