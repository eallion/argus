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

func TestPendingAlertsOutboxHistoryAndPrune(t *testing.T) {
	d, err := InitDB(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("Init db: %v", err)
	}
	defer d.Close()
	dom, err := d.AddDomain("hist.example.com", "443", true, false, false, "", false, false, "")
	if err != nil {
		t.Fatalf("add domain: %v", err)
	}
	if err := d.AddCheckHistory(dom.ID, "healthy", 60, "skipped", 0, 123); err != nil {
		t.Fatalf("AddCheckHistory: %v", err)
	}
	hist, err := d.GetCheckHistory(dom.ID, 10)
	if err != nil || len(hist) != 1 || hist[0].LatencyMs != 123 {
		t.Fatalf("unexpected history: %v err=%v", hist, err)
	}
	if err := d.UpsertPendingAlert("a.example.com", "fp1", []string{"- warn"}, "warning"); err != nil {
		t.Fatalf("UpsertPendingAlert: %v", err)
	}
	if d.CountPendingAlerts() != 1 {
		t.Fatalf("expected 1 pending alert, got %d", d.CountPendingAlerts())
	}
	if err := d.DeletePendingAlerts([]string{"a.example.com"}); err != nil || d.CountPendingAlerts() != 0 {
		t.Fatalf("delete pending failed: %v count=%d", err, d.CountPendingAlerts())
	}
	if err := d.EnqueueOutbox("t", "c", "warning", "a.example.com", "boom"); err != nil {
		t.Fatalf("EnqueueOutbox: %v", err)
	}
	due, err := d.ListDueOutbox(time.Now().UTC().Add(2*time.Minute), 10)
	if err != nil || len(due) != 1 || due[0].Attempts != 1 {
		t.Fatalf("unexpected outbox: %v err=%v", due, err)
	}
	if err := d.DeleteOutbox(due[0].ID); err != nil {
		t.Fatalf("DeleteOutbox: %v", err)
	}
	if err := d.PruneOldData(30, 90); err != nil {
		t.Fatalf("PruneOldData: %v", err)
	}
}

func TestSyncOwnershipRenewalAndSyncRunAudit(t *testing.T) {
	d, err := InitDB(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	defer d.Close()
	items, err := d.BatchAddDomains([]DomainImportItem{{Host: "sync.example.com", Port: "443", Source: "dns_sync", SyncConfigID: 7}})
	if err != nil || items.Added != 1 {
		t.Fatalf("BatchAddDomains: %v %+v", err, items)
	}
	dom, _ := d.GetDomainByID(items.NewIDs[0])
	if dom.Source != "dns_sync" || dom.SyncConfigID != 7 {
		t.Fatalf("ownership not stored: %+v", dom)
	}
	now := time.Now().UTC()
	if err := d.MarkDomainSyncPending(dom.ID, now, 1); err != nil {
		t.Fatalf("MarkDomainSyncPending: %v", err)
	}
	dom, _ = d.GetDomainByID(dom.ID)
	if !dom.SyncPendingDelete || dom.SyncMissingCount != 1 {
		t.Fatalf("pending not stored: %+v", dom)
	}
	if err := d.ClearDomainSyncPending(dom.ID); err != nil {
		t.Fatalf("ClearDomainSyncPending: %v", err)
	}
	if err := d.UpdateDomainRenewal(dom.ID, "cloudflare", "auto", "api", false, 7, &now, `{"evidence":["test"]}`, ""); err != nil {
		t.Fatalf("UpdateDomainRenewal: %v", err)
	}
	dom, _ = d.GetDomainByID(dom.ID)
	if dom.RenewalMode != "auto" || dom.RenewalPlatform != "cloudflare" || dom.RenewalFailureAlertDays != 7 {
		t.Fatalf("renewal not stored: %+v", dom)
	}
	runID, err := d.CreateDNSSyncRun(7, "test")
	if err != nil {
		t.Fatalf("CreateDNSSyncRun: %v", err)
	}
	d.AddDNSSyncChange(runID, 7, dom.ID, dom.Host, "add", "test")
	if err := d.FinishDNSSyncRun(runID, "success", "ok", "", 1, 1, 0, 1, 0, 0, 0); err != nil {
		t.Fatalf("FinishDNSSyncRun: %v", err)
	}
	runs, err := d.ListDNSSyncRuns(7, 10)
	if err != nil || len(runs) != 1 || runs[0].Status != "success" {
		t.Fatalf("runs=%v err=%v", runs, err)
	}
	changes, err := d.ListDNSSyncChanges(runID)
	if err != nil || len(changes) != 1 || changes[0].Action != "add" {
		t.Fatalf("changes=%v err=%v", changes, err)
	}
}

func TestUpdateDomainPlatform(t *testing.T) {
	d, err := InitDB(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	defer d.Close()
	dom, err := d.AddDomain("platform.example.com", "443", true, false, false, "", false, false, "")
	if err != nil {
		t.Fatalf("AddDomain: %v", err)
	}
	now := time.Now().UTC()
	if err := d.UpdateDomainPlatform(dom.ID, "Cloudflare", "cname", "CNAME: cdn.cloudflare.net", false, &now); err != nil {
		t.Fatalf("UpdateDomainPlatform: %v", err)
	}
	got, err := d.GetDomainByID(dom.ID)
	if err != nil {
		t.Fatalf("GetDomainByID: %v", err)
	}
	if got.PlatformName != "Cloudflare" || got.PlatformSource != "cname" || got.PlatformManual || got.PlatformDetectedAt == nil {
		t.Fatalf("unexpected platform fields: %+v", got)
	}
	if err := d.UpdateDomainPlatform(dom.ID, "内网", "manual", "手动指定", true, &now); err != nil {
		t.Fatalf("UpdateDomainPlatform manual: %v", err)
	}
	got, _ = d.GetDomainByID(dom.ID)
	if got.PlatformName != "内网" || !got.PlatformManual || got.PlatformSource != "manual" {
		t.Fatalf("manual platform not stored: %+v", got)
	}
}

func TestUpdateDomainNS(t *testing.T) {
	d, err := InitDB(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	defer d.Close()
	dom, err := d.AddDomain("ns.example.com", "443", true, false, false, "", false, false, "")
	if err != nil {
		t.Fatalf("AddDomain: %v", err)
	}
	now := time.Now().UTC()
	if err := d.UpdateDomainNS(dom.ID, "Cloudflare", "NS: ns1.cloudflare.com", &now); err != nil {
		t.Fatalf("UpdateDomainNS: %v", err)
	}
	got, err := d.GetDomainByID(dom.ID)
	if err != nil {
		t.Fatalf("GetDomainByID: %v", err)
	}
	if got.NSProvider != "Cloudflare" || got.NSDetail != "NS: ns1.cloudflare.com" || got.NSDetectedAt == nil {
		t.Fatalf("unexpected ns fields: %+v", got)
	}
}

func TestSaveDNSSyncConfigAdoptsOrphanDomains(t *testing.T) {
	d, err := InitDB(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	defer d.Close()
	dom, err := d.AddDomain("migrated.example.com", "443", true, false, false, "", false, false, "")
	if err != nil {
		t.Fatalf("AddDomain: %v", err)
	}
	if err := d.UpdateDomainSyncOwner(dom.ID, "dns_sync", 999); err != nil {
		t.Fatalf("seed owner: %v", err)
	}
	conf := &DNSSyncConfig{Domain: "example.com", ProviderID: 0}
	if err := d.SaveDNSSyncConfig(conf); err != nil {
		t.Fatalf("SaveDNSSyncConfig: %v", err)
	}
	got, err := d.GetDomainByID(dom.ID)
	if err != nil {
		t.Fatalf("GetDomainByID: %v", err)
	}
	if got.SyncConfigID != conf.ID {
		t.Fatalf("orphan domain not adopted: got %d want %d", got.SyncConfigID, conf.ID)
	}
}
