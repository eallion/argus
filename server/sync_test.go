package server

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"argus/db"
	"argus/dns_provider"
)

type mockProvider struct {
	records []dns_provider.Record
}

func (m *mockProvider) Type() string { return "mock_sync_test" }
func (m *mockProvider) Name() string { return "MockSyncTest" }
func (m *mockProvider) FetchRecords(ctx context.Context, cfg dns_provider.ProviderConfig, domain string) ([]dns_provider.Record, error) {
	return m.records, nil
}

func TestExecuteDNSSync_DeleteSubdomains(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "argus-test-sync-*")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	dbPath := filepath.Join(tmpDir, "test.db")
	database, err := db.InitDB(dbPath)
	if err != nil {
		t.Fatalf("failed to init db: %v", err)
	}
	defer database.Close()

	// 注册 Mock Provider
	mock := &mockProvider{
		records: []dns_provider.Record{
			{Name: "example.com", Type: "A", Value: "1.1.1.1"},
			{Name: "www.example.com", Type: "CNAME", Value: "example.com"},
			{Name: "legacy-sub.example.com", Type: "A", Value: "1.2.3.3"},
			{Name: "new-sub.example.com", Type: "A", Value: "1.2.3.4"},
			{Name: "blocked-sub.example.com", Type: "A", Value: "1.2.3.5"},
			{Name: "_acme-challenge.example.com", Type: "CNAME", Value: "acme.example.net"},
			{Name: "*.example.com", Type: "A", Value: "1.2.3.6"},
		},
	}
	dns_provider.RegisterProvider(mock, dns_provider.ProviderMeta{
		Type: "mock_sync_test",
		Name: "MockSyncTest",
	})

	var checkedDomains []string
	var checkedMu sync.Mutex
	checkSingle := func(dom *db.Domain) (*db.Domain, error) {
		checkedMu.Lock()
		checkedDomains = append(checkedDomains, dom.Host)
		checkedMu.Unlock()
		return dom, nil
	}

	srv := &Server{
		db:          database,
		checkSingle: checkSingle,
	}

	// 预先向数据库添加目标：
	// 1. example.com (根域名，check_domain = true)
	// 2. www.example.com (有效子域名)
	// 3. legacy-sub.example.com (有效子域名，历史遗留开启了 check_domain = true)
	// 4. deleted-sub.example.com (外部已删除的子域名，mock中不存在)
	// 5. blocked-sub.example.com (将被黑名单过滤的子域名)
	// 6. other.org (另一个主域名的子域名，不应被触碰)
	bTrue := true
	_, err = database.BatchAddDomains([]db.DomainImportItem{
		{Host: "example.com", Port: "443", CheckSSL: &bTrue, CheckDomain: true},
		{Host: "www.example.com", Port: "443", CheckSSL: &bTrue, CheckDomain: false},
		{Host: "legacy-sub.example.com", Port: "443", CheckSSL: &bTrue, CheckDomain: true},
		{Host: "deleted-sub.example.com", Port: "443", CheckSSL: &bTrue, CheckDomain: false},
		{Host: "blocked-sub.example.com", Port: "443", CheckSSL: &bTrue, CheckDomain: false},
		{Host: "api.other.org", Port: "443", CheckSSL: &bTrue, CheckDomain: false},
		{Host: "manual-sub.example.com", Port: "443", CheckSSL: &bTrue, CheckDomain: false},
		{Host: "_acme-challenge.example.com", Port: "443", CheckSSL: &bTrue, CheckDomain: false},
	})
	if err != nil {
		t.Fatalf("BatchAddDomains failed: %v", err)
	}
	// Simulate pre-existing DNS-sync owned targets (except manual-sub and other.org).
	allSeed, _ := database.GetAllDomains()
	for _, d := range allSeed {
		switch d.Host {
		case "example.com", "www.example.com", "legacy-sub.example.com", "deleted-sub.example.com", "blocked-sub.example.com", "_acme-challenge.example.com":
			if err := database.UpdateDomainSyncOwner(d.ID, "dns_sync", 0); err != nil {
				t.Fatalf("mark owner: %v", err)
			}
		}
	}

	// 执行同步，黑名单包含 "blocked-sub"
	cfg := dns_provider.ProviderConfig{
		ProviderType: "mock_sync_test",
		AuthKey:      "dummy_key",
	}
	blacklist := []string{"blocked-sub"}

	res, err := srv.ExecuteDNSSync("example.com", cfg, blacklist, "443", &bTrue, true, 0)
	if err != nil {
		t.Fatalf("ExecuteDNSSync failed: %v", err)
	}

	// 验证同步统计
	if res.Added != 1 {
		t.Errorf("expected Added=1 (new-sub), got %d", res.Added)
	}
	if res.PendingDelete != 2 || res.Deleted != 1 {
		t.Errorf("expected first sync to mark 2 pending and delete 1 invalid control target, got pending=%d deleted=%d", res.PendingDelete, res.Deleted)
	}

	// 验证数据库现有域名
	all, err := database.GetAllDomains()
	if err != nil {
		t.Fatalf("GetAllDomains failed: %v", err)
	}

	hosts := make(map[string]bool)
	checkDomainMap := make(map[string]bool)
	for _, d := range all {
		hosts[d.Host] = true
		checkDomainMap[d.Host] = d.CheckDomain
	}

	if !hosts["example.com"] {
		t.Errorf("example.com should be kept")
	}
	if !hosts["www.example.com"] {
		t.Errorf("www.example.com should be kept")
	}
	if !hosts["legacy-sub.example.com"] {
		t.Errorf("legacy-sub.example.com should be kept")
	}
	if !hosts["new-sub.example.com"] {
		t.Errorf("new-sub.example.com should be added")
	}
	if hosts["_acme-challenge.example.com"] || hosts["*.example.com"] {
		t.Errorf("ACME challenge and wildcard records must not be imported as targets")
	}
	if !hosts["api.other.org"] {
		t.Errorf("api.other.org should not be affected")
	}

	// 验证 CheckDomain 状态：子域名默认不检测注册日期，仅根域名检测
	if !checkDomainMap["example.com"] {
		t.Errorf("example.com (apex domain) should have CheckDomain=true")
	}
	if checkDomainMap["new-sub.example.com"] {
		t.Errorf("new-sub.example.com (subdomain) should have CheckDomain=false")
	}
	if checkDomainMap["legacy-sub.example.com"] {
		t.Errorf("legacy-sub.example.com (subdomain) should have CheckDomain corrected to false")
	}
	if checkDomainMap["www.example.com"] {
		t.Errorf("www.example.com should have CheckDomain=false")
	}

	if !hosts["manual-sub.example.com"] {
		t.Errorf("manual-sub.example.com should never be deleted by sync")
	}
	if !hosts["deleted-sub.example.com"] || !hosts["blocked-sub.example.com"] {
		t.Errorf("missing targets should only be pending on first sync")
	}
	for _, d := range all {
		if (d.Host == "deleted-sub.example.com" || d.Host == "blocked-sub.example.com") && !d.SyncPendingDelete {
			t.Errorf("%s should be marked pending delete", d.Host)
		}
	}

	// 第二次同步确认删除待删除目标；手动目标必须保留。
	res2, err := srv.ExecuteDNSSync("example.com", cfg, blacklist, "443", &bTrue, true, 0)
	if err != nil {
		t.Fatalf("second ExecuteDNSSync failed: %v", err)
	}
	if res2.Deleted != 2 {
		t.Errorf("expected second sync to delete 2 pending targets, got %d", res2.Deleted)
	}
	afterAll, _ := database.GetAllDomains()
	foundManual := false
	for _, d := range afterAll {
		if d.Host == "deleted-sub.example.com" || d.Host == "blocked-sub.example.com" {
			t.Errorf("%s should be deleted after second confirmation sync", d.Host)
		}
		if d.Host == "manual-sub.example.com" {
			foundManual = true
		}
	}
	if !foundManual {
		t.Errorf("manual target must not be deleted")
	}

	// 测试 RunApexCheckAndSync 巡检
	checkedDomains = nil
	apexRes, err := srv.RunApexCheckAndSync("example.com")
	if err != nil {
		t.Fatalf("RunApexCheckAndSync failed: %v", err)
	}

	if apexRes.CheckCount != 5 {
		t.Errorf("expected 5 targets checked under example.com, got %d", apexRes.CheckCount)
	}

	for _, checked := range checkedDomains {
		if checked == "deleted-sub.example.com" || checked == "blocked-sub.example.com" {
			t.Errorf("deleted or blocked domain %s was checked during apex check!", checked)
		}
	}
}

func TestExecuteDNSSync_AdHocSyncUsesConfigOwnership(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "argus-test-sync-adhoc-*")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	database, err := db.InitDB(filepath.Join(tmpDir, "test.db"))
	if err != nil {
		t.Fatalf("failed to init db: %v", err)
	}
	defer database.Close()

	mock := &mockProvider{
		records: []dns_provider.Record{
			{Name: "example.com", Type: "A", Value: "1.1.1.1"},
			{Name: "keep.example.com", Type: "A", Value: "1.1.1.2"},
			{Name: "renamed.example.com", Type: "A", Value: "1.1.1.3"},
		},
	}
	dns_provider.RegisterProvider(mock, dns_provider.ProviderMeta{Type: "mock_sync_test", Name: "MockAdHocTest"})

	bCheckSSL := true
	_, err = database.BatchAddDomains([]db.DomainImportItem{
		{Host: "example.com", Port: "443", CheckSSL: &bCheckSSL, CheckDomain: true, Source: "dns_sync"},
		{Host: "keep.example.com", Port: "443", CheckSSL: &bCheckSSL, Source: "dns_sync"},
		{Host: "old-name.example.com", Port: "443", CheckSSL: &bCheckSSL, Source: "dns_sync"},
	})
	if err != nil {
		t.Fatalf("BatchAddDomains failed: %v", err)
	}

	conf := &db.DNSSyncConfig{
		Domain:           "example.com",
		CheckDomain:      true,
		DefaultPort:      "443",
		DeleteGraceHours: 24,
		MaxDeletePercent: 100,
	}
	if err := database.SaveDNSSyncConfig(conf); err != nil {
		t.Fatalf("SaveDNSSyncConfig failed: %v", err)
	}

	srv := &Server{db: database}
	cfg := dns_provider.ProviderConfig{ProviderType: "mock_sync_test", AuthKey: "dummy"}
	// Simulate an API import sync that omits sync_config_id.
	res, err := srv.ExecuteDNSSync("example.com", cfg, nil, "443", &bCheckSSL, true, 0)
	if err != nil {
		t.Fatalf("ExecuteDNSSync failed: %v", err)
	}
	if res.PendingDelete != 1 || res.Added != 1 {
		t.Fatalf("first ad-hoc sync: expected pending=1 added=1, got pending=%d added=%d", res.PendingDelete, res.Added)
	}

	res2, err := srv.ExecuteDNSSync("example.com", cfg, nil, "443", &bCheckSSL, true, 0)
	if err != nil {
		t.Fatalf("second ExecuteDNSSync failed: %v", err)
	}
	if res2.Deleted != 1 {
		t.Fatalf("second ad-hoc sync: expected deleted=1, got %d", res2.Deleted)
	}
	all, _ := database.GetAllDomains()
	for _, d := range all {
		if d.Host == "old-name.example.com" {
			t.Fatalf("old-name.example.com should be deleted after rename sync")
		}
	}
}
