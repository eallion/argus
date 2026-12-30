package server

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"argus/db"
)

func TestResolvePanelURL(t *testing.T) {
	req := httptest.NewRequest("GET", "http://panel.local/api/test", nil)
	req.Host = "panel.local"
	if got := ResolvePanelURL("https://argus.example.com/", req); got != "https://argus.example.com" {
		t.Fatalf("stored URL should win, got %q", got)
	}
	t.Setenv("ARGUS_PANEL_URL", "")
	t.Setenv("PANEL_URL", "")
	if got := ResolvePanelURL("", req); got != "http://panel.local" {
		t.Fatalf("expected request host fallback, got %q", got)
	}
}

func TestRateLimiter(t *testing.T) {
	rl := newRateLimiter(2, time.Minute)
	if !rl.allow("1.2.3.4") || !rl.allow("1.2.3.4") {
		t.Fatal("first two requests should pass")
	}
	if rl.allow("1.2.3.4") {
		t.Fatal("third request should be blocked")
	}
	if !rl.allow("5.6.7.8") {
		t.Fatal("other IP should not be blocked")
	}
}

func TestUpdateSettings_PanelURLAndNewOptions(t *testing.T) {
	database, err := db.InitDB(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	defer database.Close()
	s := &Server{db: database, version: "test"}
	body := `{
		"interval":"12h","threshold_days":15,"alert_thresholds":"30,15,10,7,5,3,1","timeout":"10s",
		"panel_url":"https://argus.example.com/","history_retention_days":45,"notification_retention_days":120,
		"auto_multi_ip":true,"maintenance_start":"2026-12-18T00:00:00Z","maintenance_end":"2026-12-19T00:00:00Z",
		"api_token":"secret-token"
	}`
	req := httptest.NewRequest("PUT", "/api/settings", strings.NewReader(body))
	rec := httptest.NewRecorder()
	s.handleUpdateSettings(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	if got := database.GetSetting("panel_url", ""); got != "https://argus.example.com" {
		t.Errorf("panel_url = %q", got)
	}
	if got := database.GetSetting("auto_multi_ip", ""); got != "true" {
		t.Errorf("auto_multi_ip = %q", got)
	}
	if got := database.GetSetting("api_token", ""); got != "secret-token" {
		t.Errorf("api_token = %q", got)
	}

	badReq := httptest.NewRequest("PUT", "/api/settings", strings.NewReader(`{"panel_url":"ftp://bad","interval":"12h","timeout":"10s"}`))
	badRec := httptest.NewRecorder()
	s.handleUpdateSettings(badRec, badReq)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid panel URL, got %d", badRec.Code)
	}
}

func TestAddDomainAllowsNoCheck(t *testing.T) {
	database, err := db.InitDB(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	defer database.Close()
	s := &Server{db: database}
	body := `{"host":"smtp.example.com","port":"443","check_ssl":false,"check_domain":false}`
	req := httptest.NewRequest("POST", "/api/domains", strings.NewReader(body))
	rec := httptest.NewRecorder()
	s.handleAddDomain(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", rec.Code, rec.Body.String())
	}
	dom, err := database.GetDomainByID(1)
	if err != nil {
		t.Fatalf("GetDomainByID: %v", err)
	}
	if dom.CheckSSL || dom.CheckDomain {
		t.Fatalf("no-check domain should have both checks disabled: %+v", dom)
	}
}

func TestUpdateDomainManualPlatform(t *testing.T) {
	database, err := db.InitDB(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	defer database.Close()
	dom, err := database.AddDomain("manual-platform.example.com", "443", true, false, false, "", false, false, "")
	if err != nil {
		t.Fatalf("AddDomain: %v", err)
	}
	s := &Server{db: database}
	body := `{"host":"manual-platform.example.com","port":"443","check_ssl":true,"check_domain":false,"platform_manual":true,"platform_name":"内网"}`
	req := httptest.NewRequest("PUT", "/api/domains/"+strconv.FormatInt(dom.ID, 10), strings.NewReader(body))
	req.SetPathValue("id", strconv.FormatInt(dom.ID, 10))
	rec := httptest.NewRecorder()
	s.handleUpdateDomain(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	got, _ := database.GetDomainByID(dom.ID)
	if got.PlatformName != "内网" || !got.PlatformManual || got.PlatformSource != "manual" {
		t.Fatalf("manual platform not saved: %+v", got)
	}
}

func TestAddDomainBlacklist(t *testing.T) {
	database, err := db.InitDB(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	defer database.Close()
	dom, err := database.AddDomain("www.example.com", "443", true, false, false, "", false, false, "")
	if err != nil {
		t.Fatalf("AddDomain: %v", err)
	}
	if err := database.SaveDNSSyncConfig(&db.DNSSyncConfig{
		Domain:    "example.com",
		Blacklist: []string{"old.example.com"},
	}); err != nil {
		t.Fatalf("SaveDNSSyncConfig: %v", err)
	}
	s := &Server{db: database}
	call := func(id int64) *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", "/api/domains/"+strconv.FormatInt(id, 10)+"/blacklist", nil)
		req.SetPathValue("id", strconv.FormatInt(id, 10))
		rec := httptest.NewRecorder()
		s.handleAddDomainBlacklist(rec, req)
		return rec
	}
	rec := call(dom.ID)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"added":true`) {
		t.Fatalf("expected added=true, got %s", rec.Body.String())
	}
	conf, err := database.GetDNSSyncConfigByDomain("example.com")
	if err != nil || conf == nil {
		t.Fatalf("GetDNSSyncConfigByDomain: %v", err)
	}
	if len(conf.Blacklist) != 2 || conf.Blacklist[1] != "www.example.com" {
		t.Fatalf("unexpected blacklist: %v", conf.Blacklist)
	}
	rec = call(dom.ID)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"added":false`) {
		t.Fatalf("repeat should not add duplicate: code=%d body=%s", rec.Code, rec.Body.String())
	}
	conf, _ = database.GetDNSSyncConfigByDomain("example.com")
	if len(conf.Blacklist) != 2 {
		t.Fatalf("duplicate blacklist entry: %v", conf.Blacklist)
	}

	orphan, err := database.AddDomain("orphan.test", "443", true, false, false, "", false, false, "")
	if err != nil {
		t.Fatalf("AddDomain orphan: %v", err)
	}
	rec = call(orphan.ID)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for missing sync config, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestUpdateDomainPlatformLockLifecycle(t *testing.T) {
	database, err := db.InitDB(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	defer database.Close()
	dom, err := database.AddDomain("lock-platform.example.com", "443", true, false, false, "", false, false, "")
	if err != nil {
		t.Fatalf("AddDomain: %v", err)
	}
	now := time.Now().UTC()
	if err := database.UpdateDomainPlatform(dom.ID, "Cloudflare", "cname", "CNAME: cdn.cloudflare.net", false, &now); err != nil {
		t.Fatalf("seed platform: %v", err)
	}

	s := &Server{db: database}
	update := func(body string) {
		t.Helper()
		req := httptest.NewRequest("PUT", "/api/domains/"+strconv.FormatInt(dom.ID, 10), strings.NewReader(body))
		req.SetPathValue("id", strconv.FormatInt(dom.ID, 10))
		rec := httptest.NewRecorder()
		s.handleUpdateDomain(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
		}
	}

	// Editing a target without touching the platform fields must keep auto detection.
	update(`{"host":"lock-platform.example.com","port":"8443","check_ssl":true,"check_domain":false,"platform_manual":false,"platform_name":""}`)
	got, _ := database.GetDomainByID(dom.ID)
	if got.PlatformName != "Cloudflare" || got.PlatformManual {
		t.Fatalf("auto platform should be preserved, got %+v", got)
	}

	// Locking stores the manual value.
	update(`{"host":"lock-platform.example.com","port":"8443","check_ssl":true,"check_domain":false,"platform_manual":true,"platform_name":"内网"}`)
	got, _ = database.GetDomainByID(dom.ID)
	if got.PlatformName != "内网" || !got.PlatformManual || got.PlatformSource != "manual" {
		t.Fatalf("manual lock not saved: %+v", got)
	}

	// Unlocking clears the lock so the next inspection can re-detect.
	update(`{"host":"lock-platform.example.com","port":"8443","check_ssl":true,"check_domain":false,"platform_manual":false,"platform_name":""}`)
	got, _ = database.GetDomainByID(dom.ID)
	if got.PlatformName != "" || got.PlatformManual || got.PlatformDetectedAt != nil {
		t.Fatalf("unlock should clear platform, got %+v", got)
	}
}
