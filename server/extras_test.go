package server

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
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
