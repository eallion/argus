package server

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"argus/renewal"
)

func (s *Server) handleRenewalPolicies(w http.ResponseWriter, r *http.Request) {
	jsonResponse(w, http.StatusOK, map[string]interface{}{"policies": renewal.ListPolicies()})
}

func (s *Server) handleSetDomainRenewal(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		jsonError(w, http.StatusBadRequest, "无效的域名 ID")
		return
	}
	dom, err := s.db.GetDomainByID(id)
	if err != nil {
		jsonError(w, http.StatusNotFound, "目标域名不存在")
		return
	}
	var req struct {
		Reset            bool   `json:"reset"`
		Platform         string `json:"platform"`
		Mode             string `json:"mode"`
		FailureAlertDays int    `json:"failure_alert_days"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		jsonError(w, http.StatusBadRequest, "请求参数格式错误")
		return
	}
	if req.Reset {
		if err := s.db.UpdateDomainRenewal(id, "", "", "", false, 0, nil, "", ""); err != nil {
			jsonError(w, http.StatusInternalServerError, "重置失败: "+err.Error())
			return
		}
		updated, _ := s.db.GetDomainByID(id)
		jsonResponse(w, http.StatusOK, updated)
		return
	}
	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	if mode != renewal.ModeAuto && mode != renewal.ModeManual {
		jsonError(w, http.StatusBadRequest, "mode 只能是 auto 或 manual")
		return
	}
	platform := strings.ToLower(strings.TrimSpace(req.Platform))
	if platform == "" && dom.RenewalPlatform != "" {
		platform = dom.RenewalPlatform
	}
	if mode == renewal.ModeAuto && platform == "" {
		jsonError(w, http.StatusBadRequest, "标记为自动续期时必须指定平台")
		return
	}
	if platform != "" {
		if _, ok := renewal.PolicyFor(platform); !ok {
			jsonError(w, http.StatusBadRequest, "不支持的平台: "+platform)
			return
		}
	}
	if req.FailureAlertDays < 0 || req.FailureAlertDays > 365 {
		jsonError(w, http.StatusBadRequest, "failure_alert_days 超出范围")
		return
	}
	now := time.Now().UTC()
	meta := `{"evidence":["手动覆盖"],"manual_override":true}`
	if err := s.db.UpdateDomainRenewal(id, platform, mode, renewal.SourceManual, true, req.FailureAlertDays, &now, meta, ""); err != nil {
		jsonError(w, http.StatusInternalServerError, "保存失败: "+err.Error())
		return
	}
	updated, _ := s.db.GetDomainByID(id)
	jsonResponse(w, http.StatusOK, updated)
}

func (s *Server) handleListSyncRuns(w http.ResponseWriter, r *http.Request) {
	var configID int64
	if raw := strings.TrimSpace(r.URL.Query().Get("config_id")); raw != "" {
		configID, _ = strconv.ParseInt(raw, 10, 64)
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	runs, err := s.db.ListDNSSyncRuns(configID, limit)
	if err != nil {
		jsonError(w, http.StatusInternalServerError, "获取同步历史失败: "+err.Error())
		return
	}
	jsonResponse(w, http.StatusOK, map[string]interface{}{"runs": runs})
}

func (s *Server) handleSyncRunChanges(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		jsonError(w, http.StatusBadRequest, "无效的同步记录 ID")
		return
	}
	changes, err := s.db.ListDNSSyncChanges(id)
	if err != nil {
		jsonError(w, http.StatusInternalServerError, "获取同步变更失败: "+err.Error())
		return
	}
	jsonResponse(w, http.StatusOK, map[string]interface{}{"changes": changes})
}
