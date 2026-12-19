package renewal

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"argus/dns_provider"
)

func isPermissionErrorText(text string) bool {
	lower := strings.ToLower(text)
	for _, token := range []string{"forbidden", "unauthorized", "authfailure", "permission", "accessdenied", "invalidaccesskey", "signaturedoesnotmatch", "nopermission"} {
		if strings.Contains(lower, token) {
			return true
		}
	}
	return false
}

func hostMatches(host, pattern string) bool {
	host = strings.TrimRight(strings.ToLower(strings.TrimSpace(host)), ".")
	pattern = strings.TrimRight(strings.ToLower(strings.TrimSpace(pattern)), ".")
	if host == "" || pattern == "" {
		return false
	}
	if host == pattern {
		return true
	}
	if strings.HasPrefix(pattern, "*.") {
		suffix := pattern[1:] // .example.com
		if !strings.HasSuffix(host, suffix) {
			return false
		}
		prefix := strings.TrimSuffix(host, suffix)
		return prefix != "" && !strings.Contains(prefix, ".")
	}
	return false
}

func hostCoveredByNames(host string, names ...string) bool {
	for _, raw := range names {
		for _, token := range strings.FieldsFunc(raw, func(r rune) bool {
			return r == ',' || r == ';' || r == ' ' || r == '\n' || r == '\t'
		}) {
			if hostMatches(host, token) {
				return true
			}
		}
	}
	return false
}

func apexCandidates(host string) []string {
	parts := strings.Split(strings.TrimRight(strings.ToLower(strings.TrimSpace(host)), "."), ".")
	var out []string
	for i := 0; i < len(parts) && len(parts)-i >= 2; i++ {
		out = append(out, strings.Join(parts[i:], "."))
	}
	return out
}

// ---------- Cloudflare API detector ----------

type cfZoneListResponse struct {
	Success bool `json:"success"`
	Errors  []struct {
		Message string `json:"message"`
	} `json:"errors"`
	Result []struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"result"`
}

type cfCertPackResponse struct {
	Success bool `json:"success"`
	Errors  []struct {
		Message string `json:"message"`
	} `json:"errors"`
	ResultInfo struct {
		Page       int `json:"page"`
		TotalPages int `json:"total_pages"`
	} `json:"result_info"`
	Result []struct {
		ID           string   `json:"id"`
		Type         string   `json:"type"`
		Status       string   `json:"status"`
		Hosts        []string `json:"hosts"`
		ValidityDays int      `json:"validity_days"`
		Certificates []struct {
			Hosts  []string `json:"hosts"`
			Status string   `json:"status"`
		} `json:"certificates"`
	} `json:"result"`
}

func cfSetAuth(req *http.Request, cred Credential) {
	key := strings.TrimSpace(cred.AuthKey)
	email := strings.TrimSpace(cred.AuthSecret)
	if email != "" && !strings.Contains(key, " ") {
		req.Header.Set("X-Auth-Email", email)
		req.Header.Set("X-Auth-Key", key)
	} else {
		token := strings.TrimPrefix(key, "Bearer ")
		req.Header.Set("Authorization", "Bearer "+token)
	}
	req.Header.Set("Content-Type", "application/json")
}

func detectCloudflare(ctx context.Context, client *http.Client, cred Credential, host string) (Detection, error) {
	if strings.TrimSpace(cred.AuthKey) == "" {
		return Detection{}, fmt.Errorf("cloudflare credential missing")
	}
	zoneID := strings.TrimSpace(cred.ZoneID)
	if zoneID == "" {
		listURL := "https://api.cloudflare.com/client/v4/zones?per_page=50"
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, listURL, nil)
		if err != nil {
			return Detection{}, err
		}
		cfSetAuth(req, cred)
		resp, err := client.Do(req)
		if err != nil {
			return Detection{}, err
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
		resp.Body.Close()
		if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusUnauthorized {
			return Detection{}, &PermissionError{Platform: "cloudflare", Message: "Cloudflare 凭据无权限：需要 Zone:Read 权限"}
		}
		if resp.StatusCode != http.StatusOK {
			return Detection{}, fmt.Errorf("cloudflare zones HTTP %d", resp.StatusCode)
		}
		var zr cfZoneListResponse
		if err := json.Unmarshal(body, &zr); err != nil || !zr.Success {
			if isPermissionErrorText(string(body)) {
				return Detection{}, &PermissionError{Platform: "cloudflare", Message: "Cloudflare 凭据无权限：需要 Zone:Read 权限"}
			}
			return Detection{}, fmt.Errorf("cloudflare zones API failed")
		}
		for _, candidate := range apexCandidates(host) {
			for _, z := range zr.Result {
				if strings.EqualFold(z.Name, candidate) {
					zoneID = z.ID
					break
				}
			}
			if zoneID != "" {
				break
			}
		}
		if zoneID == "" {
			return Detection{}, fmt.Errorf("cloudflare zone not found")
		}
	}

	page := 1
	matchedAuto := false
	matchedManual := false
	var evidence []string
	for page <= 20 {
		u := fmt.Sprintf("https://api.cloudflare.com/client/v4/zones/%s/ssl/certificate_packs?status=all&page=%d&per_page=50", url.PathEscape(zoneID), page)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return Detection{}, err
		}
		cfSetAuth(req, cred)
		resp, err := client.Do(req)
		if err != nil {
			return Detection{}, err
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		resp.Body.Close()
		if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusUnauthorized {
			return Detection{}, &PermissionError{Platform: "cloudflare", Message: "Cloudflare 凭据无权限：需要 SSL and Certificates Read 权限"}
		}
		if resp.StatusCode != http.StatusOK {
			return Detection{}, fmt.Errorf("cloudflare certificate_packs HTTP %d", resp.StatusCode)
		}
		var pr cfCertPackResponse
		if err := json.Unmarshal(body, &pr); err != nil || !pr.Success {
			if isPermissionErrorText(string(body)) {
				return Detection{}, &PermissionError{Platform: "cloudflare", Message: "Cloudflare 凭据无权限：需要 SSL and Certificates Read 权限"}
			}
			return Detection{}, fmt.Errorf("cloudflare certificate_packs API failed")
		}
		for _, pack := range pr.Result {
			hosts := append([]string(nil), pack.Hosts...)
			for _, cert := range pack.Certificates {
				hosts = append(hosts, cert.Hosts...)
			}
			if !hostCoveredByNames(host, hosts...) {
				continue
			}
			ptype := strings.ToLower(strings.TrimSpace(pack.Type))
			switch ptype {
			case "universal", "advanced", "total_tls":
				matchedAuto = true
				evidence = append(evidence, fmt.Sprintf("pack:%s/%s", ptype, pack.Status))
			case "mh_custom", "sni_custom", "legacy_custom", "keyless", "managed_hostname":
				matchedManual = true
				evidence = append(evidence, fmt.Sprintf("pack:%s/%s", ptype, pack.Status))
			}
		}
		if pr.ResultInfo.TotalPages <= page || pr.ResultInfo.TotalPages == 0 {
			break
		}
		page++
	}
	if matchedAuto {
		return Detection{
			Platform: "cloudflare",
			Mode:     ModeAuto,
			Source:   SourceAPI,
			Meta: map[string]interface{}{
				"evidence":     evidence,
				"cert_pack":    "cloudflare_managed",
				"zone_id":      zoneID,
				"renew_window": "Cloudflare Universal/Advanced 证书由平台自动续期",
			},
		}, nil
	}
	if matchedManual {
		return Detection{
			Platform: "cloudflare",
			Mode:     ModeManual,
			Source:   SourceAPI,
			Meta: map[string]interface{}{
				"evidence":  evidence,
				"cert_pack": "custom_uploaded",
				"zone_id":   zoneID,
				"note":      "Cloudflare 自定义证书不会自动续期",
			},
		}, nil
	}
	return Detection{}, fmt.Errorf("cloudflare no matching certificate pack")
}

// ---------- Aliyun ESA API detector ----------

type esaSiteListItem struct {
	SiteId   int64  `json:"SiteId"`
	SiteName string `json:"SiteName"`
}

type esaListSitesResponse struct {
	TotalCount int               `json:"TotalCount"`
	Sites      []esaSiteListItem `json:"Sites"`
	Code       string            `json:"Code"`
	Message    string            `json:"Message"`
}

type esaCertItem struct {
	ID         string `json:"Id"`
	Name       string `json:"Name"`
	Type       string `json:"Type"`
	Status     string `json:"Status"`
	CommonName string `json:"CommonName"`
	SAN        string `json:"SAN"`
	Issuer     string `json:"Issuer"`
	NotAfter   string `json:"NotAfter"`
}

type esaListCertsResponse struct {
	TotalCount int           `json:"TotalCount"`
	Result     []esaCertItem `json:"Result"`
	Code       string        `json:"Code"`
	Message    string        `json:"Message"`
}

func esaSignedGet(ctx context.Context, client *http.Client, key, secret string, extra map[string]string) ([]byte, error) {
	params := map[string]string{
		"Format":           "JSON",
		"AccessKeyId":      key,
		"SignatureMethod":  "HMAC-SHA1",
		"Timestamp":        time.Now().UTC().Format("2006-01-02T15:04:05Z"),
		"SignatureVersion": "1.0",
		"SignatureNonce":   dns_provider.NewNonce(),
	}
	for k, v := range extra {
		params[k] = v
	}
	params["Signature"] = dns_provider.SignAliyunPOP("GET", params, secret)
	values := url.Values{}
	for k, v := range params {
		values.Set(k, v)
	}
	u := "https://esa.aliyuncs.com/?" + values.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusUnauthorized {
		return nil, &PermissionError{Platform: "aliyun_esa", Message: "阿里云 ESA 凭据无权限：需要 AliyunESAReadOnlyAccess 或 esa:ListCertificates 权限"}
	}
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("aliyun ESA HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return body, nil
}

func detectAliyunESA(ctx context.Context, client *http.Client, cred Credential, host string) (Detection, error) {
	key := strings.TrimSpace(cred.AuthKey)
	secret := strings.TrimSpace(cred.AuthSecret)
	if key == "" || secret == "" {
		return Detection{}, fmt.Errorf("aliyun ESA credential missing")
	}
	siteID := int64(0)
	if strings.TrimSpace(cred.ZoneID) != "" {
		if v, err := strconv.ParseInt(strings.TrimSpace(cred.ZoneID), 10, 64); err == nil && v > 0 {
			siteID = v
		}
	}
	if siteID == 0 {
		for _, candidate := range apexCandidates(host) {
			body, err := esaSignedGet(ctx, client, key, secret, map[string]string{
				"Action":         "ListSites",
				"Version":        "2024-09-10",
				"SiteSearchType": "exact",
				"SiteName":       candidate,
				"PageNumber":     "1",
				"PageSize":       "50",
			})
			if err != nil {
				if IsPermissionError(err) {
					return Detection{}, err
				}
				continue
			}
			var sr esaListSitesResponse
			if json.Unmarshal(body, &sr) != nil {
				continue
			}
			if sr.Code != "" {
				if isPermissionErrorText(sr.Code + " " + sr.Message) {
					return Detection{}, &PermissionError{Platform: "aliyun_esa", Message: fmt.Sprintf("阿里云 ESA 凭据无权限 [%s]: %s", sr.Code, sr.Message)}
				}
				continue
			}
			for _, s := range sr.Sites {
				if strings.EqualFold(s.SiteName, candidate) {
					siteID = s.SiteId
					break
				}
			}
			if siteID > 0 {
				break
			}
		}
		if siteID == 0 {
			return Detection{}, fmt.Errorf("aliyun ESA site not found")
		}
	}

	page := 1
	matchedAuto := false
	matchedManual := false
	var evidence []string
	for page <= 20 {
		body, err := esaSignedGet(ctx, client, key, secret, map[string]string{
			"Action":     "ListCertificates",
			"Version":    "2024-09-10",
			"SiteId":     strconv.FormatInt(siteID, 10),
			"PageNumber": strconv.Itoa(page),
			"PageSize":   "100",
		})
		if err != nil {
			return Detection{}, err
		}
		var cr esaListCertsResponse
		if err := json.Unmarshal(body, &cr); err != nil {
			return Detection{}, err
		}
		if cr.Code != "" {
			if isPermissionErrorText(cr.Code + " " + cr.Message) {
				return Detection{}, &PermissionError{Platform: "aliyun_esa", Message: fmt.Sprintf("阿里云 ESA 凭据无权限 [%s]: %s", cr.Code, cr.Message)}
			}
			return Detection{}, fmt.Errorf("aliyun ESA API error [%s]: %s", cr.Code, cr.Message)
		}
		for _, c := range cr.Result {
			if !hostCoveredByNames(host, c.CommonName, c.SAN) {
				continue
			}
			if strings.EqualFold(strings.TrimSpace(c.Type), "free") {
				matchedAuto = true
				evidence = append(evidence, fmt.Sprintf("cert:%s/%s/%s", c.Type, c.Status, c.NotAfter))
			} else {
				matchedManual = true
				evidence = append(evidence, fmt.Sprintf("cert:%s/%s", c.Type, c.Status))
			}
		}
		if cr.TotalCount <= page*100 || len(cr.Result) == 0 {
			break
		}
		page++
	}
	if matchedAuto {
		return Detection{
			Platform: "aliyun_esa",
			Mode:     ModeAuto,
			Source:   SourceAPI,
			Meta: map[string]interface{}{
				"evidence":  evidence,
				"site_id":   siteID,
				"cert_type": "free",
				"note":      "阿里云 ESA 免费证书自动续签",
			},
		}, nil
	}
	if matchedManual {
		return Detection{
			Platform: "aliyun_esa",
			Mode:     ModeManual,
			Source:   SourceAPI,
			Meta: map[string]interface{}{
				"evidence":  evidence,
				"site_id":   siteID,
				"cert_type": "custom",
				"note":      "阿里云 ESA 自定义上传证书需手动更新",
			},
		}, nil
	}
	return Detection{}, fmt.Errorf("aliyun ESA no matching certificate")
}

// ---------- EdgeOne API detector ----------

type teoDomainResponse struct {
	Response struct {
		TotalCount          int `json:"TotalCount"`
		AccelerationDomains []struct {
			DomainName  string `json:"DomainName"`
			Certificate struct {
				Mode string `json:"Mode"`
				List []struct {
					Type   string `json:"Type"`
					Status string `json:"Status"`
				} `json:"List"`
			} `json:"Certificate"`
		} `json:"AccelerationDomains"`
		Error *struct {
			Code    string `json:"Code"`
			Message string `json:"Message"`
		} `json:"Error"`
	} `json:"Response"`
}

func detectEdgeOne(ctx context.Context, client *http.Client, cred Credential, host string) (Detection, error) {
	secretID := strings.TrimSpace(cred.AuthKey)
	secretKey := strings.TrimSpace(cred.AuthSecret)
	if secretID == "" || secretKey == "" {
		return Detection{}, fmt.Errorf("edgeone credential missing")
	}
	zoneID := strings.TrimSpace(cred.ZoneID)
	if zoneID == "" {
		for _, candidate := range apexCandidates(host) {
			resolved, resolveErr := dns_provider.ResolveEdgeOneZoneID(ctx, client, secretID, secretKey, candidate, "")
			if resolveErr == nil && resolved != "" {
				zoneID = resolved
				break
			}
			if resolveErr != nil && isPermissionErrorText(resolveErr.Error()) {
				return Detection{}, &PermissionError{Platform: "edgeone", Message: "EdgeOne 凭据无权限：需要 QcloudTEOReadOnlyAccess 或 teo:DescribeAccelerationDomains 权限"}
			}
		}
	}
	if zoneID == "" {
		return Detection{}, fmt.Errorf("edgeone zone not found")
	}
	const (
		action  = "DescribeAccelerationDomains"
		version = "2022-09-01"
		apiHost = "teo.tencentcloudapi.com"
	)
	payload, _ := json.Marshal(map[string]interface{}{
		"ZoneId": zoneID,
		"Filters": []map[string]interface{}{
			{"Name": "domain-name", "Values": []string{host}, "Fuzzy": false},
		},
		"Limit": 20,
	})
	now := time.Now().UTC()
	timestamp := now.Unix()
	date := now.Format("2006-01-02")
	auth, err := dns_provider.SignTencentV3(secretID, secretKey, "teo", apiHost, action, version, date, timestamp, payload)
	if err != nil {
		return Detection{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+apiHost, bytes.NewReader(payload))
	if err != nil {
		return Detection{}, err
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	req.Header.Set("Host", apiHost)
	req.Header.Set("Authorization", auth)
	req.Header.Set("X-TC-Action", action)
	req.Header.Set("X-TC-Version", version)
	req.Header.Set("X-TC-Timestamp", strconv.FormatInt(timestamp, 10))
	resp, err := client.Do(req)
	if err != nil {
		return Detection{}, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return Detection{}, err
	}
	var apiRes teoDomainResponse
	if err := json.Unmarshal(body, &apiRes); err != nil {
		return Detection{}, err
	}
	if apiRes.Response.Error != nil {
		if isPermissionErrorText(apiRes.Response.Error.Code + " " + apiRes.Response.Error.Message) {
			return Detection{}, &PermissionError{Platform: "edgeone", Message: fmt.Sprintf("EdgeOne 凭据无权限 [%s]: %s", apiRes.Response.Error.Code, apiRes.Response.Error.Message)}
		}
		return Detection{}, fmt.Errorf("edgeone API error [%s]: %s", apiRes.Response.Error.Code, apiRes.Response.Error.Message)
	}
	for _, domain := range apiRes.Response.AccelerationDomains {
		if !strings.EqualFold(strings.TrimRight(domain.DomainName, "."), host) {
			continue
		}
		mode := strings.ToLower(strings.TrimSpace(domain.Certificate.Mode))
		switch mode {
		case "eofreecert", "eofreecert_manual":
			return Detection{
				Platform: "edgeone",
				Mode:     ModeAuto,
				Source:   SourceAPI,
				Meta: map[string]interface{}{
					"evidence": []string{"edgeone cert mode: " + mode},
					"mode":     mode,
					"note":     "EdgeOne 免费证书由平台自动申请、部署和续期",
				},
			}, nil
		case "sslcert", "disable":
			return Detection{
				Platform: "edgeone",
				Mode:     ModeManual,
				Source:   SourceAPI,
				Meta: map[string]interface{}{
					"evidence": []string{"edgeone cert mode: " + mode},
					"mode":     mode,
					"note":     "未检测到 EdgeOne 免费证书自动续期；如使用腾讯云 SSL 托管自动续费请手动覆盖",
				},
			}, nil
		}
	}
	return Detection{}, fmt.Errorf("edgeone no matching domain certificate mode")
}
