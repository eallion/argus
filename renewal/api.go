package renewal

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"argus/dns_provider"
)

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
		if resp.StatusCode != http.StatusOK {
			return Detection{}, fmt.Errorf("cloudflare zones HTTP %d", resp.StatusCode)
		}
		var zr cfZoneListResponse
		if err := json.Unmarshal(body, &zr); err != nil || !zr.Success {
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
			return Detection{}, fmt.Errorf("cloudflare certificate_packs permission denied")
		}
		if resp.StatusCode != http.StatusOK {
			return Detection{}, fmt.Errorf("cloudflare certificate_packs HTTP %d", resp.StatusCode)
		}
		var pr cfCertPackResponse
		if err := json.Unmarshal(body, &pr); err != nil || !pr.Success {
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
				continue
			}
			var sr esaListSitesResponse
			if json.Unmarshal(body, &sr) != nil || sr.Code != "" {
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

// ---------- DogeCloud API detector ----------

func detectDogeCloud(ctx context.Context, client *http.Client, cred Credential, host string) (Detection, error) {
	ak := strings.TrimSpace(cred.AuthKey)
	sk := strings.TrimSpace(cred.AuthSecret)
	if ak == "" || sk == "" {
		return Detection{}, fmt.Errorf("dogecloud credential missing")
	}
	path := "/cdn/domain/info.json"
	body := "domain=" + url.QueryEscape(host)
	signStr := path + "\n" + body
	mac := hmac.New(sha1.New, []byte(sk))
	mac.Write([]byte(signStr))
	sign := hex.EncodeToString(mac.Sum(nil))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://api.dogecloud.com"+path, bytes.NewBufferString(body))
	if err != nil {
		return Detection{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Authorization", "TOKEN "+ak+":"+sign)
	resp, err := client.Do(req)
	if err != nil {
		return Detection{}, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return Detection{}, err
	}
	var apiResp struct {
		Code int                    `json:"code"`
		Msg  string                 `json:"msg"`
		Data map[string]interface{} `json:"data"`
	}
	if err := json.Unmarshal(raw, &apiResp); err != nil {
		return Detection{}, err
	}
	if apiResp.Code != 200 {
		return Detection{}, fmt.Errorf("dogecloud API error %d: %s", apiResp.Code, apiResp.Msg)
	}
	if flag, key, found := findAutoCertFlag(apiResp.Data); found {
		mode := ModeManual
		if flag {
			mode = ModeAuto
		}
		return Detection{
			Platform: "dogecloud",
			Mode:     mode,
			Source:   SourceAPI,
			Meta: map[string]interface{}{
				"evidence": []string{"dogecloud:" + key + "=" + strconv.FormatBool(flag)},
				"note":     "多吉云证书无忧需要域名单独开启，按 API 返回标记判断",
			},
		}, nil
	}
	return Detection{}, fmt.Errorf("dogecloud API response has no auto certificate flag")
}

func findAutoCertFlag(v interface{}) (bool, string, bool) {
	switch typed := v.(type) {
	case map[string]interface{}:
		keys := make([]string, 0, len(typed))
		for k := range typed {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			val := typed[k]
			lk := strings.ToLower(k)
			isCertFlag := strings.Contains(lk, "cert") || strings.Contains(lk, "ssl") || strings.Contains(lk, "renew") || strings.Contains(lk, "worry")
			if isCertFlag && (strings.Contains(lk, "auto") || strings.Contains(lk, "worry")) {
				switch b := val.(type) {
				case bool:
					return b, k, true
				case float64:
					return b != 0, k, true
				case string:
					ls := strings.ToLower(strings.TrimSpace(b))
					if ls == "true" || ls == "1" || ls == "on" || ls == "enabled" || ls == "yes" {
						return true, k, true
					}
					if ls == "false" || ls == "0" || ls == "off" || ls == "disabled" || ls == "no" {
						return false, k, true
					}
				}
			}
			if sub, ok := val.(map[string]interface{}); ok {
				if flag, key, found := findAutoCertFlag(sub); found {
					return flag, k + "." + key, found
				}
			}
		}
	}
	return false, "", false
}
