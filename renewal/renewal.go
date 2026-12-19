package renewal

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"
)

const (
	ModeAuto      = "auto"
	ModeManual    = "manual"
	ModeSuspected = "suspected"

	SourceAPI       = "api"
	SourceHeuristic = "heuristic"
	SourceManual    = "manual"
)

// Policy describes expected automatic renewal behaviour for a platform.
type Policy struct {
	Platform          string `json:"platform"`
	Name              string `json:"name"`
	RenewBeforeDays   int    `json:"renew_before_days"`
	FailureAlertDays  int    `json:"failure_alert_days"`
	SupportsAPIDetect bool   `json:"supports_api_detect"`
}

var policies = map[string]Policy{
	"cloudflare":     {Platform: "cloudflare", Name: "Cloudflare", RenewBeforeDays: 30, FailureAlertDays: 7, SupportsAPIDetect: true},
	"aliyun_esa":     {Platform: "aliyun_esa", Name: "阿里云 ESA", RenewBeforeDays: 30, FailureAlertDays: 7, SupportsAPIDetect: true},
	"edgeone":        {Platform: "edgeone", Name: "腾讯云 EdgeOne", RenewBeforeDays: 15, FailureAlertDays: 7, SupportsAPIDetect: true},
	"dogecloud":      {Platform: "dogecloud", Name: "多吉云 DogeCloud", RenewBeforeDays: 10, FailureAlertDays: 5},
	"aws_acm":        {Platform: "aws_acm", Name: "AWS ACM", RenewBeforeDays: 45, FailureAlertDays: 7},
	"aws_cloudfront": {Platform: "aws_cloudfront", Name: "AWS CloudFront", RenewBeforeDays: 45, FailureAlertDays: 7},
	"tencent_ssl":    {Platform: "tencent_ssl", Name: "腾讯云 SSL 托管", RenewBeforeDays: 29, FailureAlertDays: 7},
	"huawei_ccm":     {Platform: "huawei_ccm", Name: "华为云 CCM", RenewBeforeDays: 30, FailureAlertDays: 7},
	"vercel":         {Platform: "vercel", Name: "Vercel", RenewBeforeDays: 30, FailureAlertDays: 7},
	"netlify":        {Platform: "netlify", Name: "Netlify", RenewBeforeDays: 30, FailureAlertDays: 7},
	"github_pages":   {Platform: "github_pages", Name: "GitHub Pages", RenewBeforeDays: 30, FailureAlertDays: 7},
}

// ListPolicies returns all known platform policies in stable order.
func ListPolicies() []Policy {
	order := []string{"cloudflare", "aliyun_esa", "edgeone", "dogecloud", "aws_acm", "aws_cloudfront", "tencent_ssl", "huawei_ccm", "vercel", "netlify", "github_pages"}
	out := make([]Policy, 0, len(order))
	for _, k := range order {
		if p, ok := policies[k]; ok {
			out = append(out, p)
		}
	}
	return out
}

func PolicyFor(platform string) (Policy, bool) {
	p, ok := policies[strings.ToLower(strings.TrimSpace(platform))]
	return p, ok
}

// FailureAlertDays resolves the effective delayed-failure threshold.
func FailureAlertDays(platform string, override int) int {
	if override > 0 {
		return override
	}
	if p, ok := PolicyFor(platform); ok && p.FailureAlertDays > 0 {
		return p.FailureAlertDays
	}
	return 7
}

// Credential is one cloud provider credential available for API inspection.
type Credential struct {
	ProviderType string
	AuthKey      string
	AuthSecret   string
	ZoneID       string
	Extra        map[string]string
}

// PermissionError indicates the reused cloud credential lacks required API permissions.
type PermissionError struct {
	Platform string
	Message  string
}

func (e *PermissionError) Error() string {
	if e.Message != "" {
		return e.Message
	}
	if e.Platform != "" {
		return e.Platform + " 凭据无权限"
	}
	return "云平台凭据无权限"
}

// IsPermissionError reports whether err is an authorization/permission failure.
func IsPermissionError(err error) bool {
	var pe *PermissionError
	return errors.As(err, &pe)
}

// PermissionErrorPlatform returns the platform associated with a permission error.
func PermissionErrorPlatform(err error) string {
	var pe *PermissionError
	if errors.As(err, &pe) {
		return pe.Platform
	}
	return ""
}

// Detection is the outcome of platform renewal inspection.
type Detection struct {
	Platform         string
	Mode             string
	Source           string
	FailureAlertDays int
	Meta             map[string]interface{}
	DetectedAt       time.Time
}

func (d Detection) MetaJSON() string {
	if len(d.Meta) == 0 {
		d.Meta = map[string]interface{}{}
	}
	b, err := json.Marshal(d.Meta)
	if err != nil {
		return "{}"
	}
	return string(b)
}

// Detect inspects a host using the reused cloud provider credentials.
// Only API-confirmed results are returned; missing permissions are surfaced separately.
func Detect(ctx context.Context, host, port string, creds []Credential) (Detection, error) {
	host = strings.TrimRight(strings.ToLower(strings.TrimSpace(host)), ".")
	if host == "" {
		return Detection{}, nil
	}
	client := &http.Client{Timeout: 5 * time.Second}
	var permissionErr error
	for _, cred := range creds {
		var det Detection
		var err error
		switch strings.ToLower(strings.TrimSpace(cred.ProviderType)) {
		case "cloudflare":
			det, err = detectCloudflare(ctx, client, cred, host)
		case "aliyun_esa":
			det, err = detectAliyunESA(ctx, client, cred, host)
		case "edgeone":
			det, err = detectEdgeOne(ctx, client, cred, host)
		}
		if err == nil && det.Mode != "" {
			det.DetectedAt = time.Now().UTC()
			if p, ok := PolicyFor(det.Platform); ok {
				det.FailureAlertDays = p.FailureAlertDays
			}
			return det, nil
		}
		if IsPermissionError(err) && permissionErr == nil {
			permissionErr = err
		}
	}
	return Detection{}, permissionErr
}
