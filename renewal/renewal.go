package renewal

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net"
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
	"edgeone":        {Platform: "edgeone", Name: "腾讯云 EdgeOne", RenewBeforeDays: 15, FailureAlertDays: 7},
	"dogecloud":      {Platform: "dogecloud", Name: "多吉云 DogeCloud", RenewBeforeDays: 10, FailureAlertDays: 5, SupportsAPIDetect: true},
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

// Detect inspects a host using API credentials first, then verified passive heuristics.
func Detect(ctx context.Context, host, port string, creds []Credential) Detection {
	host = strings.TrimRight(strings.ToLower(strings.TrimSpace(host)), ".")
	if host == "" {
		return Detection{}
	}
	client := &http.Client{Timeout: 5 * time.Second}
	for _, cred := range creds {
		var det Detection
		var err error
		switch strings.ToLower(strings.TrimSpace(cred.ProviderType)) {
		case "cloudflare":
			det, err = detectCloudflare(ctx, client, cred, host)
		case "aliyun_esa":
			det, err = detectAliyunESA(ctx, client, cred, host)
		case "dogecloud":
			det, err = detectDogeCloud(ctx, client, cred, host)
		}
		if err == nil && det.Mode != "" {
			det.DetectedAt = time.Now().UTC()
			if p, ok := PolicyFor(det.Platform); ok {
				det.FailureAlertDays = p.FailureAlertDays
			}
			return det
		}
	}
	det := detectHeuristic(ctx, host, port)
	det.DetectedAt = time.Now().UTC()
	if p, ok := PolicyFor(det.Platform); ok && det.Platform != "" {
		det.FailureAlertDays = p.FailureAlertDays
	}
	return det
}

func detectHeuristic(ctx context.Context, host, port string) Detection {
	cnames := lookupCNAMEChain(ctx, host)
	headers := probeHeaders(ctx, host, port)

	lowerCNAME := strings.ToLower(strings.Join(cnames, " "))
	getHeader := func(names ...string) string {
		for _, n := range names {
			if v := strings.TrimSpace(headers[strings.ToLower(n)]); v != "" {
				return strings.ToLower(v)
			}
		}
		return ""
	}
	server := getHeader("server")
	cfRay := getHeader("cf-ray")
	cfCache := getHeader("cf-cache-status")
	xVercel := getHeader("x-vercel-id")
	xAmz := getHeader("x-amz-cf-id")

	mk := func(platform, evidence string) Detection {
		return Detection{
			Platform: platform,
			Mode:     ModeSuspected,
			Source:   SourceHeuristic,
			Meta: map[string]interface{}{
				"evidence": evidence,
				"cnames":   cnames,
				"headers":  selectedHeaders(headers, "server", "cf-ray", "cf-cache-status", "x-amz-cf-id", "x-vercel-id"),
			},
		}
	}

	switch {
	case cfRay != "" || strings.Contains(server, "cloudflare") || cfCache != "":
		return mk("cloudflare", "cloudflare response headers")
	case strings.Contains(lowerCNAME, "eo.dnse") || strings.Contains(lowerCNAME, "edgeonedy") || strings.Contains(lowerCNAME, "edgeone"):
		return mk("edgeone", "edgeone cname")
	case strings.Contains(lowerCNAME, "dogecloud") || strings.Contains(lowerCNAME, "dogecdn") || strings.Contains(server, "dogecloud"):
		return mk("dogecloud", "dogecloud cname/header")
	case xAmz != "" || strings.Contains(lowerCNAME, "cloudfront.net"):
		return mk("aws_cloudfront", "cloudfront cname/header")
	case xVercel != "" || strings.Contains(lowerCNAME, "vercel-dns.com"):
		return mk("vercel", "vercel cname/header")
	case strings.Contains(server, "netlify") || strings.Contains(lowerCNAME, "netlify.app"):
		return mk("netlify", "netlify cname/header")
	case strings.Contains(server, "github.com") || strings.Contains(lowerCNAME, "github.io"):
		return mk("github_pages", "github pages cname/header")
	}
	return Detection{}
}

func selectedHeaders(h map[string]string, keys ...string) map[string]string {
	out := make(map[string]string)
	for _, k := range keys {
		if v := h[strings.ToLower(k)]; v != "" {
			out[k] = v
		}
	}
	return out
}

func lookupCNAMEChain(ctx context.Context, host string) []string {
	if net.ParseIP(host) != nil {
		return nil
	}
	lctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	var chain []string
	current := host
	for i := 0; i < 6; i++ {
		cname, err := net.DefaultResolver.LookupCNAME(lctx, current)
		if err != nil {
			break
		}
		cname = strings.TrimRight(strings.ToLower(strings.TrimSpace(cname)), ".")
		if cname == "" || cname == current {
			break
		}
		chain = append(chain, cname)
		current = cname
	}
	return chain
}

func probeHeaders(ctx context.Context, host, port string) map[string]string {
	if port == "" {
		port = "443"
	}
	pctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	transport := &http.Transport{
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true, ServerName: host},
		DisableKeepAlives: true,
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Transport: transport,
		Timeout:   4 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
	url := "https://" + net.JoinHostPort(host, port) + "/"
	req, err := http.NewRequestWithContext(pctx, http.MethodHead, url, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("User-Agent", "Argus-RenewalDetector/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	headers := make(map[string]string)
	for k, vals := range resp.Header {
		if len(vals) > 0 {
			headers[strings.ToLower(k)] = vals[0]
		}
	}
	return headers
}
