package hostinfo

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"argus/checker"
)

// Result describes the detected hosting platform or DNS provider brand.
type Result struct {
	Name   string
	Source string // cname, asn, dns_provider, ns, private, other
	Detail string
}

var cnameBrands = []struct {
	suffix string
	name   string
}{
	{".eo.dnse0.com", "腾讯云 EdgeOne"},
	{".eo.dnse1.com", "腾讯云 EdgeOne"},
	{".eo.dnse2.com", "腾讯云 EdgeOne"},
	{".eo.dnse3.com", "腾讯云 EdgeOne"},
	{".eo.dnse4.com", "腾讯云 EdgeOne"},
	{".eo.dnse5.com", "腾讯云 EdgeOne"},
	{".pages.dnsoe0.com", "腾讯云 EdgeOne"},
	{".pages.dnsoe1.com", "腾讯云 EdgeOne"},
	{".pages.dnsoe2.com", "腾讯云 EdgeOne"},
	{".pages.dnsoe3.com", "腾讯云 EdgeOne"},
	{".pages.dnsoe4.com", "腾讯云 EdgeOne"},
	{".pages.dnsoe5.com", "腾讯云 EdgeOne"},
	{".pages.dnsoe6.com", "腾讯云 EdgeOne"},
	{".pages.dnsoe7.com", "腾讯云 EdgeOne"},
	{".pages.dnsoe8.com", "腾讯云 EdgeOne"},
	{".pages.dnsoe9.com", "腾讯云 EdgeOne"},
	{".edgeonedy1.com", "腾讯云 EdgeOne"},
	{".edgeone", "腾讯云 EdgeOne"},
	{".dogecloud", "多吉云 DogeCloud"},
	{".dogecdn", "多吉云 DogeCloud"},
	{".cloudfront.net", "AWS CloudFront"},
	{".cloudflare.net", "Cloudflare"},
	{".vercel-dns.com", "Vercel"},
	{".netlify.app", "Netlify"},
	{".github.io", "GitHub Pages"},
	{".kunlun", "阿里云 CDN"},
	{".alikunlun", "阿里云 CDN"},
	{".cdngslb", "阿里云 CDN"},
	{".cdn.dnsv1.com", "腾讯云 CDN"},
	{".dnsv1.com", "腾讯云 CDN"},
	{".cdnhwc", "华为云 CDN"},
	{".huaweicloud", "华为云 CDN"},
	{".volccdn", "火山引擎 CDN"},
	{".bytecdntp", "火山引擎 CDN"},
	{".azureedge.net", "Azure CDN"},
}

var nsBrands = []struct {
	suffix string
	name   string
}{
	{".ns.cloudflare.com", "Cloudflare"},
	{".cloudflare.com", "Cloudflare"},
	{".qeodns.com", "腾讯云 EdgeOne"},
	{".edgeone.ai", "腾讯云 EdgeOne"},
	{".ns.atrustdns.com", "阿里云 ESA"},
	{".dnspod.net", "腾讯云 DNSPod"},
	{".dnspod.com", "腾讯云 DNSPod"},
	{".dnsv1.com", "腾讯云 DNSPod"},
	{".dnsv2.com", "腾讯云 DNSPod"},
	{".dnsv3.com", "腾讯云 DNSPod"},
	{".dnsv4.com", "腾讯云 DNSPod"},
	{".dnsv5.com", "腾讯云 DNSPod"},
	{".hichina.com", "阿里云 DNS"},
	{".alidns.com", "阿里云 DNS"},
	{".aliyun.com", "阿里云 DNS"},
	{".huaweicloud-dns.com", "华为云 DNS"},
	{".huaweicloud-dns.net", "华为云 DNS"},
	{".huaweicloud-dns.cn", "华为云 DNS"},
	{".huaweicloud-dns.org", "华为云 DNS"},
	{".domaincontrol.com", "GoDaddy"},
	{".digitalocean.com", "DigitalOcean"},
	{".vultr.com", "Vultr"},
	{".gandi.net", "Gandi"},
	{".nsone.net", "NS1"},
	{".dnsimple.com", "DNSimple"},
	{".dnsmadeeasy.com", "DNS Made Easy"},
	{".linode.com", "Linode"},
	{".name.com", "Name.com"},
	{".azure-dns.com", "Azure DNS"},
	{".azure-dns.net", "Azure DNS"},
	{".azure-dns.org", "Azure DNS"},
	{".azure-dns.info", "Azure DNS"},
	{".volces.com", "火山引擎"},
}

var asnBrands = map[string]string{
	"13335":  "Cloudflare",
	"209242": "Cloudflare",
	"16509":  "AWS",
	"14618":  "AWS",
	"8075":   "Azure",
	"15169":  "Google Cloud",
	"37963":  "阿里云",
	"45102":  "阿里云",
	"45090":  "腾讯云",
	"55990":  "华为云",
	"20940":  "Akamai",
	"16625":  "Akamai",
	"54113":  "Fastly",
}

// Detect identifies hosting/CDN or DNS provider brand for a monitored host.
func Detect(ctx context.Context, host, port, dnsProviderName string) Result {
	host = strings.TrimRight(strings.ToLower(strings.TrimSpace(host)), ".")
	if host == "" {
		return Result{Name: "其他", Source: "other", Detail: "空主机"}
	}
	if ctx == nil {
		ctx = context.Background()
	}
	lctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()

	cnames := lookupCNAMEChain(lctx, host)
	for _, cname := range cnames {
		if brand := matchSuffix(cname, cnameBrands); brand != "" {
			return Result{Name: brand, Source: "cname", Detail: "CNAME: " + strings.Join(cnames, " → ")}
		}
	}

	ips := lookupIPs(lctx, host)
	var public []net.IP
	private := 0
	for _, ip := range ips {
		if isPrivateIP(ip) {
			private++
			continue
		}
		public = append(public, ip)
	}
	if len(public) == 0 && len(ips) > 0 {
		return Result{Name: "内网", Source: "private", Detail: "IP: " + joinIPs(ips)}
	}
	if len(public) > 0 {
		for i, ip := range public {
			if i >= 3 {
				break
			}
			asn, org, err := lookupASN(lctx, ip)
			if err != nil {
				continue
			}
			if brand := asnBrands[asn]; brand != "" {
				return Result{Name: brand, Source: "asn", Detail: fmt.Sprintf("AS%s %s", asn, org)}
			}
			if brand := orgBrand(org); brand != "" {
				return Result{Name: brand, Source: "asn", Detail: fmt.Sprintf("AS%s %s", asn, org)}
			}
			if asn != "" {
				return Result{Name: "其他", Source: "asn", Detail: fmt.Sprintf("AS%s %s", asn, org)}
			}
		}
	}

	apex := apexDomain(host)
	nsNames := make([]string, 0, 4)
	nsBrand := ""
	if ns, err := net.DefaultResolver.LookupNS(lctx, apex); err == nil && len(ns) > 0 {
		for _, n := range ns {
			if n == nil {
				continue
			}
			name := strings.TrimRight(strings.ToLower(strings.TrimSpace(n.Host)), ".")
			if name == "" {
				continue
			}
			nsNames = append(nsNames, name)
			if nsBrand == "" {
				nsBrand = matchNSBrand(name)
			}
		}
	}
	// The authoritative NS belongs to a single provider. Prefer it over the configured
	// provider so migrations (e.g. Aliyun DNS -> EdgeOne) are reflected correctly.
	if nsBrand != "" {
		return Result{Name: nsBrand, Source: "ns", Detail: "NS: " + strings.Join(nsNames, ", ")}
	}
	if strings.TrimSpace(dnsProviderName) != "" {
		return Result{Name: strings.TrimSpace(dnsProviderName), Source: "dns_provider", Detail: "来自 DNS 同步配置"}
	}
	if len(nsNames) > 0 {
		return Result{Name: "其他", Source: "ns", Detail: "NS: " + strings.Join(nsNames, ", ")}
	}

	if len(ips) > 0 {
		return Result{Name: "其他", Source: "other", Detail: "IP: " + joinIPs(ips)}
	}
	return Result{Name: "其他", Source: "other", Detail: "无法解析 IP/NS"}
}

// ContainsPrivateIP reports whether text contains a private IP literal, such as a dial error
// like "dial tcp 192.168.0.2:443: i/o timeout".
func ContainsPrivateIP(text string) bool {
	for _, token := range strings.Fields(text) {
		candidate := strings.Trim(token, "\"'`,;")
		candidate = strings.TrimRight(candidate, ":")
		if host, _, err := net.SplitHostPort(candidate); err == nil {
			candidate = host
		}
		candidate = strings.Trim(candidate, "[](){}<>")
		if ip := net.ParseIP(candidate); ip != nil && isPrivateIP(ip) {
			return true
		}
	}
	return false
}

// IsPrivateHost reports whether every resolved address of the host is a private address.
// It is used to suppress notifications for targets that only resolve inside the LAN.
func IsPrivateHost(ctx context.Context, host string) bool {
	host = strings.TrimRight(strings.ToLower(strings.TrimSpace(host)), ".")
	if host == "" {
		return false
	}
	if ctx == nil {
		ctx = context.Background()
	}
	lctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	ips := lookupIPs(lctx, host)
	if len(ips) == 0 {
		return false
	}
	for _, ip := range ips {
		if !isPrivateIP(ip) {
			return false
		}
	}
	return true
}

// DetectNS resolves NS records for the host's apex domain and returns the DNS provider brand.
func DetectNS(ctx context.Context, host string) Result {
	host = strings.TrimRight(strings.ToLower(strings.TrimSpace(host)), ".")
	if host == "" || net.ParseIP(host) != nil {
		return Result{Name: "其他", Source: "ns", Detail: "无 NS 记录"}
	}
	if ctx == nil {
		ctx = context.Background()
	}
	lctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	apex := apexDomain(host)
	records, err := net.DefaultResolver.LookupNS(lctx, apex)
	if err != nil || len(records) == 0 {
		return Result{Name: "其他", Source: "ns", Detail: "无法查询 NS 记录"}
	}
	names := make([]string, 0, len(records))
	for _, r := range records {
		if r == nil {
			continue
		}
		name := strings.TrimRight(strings.ToLower(strings.TrimSpace(r.Host)), ".")
		if name != "" {
			names = append(names, name)
		}
	}
	if len(names) == 0 {
		return Result{Name: "其他", Source: "ns", Detail: "无法查询 NS 记录"}
	}
	detail := "NS: " + strings.Join(names, ", ")
	for _, name := range names {
		if brand := matchNSBrand(name); brand != "" {
			return Result{Name: brand, Source: "ns", Detail: detail}
		}
	}
	return Result{Name: "其他", Source: "ns", Detail: detail}
}

func matchNSBrand(host string) string {
	host = strings.TrimRight(strings.ToLower(strings.TrimSpace(host)), ".")
	if strings.Contains(host, "awsdns-") {
		return "AWS Route 53"
	}
	if strings.Contains(host, "eo.dnse") || strings.Contains(host, "edgeone") {
		return "腾讯云 EdgeOne"
	}
	return matchSuffix(host, nsBrands)
}

func lookupCNAMEChain(ctx context.Context, host string) []string {
	if net.ParseIP(host) != nil {
		return nil
	}
	var chain []string
	current := host
	for i := 0; i < 6; i++ {
		cname, err := net.DefaultResolver.LookupCNAME(ctx, current)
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

func lookupIPs(ctx context.Context, host string) []net.IP {
	if ip := net.ParseIP(host); ip != nil {
		return []net.IP{ip}
	}
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil
	}
	seen := make(map[string]struct{}, len(addrs))
	out := make([]net.IP, 0, len(addrs))
	for _, addr := range addrs {
		key := addr.IP.String()
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, addr.IP)
	}
	return out
}

func lookupASN(ctx context.Context, ip net.IP) (string, string, error) {
	query := asnQueryName(ip)
	if query == "" {
		return "", "", fmt.Errorf("unsupported ip")
	}
	txt, err := net.DefaultResolver.LookupTXT(ctx, query)
	if err != nil || len(txt) == 0 {
		return "", "", fmt.Errorf("asn lookup failed")
	}
	fields := strings.Split(txt[0], "|")
	asn := strings.TrimSpace(fields[0])
	if asn == "" {
		return "", "", fmt.Errorf("empty asn")
	}
	// Multiple origin ASNs can be space separated; use the first.
	if idx := strings.IndexAny(asn, " \t"); idx > 0 {
		asn = asn[:idx]
	}
	org := ""
	if orgTXT, err := net.DefaultResolver.LookupTXT(ctx, "AS"+asn+".asn.cymru.com"); err == nil && len(orgTXT) > 0 {
		orgFields := strings.Split(orgTXT[0], "|")
		if len(orgFields) >= 5 {
			org = strings.TrimSpace(orgFields[len(orgFields)-1])
		}
	}
	return asn, org, nil
}

func asnQueryName(ip net.IP) string {
	if v4 := ip.To4(); v4 != nil {
		return fmt.Sprintf("%d.%d.%d.%d.origin.asn.cymru.com", v4[3], v4[2], v4[1], v4[0])
	}
	v6 := ip.To16()
	if v6 == nil {
		return ""
	}
	var parts []string
	for i := len(v6) - 1; i >= 0; i-- {
		parts = append(parts, fmt.Sprintf("%x", v6[i]&0x0f), fmt.Sprintf("%x", v6[i]>>4))
	}
	return strings.Join(parts, ".") + ".origin6.asn.cymru.com"
}

var cgnatIPv4 = &net.IPNet{
	IP:   net.IPv4(100, 64, 0, 0),
	Mask: net.CIDRMask(10, 32),
}

func isPrivateIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	// Tailscale 与 RFC 6598 共享地址空间使用 100.64.0.0/10。
	if v4 := ip.To4(); v4 != nil && cgnatIPv4.Contains(v4) {
		return true
	}
	return ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified()
}

func matchSuffix(value string, rules []struct{ suffix, name string }) string {
	value = "." + strings.TrimPrefix(strings.ToLower(value), ".")
	for _, r := range rules {
		if strings.HasSuffix(value, r.suffix) {
			return r.name
		}
	}
	return ""
}

func orgBrand(org string) string {
	lower := strings.ToLower(org)
	switch {
	case strings.Contains(lower, "cloudflare"):
		return "Cloudflare"
	case strings.Contains(lower, "amazon") || strings.Contains(lower, "aws"):
		return "AWS"
	case strings.Contains(lower, "microsoft") || strings.Contains(lower, "azure"):
		return "Azure"
	case strings.Contains(lower, "google"):
		return "Google Cloud"
	case strings.Contains(lower, "alibaba") || strings.Contains(lower, "aliyun"):
		return "阿里云"
	case strings.Contains(lower, "tencent"):
		return "腾讯云"
	case strings.Contains(lower, "huawei"):
		return "华为云"
	case strings.Contains(lower, "fastly"):
		return "Fastly"
	case strings.Contains(lower, "akamai"):
		return "Akamai"
	}
	return ""
}

func apexDomain(host string) string {
	if apex := checker.GetApexDomain(host); apex != "" {
		return strings.ToLower(apex)
	}
	return host
}

func joinIPs(ips []net.IP) string {
	out := make([]string, 0, len(ips))
	for _, ip := range ips {
		out = append(out, ip.String())
	}
	return strings.Join(out, ", ")
}
