package dns_provider

import "strings"

// 认证/验证、邮件连接、运维协议等只用于解析或非 Web 服务的主机名标签或关键字。
// 匹配按主机名标签边界进行，避免误伤 app、www、pay 等真实 Web 服务。
var nonWebHostLabels = map[string]bool{
	// SMTP / 邮箱连接类
	"mail": true, "mailhost": true, "mailserver": true, "mailout": true,
	"mailrelay": true, "email": true, "e-mail": true,
	"smtp": true, "smtps": true, "smtpout": true, "smtp-relay": true,
	"mx": true, "mx0": true, "mta": true, "relay": true,
	"imap": true, "imaps": true, "pop": true, "pop3": true, "pop3s": true,
	"webmail": true, "owa": true, "exchange": true, "outlook": true,
	"autodiscover": true, "autoconfig": true, "lyncdiscover": true,
	"dovecot": true, "roundcube": true, "sogo": true, "mapi": true,
	"aspmx": true, "mailer": true, "postfix": true, "sendmail": true,
	// 认证 / 域名验证类
	"verify": true, "verification": true, "verify-domain": true,
	"domain-verify": true, "domain-verification": true, "site-verification": true,
	"site-verify": true, "ownership": true, "validate": true, "validation": true,
	"challenge": true, "acme": true, "acme-challenge": true,
	"dnsauth": true, "domainkey": true, "dmarc": true, "dkim": true, "spf": true,
	"dcv": true, "pki-validation": true, "ssl-validation": true,
	// 其他非 Web 基础设施类
	"ftp": true, "sftp": true, "tftp": true, "ssh": true, "telnet": true,
	"vpn": true, "openvpn": true, "wireguard": true, "pptp": true, "l2tp": true,
	"rdp": true, "vnc": true,
	"ns": true, "dns": true, "ntp": true, "ddns": true,
	"ldap": true, "ldaps": true, "radius": true, "syslog": true, "snmp": true,
	"smb": true, "cifs": true, "nfs": true,
	"git": true, "gitlab": true, "gitea": true, "svn": true,
	"caldav": true, "carddav": true, "dav": true,
	"sip": true, "sips": true, "voip": true, "pbx": true, "turn": true, "stun": true,
	"cpanel": true, "whm": true, "webmin": true, "pma": true,
}

// 认证/验证类主机名中常见的关键字（允许出现在标签内部，如 google-site-verification）。
var nonWebAuthKeywords = []string{
	"verification", "verify-domain", "domain-verify", "domainverify",
	"ownership", "acme-challenge", "dnsauth", "domainkey",
	"site-verify", "validate-domain", "domain-validate",
	"pki-validation", "ssl-validation", "custom-hostname",
	"domain-connect", "domainconnect",
}

// 认证类 CNAME 目标常见关键字/后缀（平台验证、DNS 验证、邮件域名验证）。
// 这些是完全匹配或域名后缀，避免仅因目标域名中碰巧包含关键字而误伤普通网站。
var authCNAMETargets = []string{
	"zmverify.zoho.com", "zohomail.com", "mailgun.org", "mailgun.net",
	"sendgrid.net", "amazonses.com", "mailchimp.com", "mandrillapp.com",
	"postmarkapp.com", "sparkpostmail.com", "outlook.com",
	"exmail.qq.com", "mx.aliyun.com", "mx.qq.com",
}

// isNonWebLabel 判断单个主机名标签是否属于非 Web 类别，并覆盖 mx1/smtp2/ns1 等编号形式。
func isNonWebLabel(label string) bool {
	if nonWebHostLabels[label] {
		return true
	}
	for _, prefix := range []string{"mx", "smtp", "imap", "pop", "ns"} {
		if strings.HasPrefix(label, prefix) && len(label) > len(prefix) {
			rest := label[len(prefix):]
			allDigits := true
			for _, r := range rest {
				if r < '0' || r > '9' {
					allDigits = false
					break
				}
			}
			if allDigits {
				return true
			}
		}
	}
	for _, kw := range nonWebAuthKeywords {
		if strings.Contains(label, kw) {
			return true
		}
	}
	return false
}

func matchesHostSuffix(host, suffix string) bool {
	if host != suffix && !strings.HasSuffix(host, "."+suffix) {
		return false
	}
	// www/app/api 等通常指向真实网站，而不是邮件或验证服务端点。
	first := strings.SplitN(host, ".", 2)[0]
	switch first {
	case "www", "app", "api", "m", "web", "site", "blog", "docs", "help", "status":
		return false
	}
	return true
}

// IsNonWebHostname reports whether a hostname is used for SMTP/mail, domain
// verification or other non-HTTP infrastructure and should not be web-probed.
// Underscore/wildcard records are treated as non-web by IsMonitorableHostname.
func IsNonWebHostname(name string) bool {
	n := strings.TrimRight(strings.ToLower(strings.TrimSpace(name)), ".")
	if n == "" {
		return false
	}
	if strings.ContainsAny(n, " *") {
		return true
	}
	labels := strings.Split(n, ".")
	if len(labels) < 2 {
		return false
	}
	// 任一左侧标签命中非 Web 类别即跳过（例如 smtp.eu.example.com、verify.www.example.com）。
	for _, label := range labels[:len(labels)-2] {
		if isNonWebLabel(label) {
			return true
		}
	}
	return false
}

// IsNonWebCNAMETarget reports whether a CNAME target clearly belongs to a
// verification, mail or other non-web service.
func IsNonWebCNAMETarget(target string) bool {
	t := strings.TrimRight(strings.ToLower(strings.TrimSpace(target)), ".")
	if t == "" {
		return false
	}
	labels := strings.Split(t, ".")
	if len(labels) < 2 {
		return false
	}
	// Target 的左侧子域标签命中 SMTP/认证类。
	if IsNonWebHostname(t) {
		return true
	}
	// 已知验证/邮件服务域名后缀（排除 www/app 等正常网站入口）。
	for _, suffix := range authCNAMETargets {
		if matchesHostSuffix(t, suffix) {
			return true
		}
	}
	return false
}

// ShouldSkipDetection returns true when a DNS record or target should be kept
// as a record-only target without HTTP/SSL/RDAP probing.
func ShouldSkipDetection(hostname, cnameTarget string) bool {
	if IsNonWebHostname(hostname) {
		return true
	}
	if cnameTarget != "" && IsNonWebCNAMETarget(cnameTarget) {
		return true
	}
	return false
}
