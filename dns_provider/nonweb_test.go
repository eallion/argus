package dns_provider

import "testing"

func TestIsNonWebHostname(t *testing.T) {
	nonWeb := []string{
		"mail.example.com",
		"smtp.example.com",
		"smtp-relay.example.com",
		"mx4.example.com",
		"imap.example.com",
		"autodiscover.example.com",
		"_acme-challenge.example.com",
		"google-site-verification-abc.example.com",
		"verify.example.com",
		"ftp.example.com",
		"ns1.example.com",
		"vpn.example.com",
		"sip.example.com",
	}
	for _, h := range nonWeb {
		if !IsNonWebHostname(h) {
			t.Errorf("expected non-web: %s", h)
		}
	}
	web := []string{
		"example.com",
		"www.example.com",
		"app.example.com",
		"api.example.com",
		"auth.example.com",
		"pay.example.com",
		"verify.com",
		"mail.com",
	}
	for _, h := range web {
		if IsNonWebHostname(h) {
			t.Errorf("expected web hostname: %s", h)
		}
	}
}

func TestIsNonWebCNAMETarget(t *testing.T) {
	nonWeb := []string{
		"mail.zoho.com",
		"smtp.gmail.com",
		"zmverify.zoho.com",
		"autodiscover.outlook.com",
		"example-com.mail.protection.outlook.com",
		"acme.example.net",
		"link.mailgun.org",
		"abc.sendgrid.net",
		"link.mailchimp.com",
		"exmail.qq.com",
		"mx.qq.com",
	}
	for _, target := range nonWeb {
		if !IsNonWebCNAMETarget(target) {
			t.Errorf("expected non-web CNAME target: %s", target)
		}
	}
	web := []string{
		"example.com.cdn.dnsv1.com",
		"d123.cloudfront.net",
		"www.example.com",
		"www.verify.com",
		"www.mail.com",
		"www.mailgun.org",
		"www.mailchimp.com",
		"www.qq.com",
	}
	for _, target := range web {
		if IsNonWebCNAMETarget(target) {
			t.Errorf("expected web CNAME target: %s", target)
		}
	}
	if !ShouldSkipDetection("link.example.com", "mail.zoho.com") {
		t.Fatal("CNAME to mail service should skip detection")
	}
	if ShouldSkipDetection("www.example.com", "example.com.cdn.dnsv1.com") {
		t.Fatal("normal CDN web CNAME should not skip detection")
	}
	if ShouldSkipDetection("www.example.com", "www.verify.com") {
		t.Fatal("ordinary website CNAME should not skip detection")
	}
}
