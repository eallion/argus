package notifier

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestSendPushplus_POST(t *testing.T) {
	var receivedPayload pushplusPayload
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			t.Errorf("expected POST method, got %s", r.Method)
		}
		if r.URL.Path != "/send" {
			t.Errorf("expected /send path, got %s", r.URL.Path)
		}
		if ct := r.Header.Get("Content-Type"); !strings.Contains(ct, "application/json") {
			t.Errorf("expected application/json content-type, got %s", ct)
		}

		_ = json.NewDecoder(r.Body).Decode(&receivedPayload)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"code": 200, "msg": "请求成功", "data": "msg_code_123"}`))
	}))
	defer server.Close()

	u, _ := url.Parse(server.URL)
	n := New(Config{})

	testURL := "pushplus://" + u.Host + "/test_token_123?method=POST&channel=wechat,app&template=markdown&topic=ops_group&option=wh_code&to=user1,user2"
	err := n.SendSingle(testURL, "测试告警标题", "这是一条测试告警正文")
	if err != nil {
		t.Fatalf("SendSingle failed: %v", err)
	}

	if receivedPayload.Token != "test_token_123" {
		t.Errorf("expected token 'test_token_123', got '%s'", receivedPayload.Token)
	}
	if receivedPayload.Title != "测试告警标题" {
		t.Errorf("expected title '测试告警标题', got '%s'", receivedPayload.Title)
	}
	if receivedPayload.Content != "这是一条测试告警正文" {
		t.Errorf("expected content '这是一条测试告警正文', got '%s'", receivedPayload.Content)
	}
	if receivedPayload.Channel != "wechat,app" {
		t.Errorf("expected channel 'wechat,app', got '%s'", receivedPayload.Channel)
	}
	if receivedPayload.Template != "markdown" {
		t.Errorf("expected template 'markdown', got '%s'", receivedPayload.Template)
	}
	if receivedPayload.Topic != "ops_group" {
		t.Errorf("expected topic 'ops_group', got '%s'", receivedPayload.Topic)
	}
	if receivedPayload.Option != "wh_code" {
		t.Errorf("expected option 'wh_code', got '%s'", receivedPayload.Option)
	}
	if receivedPayload.To != "user1,user2" {
		t.Errorf("expected to 'user1,user2', got '%s'", receivedPayload.To)
	}
}

func TestSendPushplus_GET(t *testing.T) {
	var receivedQuery url.Values
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" {
			t.Errorf("expected GET method, got %s", r.Method)
		}
		if r.URL.Path != "/send" {
			t.Errorf("expected /send path, got %s", r.URL.Path)
		}
		receivedQuery = r.URL.Query()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"code": 200, "msg": "请求成功", "data": "msg_code_456"}`))
	}))
	defer server.Close()

	u, _ := url.Parse(server.URL)
	n := New(Config{})

	testURL := "pushplus://" + u.Host + "/test_token_get?method=GET&channel=app&template=html"
	err := n.SendSingle(testURL, "GET测试标题", "GET消息正文")
	if err != nil {
		t.Fatalf("SendSingle GET failed: %v", err)
	}

	if receivedQuery.Get("token") != "test_token_get" {
		t.Errorf("expected token 'test_token_get', got '%s'", receivedQuery.Get("token"))
	}
	if receivedQuery.Get("title") != "GET测试标题" {
		t.Errorf("expected title 'GET测试标题', got '%s'", receivedQuery.Get("title"))
	}
	if !strings.Contains(receivedQuery.Get("content"), "<!doctype html>") || !strings.Contains(receivedQuery.Get("content"), "GET消息正文") {
		t.Errorf("expected HTML template content for template=html, got '%s'", receivedQuery.Get("content"))
	}
	if receivedQuery.Get("channel") != "app" {
		t.Errorf("expected channel 'app', got '%s'", receivedQuery.Get("channel"))
	}
	if receivedQuery.Get("template") != "html" {
		t.Errorf("expected template 'html', got '%s'", receivedQuery.Get("template"))
	}
}

func TestSendPushplus_ErrorCode(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"code": 903, "msg": "无效的用户令牌"}`))
	}))
	defer server.Close()

	u, _ := url.Parse(server.URL)
	n := New(Config{})

	testURL := "pushplus://" + u.Host + "/invalid_token"
	err := n.SendSingle(testURL, "标题", "内容")
	if err == nil {
		t.Fatalf("expected error for code 903, got nil")
	}
	if !strings.Contains(err.Error(), "903") || !strings.Contains(err.Error(), "无效的用户令牌") {
		t.Errorf("unexpected error message: %v", err)
	}
}

func TestSendPushplus_MissingToken(t *testing.T) {
	n := New(Config{})
	err := n.SendSingle("pushplus://", "标题", "内容")
	if err == nil {
		t.Fatalf("expected error for missing token, got nil")
	}
	if !strings.Contains(err.Error(), "缺少用户 Token") {
		t.Errorf("unexpected error message: %v", err)
	}
}

func TestSendPushplusWebhook_IncludesTitleAndPathToken(t *testing.T) {
	var postPayload pushplusPayload
	var getQuery url.Values

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			_ = json.NewDecoder(r.Body).Decode(&postPayload)
		} else if r.Method == "GET" {
			getQuery = r.URL.Query()
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"code": 200, "msg": "请求成功", "data": "ok"}`))
	}))
	defer server.Close()

	n := New(Config{})
	u, _ := url.Parse(server.URL)

	err := n.sendPushplusWebhook(
		"http://"+u.Host+"/send?token=wh_tok_1&channel=webhook&webhook=custom_hook&template=json&messagekey=content",
		"Webhook PushPlus 标题",
		"Webhook PushPlus 内容",
	)
	if err != nil {
		t.Fatalf("sendPushplusWebhook POST failed: %v", err)
	}
	if postPayload.Token != "wh_tok_1" {
		t.Errorf("expected token 'wh_tok_1', got %q", postPayload.Token)
	}
	if postPayload.Title != "Webhook PushPlus 标题" {
		t.Errorf("expected title 'Webhook PushPlus 标题', got %q", postPayload.Title)
	}
	if postPayload.Content != "Webhook PushPlus 内容" {
		t.Errorf("expected content 'Webhook PushPlus 内容', got %q", postPayload.Content)
	}
	if postPayload.Option != "custom_hook" {
		t.Errorf("expected option fallback from webhook=custom_hook, got %q", postPayload.Option)
	}

	err = n.sendPushplusWebhook(
		"http://"+u.Host+"/send/wh_tok_path?method=GET&channel=app",
		"Path Token 标题",
		"Path Token 正文",
	)
	if err != nil {
		t.Fatalf("sendPushplusWebhook GET failed: %v", err)
	}
	if getQuery.Get("token") != "wh_tok_path" || getQuery.Get("title") != "Path Token 标题" {
		t.Errorf("unexpected GET query params: %v", getQuery)
	}
	if getQuery.Get("template") != "html" || !strings.Contains(getQuery.Get("content"), "<!doctype html>") || !strings.Contains(getQuery.Get("content"), "Path Token 正文") {
		t.Errorf("expected default html template in GET query, got template=%q content=%q", getQuery.Get("template"), getQuery.Get("content"))
	}
}

func TestSendGenericWebhook_JSONIncludesTitle(t *testing.T) {
	var bodyMap map[string]string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &bodyMap)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	u, _ := url.Parse(server.URL)
	n := New(Config{})
	target := "generic://" + u.Host + "/hook?template=json&disabletls=yes"
	if err := n.SendSingle(target, "通用Webhook标题", "通用Webhook内容"); err != nil {
		t.Fatalf("SendSingle generic json failed: %v", err)
	}
	if bodyMap["title"] != "通用Webhook标题" {
		t.Errorf("expected JSON title '通用Webhook标题', got %q (body=%v)", bodyMap["title"], bodyMap)
	}
	if bodyMap["message"] != "通用Webhook内容" {
		t.Errorf("expected JSON message '通用Webhook内容', got %q", bodyMap["message"])
	}
}

func TestSendGenericPlusWebhook_PlainIncludesTitle(t *testing.T) {
	var rawBody string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		rawBody = string(raw)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	n := New(Config{})
	target := "generic+" + server.URL + "/hook"
	if err := n.SendSingle(target, "Webhook纯文本标题", "Webhook纯文本内容"); err != nil {
		t.Fatalf("SendSingle generic+ failed: %v", err)
	}
	if !strings.Contains(rawBody, "Webhook纯文本标题") || !strings.Contains(rawBody, "Webhook纯文本内容") {
		t.Errorf("expected both title and message in generic+ body, got %q", rawBody)
	}
}

func TestBuildShoutrrrBody_TitleRegressions(t *testing.T) {
	for _, scheme := range []string{"googlechat", "rocketchat"} {
		body, _ := buildShoutrrrBodyAndParams(scheme+"://example.com/hook", "标题", "正文")
		if !strings.Contains(body, "标题") || !strings.Contains(body, "正文") {
			t.Errorf("%s should keep title in body, got %q", scheme, body)
		}
	}
}

func TestSendPushplus_LocalhostCustomHost(t *testing.T) {
	var gotToken string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&struct {
			Token *string `json:"token"`
		}{Token: &gotToken})
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"code":200,"msg":"ok"}`))
	}))
	defer server.Close()

	u, _ := url.Parse(server.URL)
	n := New(Config{})
	testURL := "pushplus://localhost:" + u.Port() + "/custom_token?method=POST&channel=wechat"
	if err := n.SendSingle(testURL, "标题", "正文"); err != nil {
		t.Fatalf("SendSingle localhost pushplus failed: %v", err)
	}
	if gotToken != "custom_token" {
		t.Errorf("expected token custom_token, got %q", gotToken)
	}
}

func TestSend_PrependsPanelURLHeaderToAllChannels(t *testing.T) {
	var body1, body2 string
	makeServer := func(target *string) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			raw, _ := io.ReadAll(r.Body)
			*target = string(raw)
			w.WriteHeader(http.StatusOK)
		}))
	}
	s1 := makeServer(&body1)
	defer s1.Close()
	s2 := makeServer(&body2)
	defer s2.Close()

	n := New(Config{
		PanelURL:     "https://argus.example.com",
		ShoutrrrURLs: []string{"generic+" + s1.URL + "/a", "generic+" + s2.URL + "/b"},
	})
	if err := n.Send("告警标题", "告警正文"); err != nil {
		t.Fatalf("Send failed: %v", err)
	}
	for i, body := range []string{body1, body2} {
		if !strings.Contains(body, "https://argus.example.com") || !strings.Contains(body, "告警正文") {
			t.Errorf("channel %d missing panel URL header or message: %q", i+1, body)
		}
	}
}

func TestParseNamedEmail(t *testing.T) {
	cases := []struct {
		raw     string
		name    string
		address string
	}{
		{"'Argus 告警' <alert@example.com>", "Argus 告警", "alert@example.com"},
		{"Argus <alert@example.com>", "Argus", "alert@example.com"},
		{"\"Argus Alerts\" <alert@example.com>", "Argus Alerts", "alert@example.com"},
		{"alert@example.com", "", "alert@example.com"},
		{"", "", ""},
	}
	for _, c := range cases {
		name, addr := parseNamedEmail(c.raw)
		if name != c.name || addr != c.address {
			t.Errorf("parseNamedEmail(%q)=(%q,%q) want (%q,%q)", c.raw, name, addr, c.name, c.address)
		}
	}
}

func TestNormalizeSMTPURLNamedFrom(t *testing.T) {
	raw := "smtp://user:pass@smtp.example.com:587/?from=%27Argus%20%E5%91%8A%E8%AD%A6%27%20%3Calert%40example.com%3E&to=admin%40example.com"
	got := normalizeSMTPURL(raw, "测试标题")
	u, err := url.Parse(got)
	if err != nil {
		t.Fatalf("parse normalized url: %v", err)
	}
	q := u.Query()
	if q.Get("from") != "alert@example.com" {
		t.Errorf("from = %q, want alert@example.com", q.Get("from"))
	}
	if q.Get("fromname") != "Argus 告警" {
		t.Errorf("fromname = %q, want Argus 告警", q.Get("fromname"))
	}
	if q.Get("subject") != "测试标题" {
		t.Errorf("subject = %q, want 测试标题", q.Get("subject"))
	}

	// Existing fromname and explicit subject must be preserved.
	raw2 := "smtp://smtp.example.com:587/?fromname=Existing&from=%27Other%27%20%3Cother%40example.com%3E&subject=Fixed"
	got2 := normalizeSMTPURL(raw2, "IgnoredTitle")
	u2, _ := url.Parse(got2)
	q2 := u2.Query()
	if q2.Get("from") != "other@example.com" || q2.Get("fromname") != "Existing" || q2.Get("subject") != "Fixed" {
		t.Errorf("unexpected normalized query: %v", q2)
	}
}

func TestRenderNotificationHTML_Summary(t *testing.T) {
	items := []AggregatedAlertItem{
		{Host: "www.eallion.cn", Messages: []string{"- SSL 证书 [红色紧急告警 (<=3天)]: 剩余 2 天 (到期: 2027-01-02, 颁发者: Let's Encrypt)"}, Severity: "critical"},
		{Host: "example.com", Messages: []string{"- 域名注册 [15天临期提醒]: 剩余 12 天 (到期: 2027-01-12)"}, Severity: "warning"},
	}
	title, body, _ := FormatSummary(items, "09:00", time.FixedZone("CST", 8*3600))
	body = "监控面板: https://argus.example.com\n\n" + body
	html := renderNotificationHTML(title, body)

	for _, want := range []string{
		"<!doctype html>",
		"检测到 2 项域名 / 证书异常",
		"www.eallion.cn",
		"example.com",
		`<span class="stat-value">2</span>`,
		"红色紧急告警",
		"15天临期提醒",
		`href="https://argus.example.com"`,
		"打开监控面板",
		"SSL 证书监控",
		"域名注册监控",
	} {
		if !strings.Contains(html, want) {
			t.Errorf("summary HTML missing %q", want)
		}
	}
	if strings.Contains(html, "监控面板: https://argus.example.com") {
		t.Errorf("panel URL prefix should be extracted instead of shown verbatim")
	}
}

func TestRenderNotificationHTML_SingleAlertAndEscaping(t *testing.T) {
	body := "目标: <script>alert(1)</script>\n- SSL 证书 [检测失败]: <img src=x onerror=alert(1)>"
	html := renderNotificationHTML("[Argus 告警] 监控目标 www.eallion.cn 状态异常", body)
	if strings.Contains(html, "<script>") || strings.Contains(html, "<img src=x") {
		t.Errorf("unescaped dynamic content found in HTML")
	}
	for _, want := range []string{
		"&lt;script&gt;alert(1)&lt;/script&gt;",
		"&lt;img src=x onerror=alert(1)&gt;",
		"SSL 证书监控",
		"检测失败",
		"警告",
	} {
		if !strings.Contains(html, want) {
			t.Errorf("single HTML missing %q", want)
		}
	}
}

func TestRenderNotificationHTML_TestMessage(t *testing.T) {
	body := "监控面板: https://argus.example.com\n\n这是一条来自 Argus 的测试通知。\n发送时间: 2026-12-31 10:00:00\n如果您收到此消息，说明此告警渠道配置有效。"
	html := renderNotificationHTML("[Argus 测试通知] 监控告警链路测试", body)
	for _, want := range []string{"测试通知", "监控告警链路测试", "2026-12-31 10:00:00", "如果您收到此消息", "打开监控面板", "https://argus.example.com"} {
		if !strings.Contains(html, want) {
			t.Errorf("test HTML missing %q", want)
		}
	}
}

func TestRenderNotificationHTML_GenericFallback(t *testing.T) {
	html := renderNotificationHTML("系统维护通知", "第一行\n第二行")
	if !strings.Contains(html, "系统维护通知") || !strings.Contains(html, "第一行<br />第二行") {
		t.Errorf("generic HTML missing expected content")
	}
	if strings.Contains(html, "打开监控面板") {
		t.Errorf("generic HTML without panel URL should not render CTA")
	}
}

func TestSendPushplus_DefaultHTMLTemplate(t *testing.T) {
	var payload pushplusPayload
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&payload)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"code":200,"msg":"ok"}`))
	}))
	defer server.Close()

	u, _ := url.Parse(server.URL)
	n := New(Config{})
	err := n.SendSingle("pushplus://"+u.Host+"/tok_default", "[Argus 告警] 监控目标 a.com 状态异常", "目标: a.com\n- SSL 证书 [检测失败]: timeout")
	if err != nil {
		t.Fatalf("SendSingle failed: %v", err)
	}
	if payload.Template != "html" {
		t.Errorf("default template = %q, want html", payload.Template)
	}
	if !strings.HasPrefix(payload.Content, "<!doctype html>") || !strings.Contains(payload.Content, "a.com") {
		t.Errorf("expected rendered HTML content, got %q", payload.Content[:minTest(80, len(payload.Content))])
	}
}

func minTest(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func TestSendApprise_UsesHTMLTemplate(t *testing.T) {
	var payload map[string]interface{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&payload)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	n := New(Config{
		PanelURL: "https://argus.example.com",
		Apprise: AppriseConfig{
			Enabled: true,
			APIURL:  server.URL,
			URLs:    []string{"json://localhost"},
		},
	})
	err := n.Send("[Argus 告警] 监控目标 www.eallion.cn 状态异常",
		"目标: www.eallion.cn\n- SSL 证书 [检测失败]: timeout")
	if err != nil {
		t.Fatalf("Send failed: %v", err)
	}
	if payload["format"] != "html" {
		t.Errorf("apprise format = %v, want html", payload["format"])
	}
	body, _ := payload["body"].(string)
	if !strings.Contains(body, "<!doctype html>") || !strings.Contains(body, "www.eallion.cn") || !strings.Contains(body, "https://argus.example.com") {
		t.Errorf("apprise body is not rendered HTML template: %q", body)
	}
	if payload["title"] != "[Argus 告警] 监控目标 www.eallion.cn 状态异常" {
		t.Errorf("apprise title changed: %v", payload["title"])
	}
}

func TestParseSMTPOptions_DefaultsAndOverrides(t *testing.T) {
	opts, err := parseSMTPOptions("smtp://user:pass@smtp.example.com:587/?from=%27Argus%20%E5%91%8A%E8%AD%A6%27%20%3Calert%40example.com%3E&to=a%40example.com,b%40example.com&usehtml=no", "")
	if err != nil {
		t.Fatalf("parseSMTPOptions failed: %v", err)
	}
	if opts.Host != "smtp.example.com" || opts.Port != 587 {
		t.Errorf("unexpected host/port: %s:%d", opts.Host, opts.Port)
	}
	if opts.Username != "user" || opts.Password != "pass" {
		t.Errorf("unexpected credentials: %s/%s", opts.Username, opts.Password)
	}
	if opts.FromAddress != "alert@example.com" || opts.FromName != "Argus 告警" {
		t.Errorf("unexpected from: %q <%s>", opts.FromName, opts.FromAddress)
	}
	if len(opts.ToAddresses) != 2 || opts.ToAddresses[0] != "a@example.com" || opts.ToAddresses[1] != "b@example.com" {
		t.Errorf("unexpected recipients: %v", opts.ToAddresses)
	}
	if opts.UseHTML {
		t.Errorf("usehtml=no should disable HTML template")
	}
	if !opts.UseStartTLS {
		t.Errorf("StartTLS should default to enabled")
	}

	opts2, err := parseSMTPOptions("smtps://smtp.example.com/?from=a@example.com&to=b@example.com", "默认主题")
	if err != nil {
		t.Fatalf("parseSMTPOptions smtps failed: %v", err)
	}
	if opts2.Port != 465 || opts2.Encryption != "implicittls" {
		t.Errorf("smtps defaults wrong: port=%d encryption=%s", opts2.Port, opts2.Encryption)
	}
	if opts2.Subject != "默认主题" || !opts2.UseHTML {
		t.Errorf("unexpected defaults: subject=%q usehtml=%v", opts2.Subject, opts2.UseHTML)
	}
}

func TestBuildSMTPMessage_MultipartAlternative(t *testing.T) {
	opts := &smtpOptions{
		Host:        "smtp.example.com",
		FromAddress: "alert@example.com",
		FromName:    "Argus 告警",
		ToAddresses: []string{"admin@example.com"},
		Subject:     "测试标题",
	}
	plain := "纯文本兜底内容"
	html := "<!doctype html><html><body>HTML 模板内容</body></html>"
	msg, err := buildSMTPMessage(opts, plain, html)
	if err != nil {
		t.Fatalf("buildSMTPMessage failed: %v", err)
	}
	parsed, err := mail.ReadMessage(strings.NewReader(string(msg)))
	if err != nil {
		t.Fatalf("mail.ReadMessage failed: %v", err)
	}
	if parsed.Header.Get("Subject") == "测试标题" {
		t.Errorf("non-ASCII subject should be MIME encoded")
	}
	mediaType, params, err := mime.ParseMediaType(parsed.Header.Get("Content-Type"))
	if err != nil || mediaType != "multipart/alternative" {
		t.Fatalf("content type = %q (%v), want multipart/alternative", mediaType, err)
	}
	reader := multipart.NewReader(parsed.Body, params["boundary"])
	gotTypes := map[string]string{}
	for {
		part, err := reader.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("NextPart failed: %v", err)
		}
		ct, _, _ := mime.ParseMediaType(part.Header.Get("Content-Type"))
		if part.Header.Get("Content-Transfer-Encoding") != "base64" {
			t.Errorf("part %s should be base64 encoded", ct)
		}
		raw, _ := io.ReadAll(base64.NewDecoder(base64.StdEncoding, part))
		gotTypes[ct] = string(raw)
	}
	if !strings.Contains(gotTypes["text/plain"], "纯文本兜底内容") {
		t.Errorf("plain part missing fallback content: %q", gotTypes["text/plain"])
	}
	if !strings.Contains(gotTypes["text/html"], "<!doctype html>") || !strings.Contains(gotTypes["text/html"], "HTML 模板内容") {
		t.Errorf("html part missing template content: %q", gotTypes["text/html"])
	}
}

func TestBuildSMTPMessage_PlainOnly(t *testing.T) {
	opts := &smtpOptions{
		Host:        "smtp.example.com",
		FromAddress: "alert@example.com",
		ToAddresses: []string{"admin@example.com"},
		Subject:     "Plain",
	}
	msg, err := buildSMTPMessage(opts, "纯文本正文", "")
	if err != nil {
		t.Fatalf("buildSMTPMessage failed: %v", err)
	}
	if strings.Contains(string(msg), "multipart/alternative") {
		t.Errorf("plain-only message should not be multipart")
	}
	parsed, err := mail.ReadMessage(strings.NewReader(string(msg)))
	if err != nil {
		t.Fatalf("mail.ReadMessage failed: %v", err)
	}
	raw, _ := io.ReadAll(base64.NewDecoder(base64.StdEncoding, parsed.Body))
	if !strings.Contains(string(raw), "纯文本正文") {
		t.Errorf("plain body missing content: %q", string(raw))
	}
}

type fakeSMTP struct {
	addr     string
	messages chan string
	close    func()
}

func startFakeSMTP(t *testing.T) *fakeSMTP {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen failed: %v", err)
	}
	messages := make(chan string, 4)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				r := bufio.NewReader(c)
				w := bufio.NewWriter(c)
				write := func(line string) {
					_, _ = w.WriteString(line + "\r\n")
					_ = w.Flush()
				}
				write("220 localhost ESMTP")
				var data strings.Builder
				inData := false
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}
					if inData {
						if strings.TrimRight(line, "\r\n") == "." {
							messages <- data.String()
							data.Reset()
							inData = false
							write("250 OK")
							continue
						}
						data.WriteString(line)
						continue
					}
					upper := strings.ToUpper(strings.TrimSpace(line))
					switch {
					case strings.HasPrefix(upper, "EHLO"):
						write("250-localhost")
						write("250 OK")
					case strings.HasPrefix(upper, "HELO"):
						write("250 OK")
					case strings.HasPrefix(upper, "MAIL FROM"):
						write("250 OK")
					case strings.HasPrefix(upper, "RCPT TO"):
						write("250 OK")
					case upper == "DATA":
						inData = true
						write("354 End data with <CR><LF>.<CR><LF>")
					case upper == "QUIT":
						write("221 Bye")
						return
					default:
						write("250 OK")
					}
				}
			}(conn)
		}
	}()
	return &fakeSMTP{
		addr:     ln.Addr().String(),
		messages: messages,
		close: func() {
			_ = ln.Close()
			<-done
		},
	}
}

func TestSendSMTP_HTMLTemplateOverFakeServer(t *testing.T) {
	srv := startFakeSMTP(t)
	defer srv.close()

	q := url.Values{}
	q.Set("from", "'Argus 告警' <alert@example.com>")
	q.Set("to", "admin@example.com")
	rawURL := fmt.Sprintf("smtp://%s/?%s", srv.addr, q.Encode())

	n := New(Config{PanelURL: "https://argus.example.com"})
	err := n.SendSingle(rawURL, "[Argus 告警] 监控目标 www.eallion.cn 状态异常",
		"监控面板: https://argus.example.com\n\n目标: www.eallion.cn\n- SSL 证书 [红色紧急告警 (<=3天)]: 剩余 2 天")
	if err != nil {
		t.Fatalf("SendSingle SMTP failed: %v", err)
	}

	var message string
	select {
	case message = <-srv.messages:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for SMTP message")
	}
	if !strings.Contains(message, "multipart/alternative") {
		t.Fatalf("expected multipart/alternative message")
	}
	parsed, err := mail.ReadMessage(strings.NewReader(message))
	if err != nil {
		t.Fatalf("mail.ReadMessage failed: %v", err)
	}
	mediaType, params, _ := mime.ParseMediaType(parsed.Header.Get("Content-Type"))
	if mediaType != "multipart/alternative" {
		t.Fatalf("content type = %q", mediaType)
	}
	reader := multipart.NewReader(parsed.Body, params["boundary"])
	parts := map[string]string{}
	for {
		part, err := reader.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("NextPart failed: %v", err)
		}
		ct, _, _ := mime.ParseMediaType(part.Header.Get("Content-Type"))
		raw, _ := io.ReadAll(base64.NewDecoder(base64.StdEncoding, part))
		parts[ct] = string(raw)
	}
	if !strings.Contains(parts["text/plain"], "目标: www.eallion.cn") {
		t.Errorf("plain fallback missing alert body: %q", parts["text/plain"])
	}
	if !strings.Contains(parts["text/html"], "<!doctype html>") || !strings.Contains(parts["text/html"], "www.eallion.cn") || !strings.Contains(parts["text/html"], "打开监控面板") {
		t.Errorf("html part missing template: %q", parts["text/html"])
	}
}

func TestSendSMTP_UseHTMLNoFallsBackToPlain(t *testing.T) {
	srv := startFakeSMTP(t)
	defer srv.close()

	q := url.Values{}
	q.Set("from", "alert@example.com")
	q.Set("to", "admin@example.com")
	q.Set("usehtml", "no")
	rawURL := fmt.Sprintf("smtp://%s/?%s", srv.addr, q.Encode())

	n := New(Config{})
	err := n.SendSingle(rawURL, "纯文本主题", "纯文本正文")
	if err != nil {
		t.Fatalf("SendSingle SMTP plain failed: %v", err)
	}
	var message string
	select {
	case message = <-srv.messages:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for SMTP message")
	}
	if strings.Contains(message, "multipart/alternative") || strings.Contains(message, "text/html") {
		t.Errorf("usehtml=no should send plain text only")
	}
	parsed, err := mail.ReadMessage(strings.NewReader(message))
	if err != nil {
		t.Fatalf("mail.ReadMessage failed: %v", err)
	}
	raw, _ := io.ReadAll(base64.NewDecoder(base64.StdEncoding, parsed.Body))
	if !strings.Contains(string(raw), "纯文本主题") || !strings.Contains(string(raw), "纯文本正文") {
		t.Errorf("plain body missing title/content: %q", string(raw))
	}
}

func TestRenderNotificationHTML_TestMessageEmailLayout(t *testing.T) {
	body := "监控面板: https://argus.example.com\n\n这是一条来自 Argus 的测试通知。\n发送时间: 2026-12-31 10:00:00\n如果您收到此消息，说明此告警渠道配置有效。"
	html := renderNotificationHTML("[Argus 测试通知] 监控告警链路测试", body)
	for _, want := range []string{
		`<td class="status-cell" align="right" valign="middle" nowrap>`,
		`<td class="brand-mark-cell" width="38" height="38" align="center" valign="middle"><span class="brand-mark" aria-hidden="true">◎</span></td>`,
		`<td class="meta-cell" align="left" valign="top"><p class="meta-text"><strong>发送时间</strong> 2026-12-31 10:00:00</p></td><td class="meta-cell meta-cell-right" align="right" valign="top"><p class="meta-text">Argus 通知测试</p></td>`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("test HTML missing email-safe layout %q", want)
		}
	}
	for _, unwanted := range []string{"display: flex", "justify-content", "status-pill::before", "badge::before"} {
		if strings.Contains(html, unwanted) {
			t.Errorf("test HTML still relies on fragile CSS %q", unwanted)
		}
	}
}
