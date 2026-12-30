package notifier

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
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
	if receivedQuery.Get("content") != "GET消息正文" {
		t.Errorf("expected content 'GET消息正文', got '%s'", receivedQuery.Get("content"))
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
	if getQuery.Get("token") != "wh_tok_path" || getQuery.Get("title") != "Path Token 标题" || getQuery.Get("content") != "Path Token 正文" {
		t.Errorf("unexpected GET query params: %v", getQuery)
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
