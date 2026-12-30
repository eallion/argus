package notifier

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/containrrr/shoutrrr"
	"github.com/containrrr/shoutrrr/pkg/types"
)

type Config struct {
	ShoutrrrURLs []string      `yaml:"shoutrrr_urls"`
	Apprise      AppriseConfig `yaml:"apprise"`
	PanelURL     string        `yaml:"panel_url"`
}

type AppriseConfig struct {
	Enabled bool     `yaml:"enabled"`
	APIURL  string   `yaml:"api_url"`
	URLs    []string `yaml:"urls"`
}

type Notifier struct {
	cfg        Config
	httpClient *http.Client
}

func New(cfg Config) *Notifier {
	return &Notifier{
		cfg:        cfg,
		httpClient: &http.Client{Timeout: 15 * time.Second},
	}
}

// ChannelCount returns the total number of configured active notification endpoints
func (n *Notifier) ChannelCount() int {
	count := 0
	for _, rawURL := range n.cfg.ShoutrrrURLs {
		if strings.TrimSpace(rawURL) != "" {
			count++
		}
	}
	if n.cfg.Apprise.Enabled && n.cfg.Apprise.APIURL != "" {
		for _, rawURL := range n.cfg.Apprise.URLs {
			if strings.TrimSpace(rawURL) != "" {
				count++
			}
		}
	}
	return count
}

// sendGotify sends a notification directly to Gotify server using its native REST API.
// This completely avoids Shoutrrr's hardcoded legacy token regex validation failure (e.g. gtfya.* tokens).
func (n *Notifier) sendGotify(rawURL, title, message string) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("gotify url parse error: %w", err)
	}

	cleanPath := strings.Trim(u.Path, "/")
	if cleanPath == "" {
		return fmt.Errorf("gotify url 缺少 App Token 路径")
	}

	pathParts := strings.Split(cleanPath, "/")
	token := pathParts[len(pathParts)-1]
	subPath := ""
	if len(pathParts) > 1 {
		subPath = "/" + strings.Join(pathParts[:len(pathParts)-1], "/")
	}

	scheme := "http"
	if u.Scheme == "gotifys" || u.Query().Get("tls") == "true" || u.Query().Get("disableTLS") == "no" {
		scheme = "https"
	} else if u.Scheme == "gotify" {
		if strings.HasSuffix(u.Host, ":443") {
			scheme = "https"
		}
	}

	endpoint := fmt.Sprintf("%s://%s%s/message", scheme, u.Host, subPath)

	payload := map[string]interface{}{
		"title":    title,
		"message":  message,
		"priority": 5,
	}
	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("gotify json marshal 失败: %w", err)
	}

	req, err := http.NewRequest("POST", endpoint, bytes.NewBuffer(bodyBytes))
	if err != nil {
		return fmt.Errorf("gotify 创建请求失败: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Gotify-Key", token)

	resp, err := n.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("gotify 网络请求失败 (%s): %w", endpoint, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		respBody, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("gotify API 响应状态码 %d: %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
	}

	return nil
}

type pushplusPayload struct {
	Token       string `json:"token"`
	Title       string `json:"title,omitempty"`
	Content     string `json:"content"`
	Template    string `json:"template,omitempty"`
	Channel     string `json:"channel,omitempty"`
	Topic       string `json:"topic,omitempty"`
	Option      string `json:"option,omitempty"`
	To          string `json:"to,omitempty"`
	CallbackURL string `json:"callbackUrl,omitempty"`
}

type pushplusResponse struct {
	Code int         `json:"code"`
	Msg  string      `json:"msg"`
	Data interface{} `json:"data"`
}

// sendPushplus sends a notification via pushplus (推送加) open API (supporting POST / GET and channels).
func (n *Notifier) sendPushplus(rawURL, title, message string) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("pushplus url 解析失败: %w", err)
	}

	apiHost := "www.pushplus.plus"
	token := ""

	cleanPath := strings.Trim(u.Path, "/")
	// A non-empty path means the URL is pushplus://<host>/<token> (custom server).
	// An empty path means pushplus://<token> (official server).
	if cleanPath != "" && u.Host != "" {
		apiHost = u.Host
		token = cleanPath
	} else if u.Host != "" {
		token = u.Host
	} else {
		token = cleanPath
	}

	if token == "" {
		return fmt.Errorf("pushplus url 缺少用户 Token")
	}

	q := u.Query()
	scheme := "https"
	if q.Get("tls") == "false" || q.Get("http") == "true" || strings.HasPrefix(apiHost, "localhost") || strings.HasPrefix(apiHost, "127.0.0.1") {
		scheme = "http"
	}

	return n.sendPushplusFromQuery(scheme, apiHost, "/send", token, q, title, message)
}

// sendPushplusWebhook handles generic+http(s)://...pushplus.plus/... webhook URLs with full title and payload fields.
func (n *Notifier) sendPushplusWebhook(innerURL, title, message string) error {
	u, err := url.Parse(innerURL)
	if err != nil {
		return fmt.Errorf("pushplus webhook url 解析失败: %w", err)
	}

	q := u.Query()
	token := strings.TrimSpace(q.Get("token"))
	if token == "" {
		parts := strings.Split(strings.Trim(u.Path, "/"), "/")
		if len(parts) >= 2 && parts[0] == "send" {
			token = strings.TrimSpace(parts[1])
		} else if len(parts) == 1 && parts[0] != "" && parts[0] != "send" {
			token = strings.TrimSpace(parts[0])
		}
	}
	if token == "" {
		return fmt.Errorf("pushplus webhook url 缺少用户 Token")
	}

	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	if scheme != "http" {
		scheme = "https"
	}
	if q.Get("tls") == "false" || strings.EqualFold(q.Get("disabletls"), "yes") || q.Get("http") == "true" {
		scheme = "http"
	}

	endpointPath := "/send"
	if strings.HasSuffix(strings.TrimRight(u.Path, "/"), "/send") && u.Path != "" {
		endpointPath = u.Path
	}

	return n.sendPushplusFromQuery(scheme, u.Host, endpointPath, token, q, title, message)
}

func (n *Notifier) sendPushplusFromQuery(scheme, apiHost, endpointPath, token string, q url.Values, title, message string) error {
	method := strings.ToUpper(strings.TrimSpace(q.Get("method")))
	if method != "GET" {
		method = "POST"
	}

	channel := strings.TrimSpace(q.Get("channel"))
	template := strings.TrimSpace(q.Get("template"))
	if template == "" {
		template = "html"
	}
	topic := strings.TrimSpace(q.Get("topic"))
	option := strings.TrimSpace(q.Get("option"))
	if option == "" {
		option = strings.TrimSpace(q.Get("webhook"))
	}
	to := strings.TrimSpace(q.Get("to"))
	callbackURL := strings.TrimSpace(q.Get("callbackUrl"))

	return n.sendPushplusAPI(scheme, apiHost, endpointPath, token, method, channel, template, topic, option, to, callbackURL, title, message)
}

func (n *Notifier) sendPushplusAPI(scheme, apiHost, endpointPath, token, method, channel, template, topic, option, to, callbackURL, title, message string) error {
	if endpointPath == "" {
		endpointPath = "/send"
	}
	if strings.EqualFold(strings.TrimSpace(template), "html") {
		message = renderNotificationHTML(title, message)
	}
	var req *http.Request
	var err error
	if method == "GET" {
		vals := url.Values{}
		vals.Set("token", token)
		if title != "" {
			vals.Set("title", title)
		}
		vals.Set("content", message)
		if template != "" {
			vals.Set("template", template)
		}
		if channel != "" {
			vals.Set("channel", channel)
		}
		if topic != "" {
			vals.Set("topic", topic)
		}
		if option != "" {
			vals.Set("option", option)
		}
		if to != "" {
			vals.Set("to", to)
		}
		if callbackURL != "" {
			vals.Set("callbackUrl", callbackURL)
		}
		endpoint := fmt.Sprintf("%s://%s%s?%s", scheme, apiHost, endpointPath, vals.Encode())
		req, err = http.NewRequest("GET", endpoint, nil)
		if err != nil {
			return fmt.Errorf("pushplus 创建 GET 请求失败: %w", err)
		}
	} else {
		endpoint := fmt.Sprintf("%s://%s%s", scheme, apiHost, endpointPath)
		payload := pushplusPayload{
			Token:       token,
			Title:       title,
			Content:     message,
			Template:    template,
			Channel:     channel,
			Topic:       topic,
			Option:      option,
			To:          to,
			CallbackURL: callbackURL,
		}
		bodyBytes, err := json.Marshal(payload)
		if err != nil {
			return fmt.Errorf("pushplus 序列化 JSON 失败: %w", err)
		}
		req, err = http.NewRequest("POST", endpoint, bytes.NewBuffer(bodyBytes))
		if err != nil {
			return fmt.Errorf("pushplus 创建 POST 请求失败: %w", err)
		}
		req.Header.Set("Content-Type", "application/json; charset=utf-8")
	}

	resp, err := n.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("pushplus 网络请求失败: %w", err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return fmt.Errorf("pushplus 读取响应失败: %w", err)
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("pushplus 响应状态码 %d: %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
	}

	var apiResp pushplusResponse
	if err := json.Unmarshal(respBody, &apiResp); err != nil {
		return fmt.Errorf("pushplus 解析响应失败: %w (响应内容: %s)", err, strings.TrimSpace(string(respBody)))
	}

	if apiResp.Code != 200 {
		errMsg := apiResp.Msg
		if errMsg == "" {
			errMsg = fmt.Sprintf("未知错误代码 %d", apiResp.Code)
		}
		return fmt.Errorf("pushplus 推送失败 (%d): %s", apiResp.Code, errMsg)
	}

	return nil
}

func isPushplusURL(rawHTTPURL string) bool {
	u, err := url.Parse(rawHTTPURL)
	if err != nil {
		return false
	}
	host := strings.ToLower(u.Hostname())
	return host == "pushplus.plus" || strings.HasSuffix(host, ".pushplus.plus")
}

func buildShoutrrrBodyAndParams(targetURL, title, message string) (string, types.Params) {
	params := types.Params{}
	if title != "" {
		params.SetTitle(title)
	}
	formatted := message
	if title != "" {
		formatted = fmt.Sprintf("%s\n\n%s", title, message)
	}

	u, err := url.Parse(targetURL)
	if err != nil {
		return formatted, params
	}
	scheme := strings.ToLower(u.Scheme)
	q := u.Query()

	switch {
	case scheme == "smtp" || scheme == "smtps" || scheme == "mattermost" ||
		scheme == "googlechat" || scheme == "rocketchat" || scheme == "logger":
		return formatted, params
	case scheme == "discord":
		if strings.EqualFold(q.Get("json"), "yes") {
			return formatted, params
		}
		return message, params
	case scheme == "telegram":
		pm := strings.TrimSpace(q.Get("parsemode"))
		if pm != "" && !strings.EqualFold(pm, "none") {
			return formatted, params
		}
		return message, params
	case scheme == "generic":
		// generic:// without template sends params[messagekey] verbatim as raw text and drops TitleKey.
		if strings.TrimSpace(q.Get("template")) == "" {
			return formatted, params
		}
		return message, params
	case strings.HasPrefix(scheme, "generic+"):
		// Shoutrrr treats generic+http(s):// as a custom URL whose query props (e.g. template) are escaped,
		// so generic's internal template remains empty and only params[messagekey] is posted.
		return formatted, params
	default:
		return message, params
	}
}

// parseNamedEmail splits values like "'Argus' <alert@example.com>" or
// "Argus <alert@example.com>" into display name and e-mail address.
func parseNamedEmail(raw string) (name, address string) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", ""
	}
	if lt := strings.LastIndex(s, "<"); lt >= 0 {
		if gtRel := strings.Index(s[lt:], ">"); gtRel > 0 {
			address = strings.TrimSpace(s[lt+1 : lt+gtRel])
			name = strings.TrimSpace(s[:lt])
			name = strings.Trim(name, "'\"")
			return strings.TrimSpace(name), address
		}
	}
	return "", s
}

// normalizeSMTPURL supports legacy URLs where the full named sender
// "'Name' <addr@example.com>" was stored in the from parameter. Shoutrrr reads
// FromAddress from from/fromaddress and the sender display name from fromname.
func normalizeSMTPURL(raw, title string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	q := u.Query()
	key := "from"
	rawFrom := q.Get("from")
	if rawFrom == "" {
		key = "fromaddress"
		rawFrom = q.Get("fromaddress")
	}
	if rawFrom != "" {
		name, address := parseNamedEmail(rawFrom)
		if address != "" {
			q.Set(key, address)
		}
		if q.Get("fromname") == "" && name != "" {
			q.Set("fromname", name)
		}
	}
	if q.Get("subject") == "" && title != "" {
		q.Set("subject", title)
	}
	u.RawQuery = q.Encode()
	return u.String()
}

// SendSingle sends a notification to a single endpoint URL.
func (n *Notifier) SendSingle(rawURL, title, message string) error {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return fmt.Errorf("通知渠道 URL 不能为空")
	}

	// 1. Gotify 原生 HTTP API 投递 (支持新版 gtfya.* 等任意 Token 格式)
	if strings.HasPrefix(trimmed, "gotify://") || strings.HasPrefix(trimmed, "gotifys://") {
		return n.sendGotify(trimmed, title, message)
	}

	// 2. PushPlus (推送加) 原生 REST API 投递 (支持 GET / POST、最新 channel 参数及自定义模板)
	if strings.HasPrefix(trimmed, "pushplus://") {
		return n.sendPushplus(trimmed, title, message)
	}

	// 2b. 通过通用 Webhook (generic+https://... 或 generic://www.pushplus.plus/...) 调用 PushPlus 时，自动补全 title 与 JSON 参数
	if strings.HasPrefix(trimmed, "generic+") {
		innerURL := strings.TrimPrefix(trimmed, "generic+")
		if isPushplusURL(innerURL) {
			return n.sendPushplusWebhook(innerURL, title, message)
		}
	} else if strings.HasPrefix(trimmed, "generic://") && isPushplusURL(trimmed) {
		return n.sendPushplusWebhook("https://"+strings.TrimPrefix(trimmed, "generic://"), title, message)
	}

	// 3. SMTP 邮件处理 (默认使用 Argus HTML 模板发送 multipart/alternative 邮件，显式 usehtml=no 时回退纯文本)
	if strings.HasPrefix(trimmed, "smtp://") || strings.HasPrefix(trimmed, "smtps://") {
		targetURL := normalizeSMTPURL(trimmed, title)
		return n.sendSMTP(targetURL, title, message)
	}
	targetURL := trimmed

	// 4. 通用 Shoutrrr 发送 (显式传递 params.SetTitle 以确保 generic json/bark/ntfy/slack/discord 等携带标题)
	sender, err := shoutrrr.CreateSender(targetURL)
	if err != nil {
		return fmt.Errorf("shoutrrr: %w", err)
	}
	body, params := buildShoutrrrBodyAndParams(targetURL, title, message)
	for _, sendErr := range sender.Send(body, &params) {
		if sendErr != nil {
			return fmt.Errorf("shoutrrr: %w", sendErr)
		}
	}
	return nil
}

// Send broadcasts message to all configured notification providers concurrently.
func (n *Notifier) Send(title, message string) error {
	if panel := strings.TrimSpace(n.cfg.PanelURL); panel != "" {
		message = fmt.Sprintf("监控面板: %s\n\n%s", panel, message)
	}

	var (
		mu      sync.Mutex
		errMsgs []string
		wg      sync.WaitGroup
	)
	addErr := func(err error) {
		mu.Lock()
		errMsgs = append(errMsgs, err.Error())
		mu.Unlock()
	}

	// 1. Built-in: Shoutrrr / Native Gotify / PushPlus
	for _, rawURL := range n.cfg.ShoutrrrURLs {
		trimmed := strings.TrimSpace(rawURL)
		if trimmed == "" {
			continue
		}
		wg.Add(1)
		go func(u string) {
			defer wg.Done()
			if err := n.SendSingle(u, title, message); err != nil {
				log.Printf("[Notifier] Send error (%s): %v", u, err)
				addErr(err)
			}
		}(trimmed)
	}

	// 2. Optional extension: Apprise API
	if n.cfg.Apprise.Enabled && n.cfg.Apprise.APIURL != "" && len(n.cfg.Apprise.URLs) > 0 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			payload := map[string]interface{}{
				"urls":   n.cfg.Apprise.URLs,
				"title":  title,
				"body":   renderNotificationHTML(title, message),
				"format": "html",
				"type":   "warning",
			}
			data, err := json.Marshal(payload)
			if err != nil {
				addErr(fmt.Errorf("apprise json marshal: %w", err))
				return
			}
			resp, err := n.httpClient.Post(n.cfg.Apprise.APIURL, "application/json", bytes.NewBuffer(data))
			if err != nil {
				log.Printf("[Notifier] Apprise API request failed: %v", err)
				addErr(fmt.Errorf("apprise post: %w", err))
				return
			}
			defer resp.Body.Close()
			if resp.StatusCode >= 400 {
				body, _ := io.ReadAll(resp.Body)
				log.Printf("[Notifier] Apprise API error status %d: %s", resp.StatusCode, string(body))
				addErr(fmt.Errorf("apprise status %d", resp.StatusCode))
			}
		}()
	}

	wg.Wait()
	if len(errMsgs) > 0 {
		return fmt.Errorf("%s", strings.Join(errMsgs, "; "))
	}
	return nil
}
