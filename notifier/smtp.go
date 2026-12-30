package notifier

import (
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net"
	"net/smtp"
	"net/textproto"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

type smtpOptions struct {
	Host        string
	Port        int
	Username    string
	Password    string
	FromAddress string
	FromName    string
	ToAddresses []string
	Subject     string
	Auth        string
	Encryption  string
	UseStartTLS bool
	UseHTML     bool
	ClientHost  string
	Timeout     time.Duration
}

func firstQueryValue(q url.Values, keys ...string) string {
	for _, key := range keys {
		if v := strings.TrimSpace(q.Get(key)); v != "" {
			return v
		}
	}
	return ""
}

func parseURLBool(v string, fallback bool) bool {
	s := strings.TrimSpace(strings.ToLower(v))
	if s == "" {
		return fallback
	}
	switch s {
	case "0", "false", "no", "off", "disable", "disabled":
		return false
	default:
		return true
	}
}

func splitAddressList(raw string) []string {
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		addr := strings.TrimSpace(part)
		if addr == "" {
			continue
		}
		// Preserve '+' in tagged addresses that may have been decoded from '+'.
		addr = strings.ReplaceAll(addr, " ", "+")
		out = append(out, addr)
	}
	return out
}

func parseSMTPOptions(rawURL, title string) (*smtpOptions, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return nil, fmt.Errorf("smtp url 解析失败: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "smtp" && scheme != "smtps" {
		return nil, fmt.Errorf("不支持的 SMTP URL 协议: %s", u.Scheme)
	}
	q := u.Query()

	host := u.Hostname()
	if host == "" {
		return nil, errors.New("smtp url 缺少服务器地址")
	}

	port := 25
	if scheme == "smtps" {
		port = 465
	}
	if portStr := u.Port(); portStr != "" {
		p, err := strconv.Atoi(portStr)
		if err != nil || p <= 0 || p > 65535 {
			return nil, fmt.Errorf("smtp url 端口无效: %s", portStr)
		}
		port = p
	}

	password, _ := u.User.Password()
	rawFrom := firstQueryValue(q, "from", "fromaddress", "fromAddress")
	rawFromName := firstQueryValue(q, "fromname", "fromName")
	if name, addr := parseNamedEmail(rawFrom); addr != "" {
		rawFrom = addr
		if rawFromName == "" {
			rawFromName = name
		}
	}
	rawFrom = strings.TrimSpace(strings.ReplaceAll(rawFrom, " ", "+"))
	rawTo := firstQueryValue(q, "to", "toaddresses", "toAddresses")
	toAddresses := splitAddressList(rawTo)

	subject := firstQueryValue(q, "subject", "title")
	if subject == "" {
		subject = strings.TrimSpace(title)
	}
	if subject == "" {
		subject = "Argus Notification"
	}

	authMode := strings.ToLower(firstQueryValue(q, "auth"))
	if authMode == "" || authMode == "unknown" {
		if u.User != nil && u.User.Username() != "" {
			authMode = "plain"
		} else {
			authMode = "none"
		}
	}

	encryption := strings.ToLower(firstQueryValue(q, "encryption"))
	if encryption == "" {
		if scheme == "smtps" {
			encryption = "implicittls"
		} else {
			encryption = "auto"
		}
	}

	useStartTLS := parseURLBool(firstQueryValue(q, "usestarttls", "starttls"), true)
	useHTML := parseURLBool(firstQueryValue(q, "usehtml"), true)
	if encryption == "explicittls" {
		useStartTLS = true
	}

	clientHost := firstQueryValue(q, "clienthost")
	if clientHost == "" {
		clientHost = "localhost"
	} else if strings.EqualFold(clientHost, "auto") {
		if name, err := os.Hostname(); err == nil && name != "" {
			clientHost = name
		}
	}

	timeout := 20 * time.Second
	if timeoutStr := firstQueryValue(q, "timeout"); timeoutStr != "" {
		if secs, err := strconv.Atoi(timeoutStr); err == nil && secs > 0 {
			timeout = time.Duration(secs) * time.Second
		}
	}

	opts := &smtpOptions{
		Host:        host,
		Port:        port,
		Username:    u.User.Username(),
		Password:    password,
		FromAddress: rawFrom,
		FromName:    rawFromName,
		ToAddresses: toAddresses,
		Subject:     subject,
		Auth:        authMode,
		Encryption:  encryption,
		UseStartTLS: useStartTLS,
		UseHTML:     useHTML,
		ClientHost:  clientHost,
		Timeout:     timeout,
	}
	if opts.FromAddress == "" {
		return nil, errors.New("smtp url 缺少发件人邮箱 (from)")
	}
	if len(opts.ToAddresses) == 0 {
		return nil, errors.New("smtp url 缺少收件人邮箱 (to)")
	}
	return opts, nil
}

func encodeMIMEHeader(value string) string {
	if value == "" {
		return ""
	}
	return mime.QEncoding.Encode("utf-8", value)
}

func toCRLF(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	return strings.ReplaceAll(s, "\n", "\r\n")
}

func encodeBase64Lines(s string) string {
	encoded := base64.StdEncoding.EncodeToString([]byte(s))
	var b strings.Builder
	for len(encoded) > 76 {
		b.WriteString(encoded[:76])
		b.WriteString("\r\n")
		encoded = encoded[76:]
	}
	b.WriteString(encoded)
	return b.String()
}

// buildSMTPMessage constructs an RFC 5322 multipart/alternative message with a
// readable text/plain fallback and the Argus HTML template. When htmlBody is
// empty it builds a single-part text/plain message.
func buildSMTPMessage(opts *smtpOptions, plainText, htmlBody string) ([]byte, error) {
	var b bytes.Buffer

	fromHeader := opts.FromAddress
	if opts.FromName != "" {
		fromHeader = fmt.Sprintf("%s <%s>", encodeMIMEHeader(opts.FromName), opts.FromAddress)
	}
	writeHeader := func(key, value string) {
		fmt.Fprintf(&b, "%s: %s\r\n", key, value)
	}
	writeHeader("From", fromHeader)
	writeHeader("To", strings.Join(opts.ToAddresses, ", "))
	writeHeader("Subject", encodeMIMEHeader(opts.Subject))
	writeHeader("Date", time.Now().Format(time.RFC1123Z))
	writeHeader("Message-ID", fmt.Sprintf("<%d.argus@%s>", time.Now().UnixNano(), opts.Host))
	writeHeader("MIME-Version", "1.0")

	if strings.TrimSpace(htmlBody) == "" {
		writeHeader("Content-Type", `text/plain; charset="UTF-8"`)
		writeHeader("Content-Transfer-Encoding", "base64")
		b.WriteString("\r\n")
		b.WriteString(encodeBase64Lines(toCRLF(plainText)))
		b.WriteString("\r\n")
		return b.Bytes(), nil
	}

	var body bytes.Buffer
	mw := multipart.NewWriter(&body)

	plainHeader := textproto.MIMEHeader{}
	plainHeader.Set("Content-Type", `text/plain; charset="UTF-8"`)
	plainHeader.Set("Content-Transfer-Encoding", "base64")
	plainPart, err := mw.CreatePart(plainHeader)
	if err != nil {
		return nil, fmt.Errorf("创建纯文本邮件部分失败: %w", err)
	}
	if _, err := io.WriteString(plainPart, encodeBase64Lines(toCRLF(plainText))); err != nil {
		return nil, err
	}

	htmlHeader := textproto.MIMEHeader{}
	htmlHeader.Set("Content-Type", `text/html; charset="UTF-8"`)
	htmlHeader.Set("Content-Transfer-Encoding", "base64")
	htmlPart, err := mw.CreatePart(htmlHeader)
	if err != nil {
		return nil, fmt.Errorf("创建 HTML 邮件部分失败: %w", err)
	}
	if _, err := io.WriteString(htmlPart, encodeBase64Lines(toCRLF(htmlBody))); err != nil {
		return nil, err
	}

	if err := mw.Close(); err != nil {
		return nil, fmt.Errorf("关闭 multipart 邮件失败: %w", err)
	}

	writeHeader("Content-Type", fmt.Sprintf(`multipart/alternative; boundary="%s"`, mw.Boundary()))
	b.WriteString("\r\n")
	b.Write(body.Bytes())
	return b.Bytes(), nil
}

type xoauth2Auth struct {
	username string
	token    string
}

func (a *xoauth2Auth) Start(server *smtp.ServerInfo) (string, []byte, error) {
	payload := fmt.Sprintf("user=%s\x01auth=Bearer %s\x01\x01", a.username, a.token)
	return "XOAUTH2", []byte(payload), nil
}

func (a *xoauth2Auth) Next(fromServer []byte, more bool) ([]byte, error) {
	if more {
		return []byte(""), nil
	}
	return nil, nil
}

func smtpAuthFor(opts *smtpOptions) (smtp.Auth, error) {
	switch opts.Auth {
	case "none":
		return nil, nil
	case "plain", "":
		if opts.Username == "" {
			return nil, nil
		}
		return smtp.PlainAuth("", opts.Username, opts.Password, opts.Host), nil
	case "crammd5":
		return smtp.CRAMMD5Auth(opts.Username, opts.Password), nil
	case "oauth2":
		return &xoauth2Auth{username: opts.Username, token: opts.Password}, nil
	default:
		return nil, fmt.Errorf("不支持的 SMTP 认证方式: %s", opts.Auth)
	}
}

func useImplicitTLS(opts *smtpOptions) bool {
	switch opts.Encryption {
	case "implicittls":
		return true
	case "auto":
		return opts.Port == 465
	default:
		return false
	}
}

// sendSMTP sends an e-mail directly over SMTP so the text/plain fallback and
// HTML template can be carried as separate multipart/alternative parts.
func (n *Notifier) sendSMTP(rawURL, title, message string) error {
	opts, err := parseSMTPOptions(rawURL, title)
	if err != nil {
		return err
	}

	plainText := message
	if strings.TrimSpace(title) != "" {
		plainText = fmt.Sprintf("%s\n\n%s", title, message)
	}
	htmlBody := ""
	if opts.UseHTML {
		htmlBody = renderNotificationHTML(title, message)
	}
	msg, err := buildSMTPMessage(opts, plainText, htmlBody)
	if err != nil {
		return fmt.Errorf("构建 SMTP 邮件失败: %w", err)
	}

	addr := net.JoinHostPort(opts.Host, strconv.Itoa(opts.Port))
	dialer := &net.Dialer{Timeout: opts.Timeout}
	var conn net.Conn
	if useImplicitTLS(opts) {
		conn, err = tls.DialWithDialer(dialer, "tcp", addr, &tls.Config{ServerName: opts.Host})
	} else {
		conn, err = dialer.Dial("tcp", addr)
	}
	if err != nil {
		return fmt.Errorf("连接 SMTP 服务器失败 (%s): %w", addr, err)
	}
	defer conn.Close()

	client, err := smtp.NewClient(conn, opts.Host)
	if err != nil {
		return fmt.Errorf("创建 SMTP 客户端失败: %w", err)
	}
	defer client.Close()

	if err := client.Hello(opts.ClientHost); err != nil {
		return fmt.Errorf("SMTP 握手失败: %w", err)
	}

	if !useImplicitTLS(opts) && opts.UseStartTLS {
		if supported, _ := client.Extension("StartTLS"); supported {
			if err := client.StartTLS(&tls.Config{ServerName: opts.Host}); err != nil {
				return fmt.Errorf("SMTP STARTTLS 失败: %w", err)
			}
		} else if opts.Encryption == "explicittls" {
			return errors.New("SMTP 服务器不支持 STARTTLS")
		}
	}

	auth, err := smtpAuthFor(opts)
	if err != nil {
		return err
	}
	if auth != nil {
		if err := client.Auth(auth); err != nil {
			return fmt.Errorf("SMTP 认证失败: %w", err)
		}
	}

	if err := client.Mail(opts.FromAddress); err != nil {
		return fmt.Errorf("SMTP 设置发件人失败: %w", err)
	}
	for _, to := range opts.ToAddresses {
		if err := client.Rcpt(to); err != nil {
			return fmt.Errorf("SMTP 设置收件人失败 (%s): %w", to, err)
		}
	}

	wc, err := client.Data()
	if err != nil {
		return fmt.Errorf("SMTP 打开数据流失败: %w", err)
	}
	if _, err := wc.Write(msg); err != nil {
		_ = wc.Close()
		return fmt.Errorf("SMTP 写入邮件内容失败: %w", err)
	}
	if err := wc.Close(); err != nil {
		return fmt.Errorf("SMTP 提交邮件失败: %w", err)
	}
	return nil
}
