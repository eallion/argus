package dns_provider

// SignAliyunPOP exposes the Alibaba Cloud POP signature helper for renewal detectors.
func SignAliyunPOP(method string, params map[string]string, secret string) string {
	return aliyunSignPOP(method, params, secret)
}

// SignTencentV3 exposes the Tencent Cloud TC3 signature helper for renewal detectors.
func SignTencentV3(secretId, secretKey, service, host, action, version, date string, timestamp int64, payload []byte) (string, error) {
	return tencentSignV3(secretId, secretKey, service, host, action, version, date, timestamp, payload)
}

// NewNonce generates a random nonce for API requests.
func NewNonce() string { return generateNonce() }
