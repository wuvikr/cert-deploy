package aliyun

import (
	"net/http"
	"strings"
	"testing"

	"github.com/wuvikr-go/cert-deploy/conf"
)

// ossActionResolver OSS 走的是自有签名,按请求参数区分接口
func ossActionResolver(r *http.Request, _ []byte) string {
	query := r.URL.Query()
	if !query.Has("cname") {
		if r.Method == http.MethodGet {
			return "ListBuckets"
		}
		return ""
	}
	if query.Get("comp") == "add" {
		return "PutBucketCname"
	}
	return "ListBucketCname"
}

// ossCnameXML 构造 ListBucketCname 的响应
func ossCnameXML(domain, fingerprint string) string {
	return `<?xml version="1.0" encoding="UTF-8"?>
<ListCnameResult>
  <Bucket>my-bucket</Bucket>
  <Owner>owner</Owner>
  <Cname>
    <Domain>` + domain + `</Domain>
    <LastModified>2026-01-01T00:00:00.000Z</LastModified>
    <Status>Enabled</Status>
    <Certificate>
      <Type>CAS</Type>
      <CertId>4930000000000000-cn-hangzhou</CertId>
      <Status>Enabled</Status>
      <CreationDate>2026-01-01T00:00:00.000Z</CreationDate>
      <Fingerprint>` + fingerprint + `</Fingerprint>
      <ValidStartDate>2026-01-01T00:00:00.000Z</ValidStartDate>
      <ValidEndDate>2027-01-01T00:00:00.000Z</ValidEndDate>
    </Certificate>
  </Cname>
</ListCnameResult>`
}

// TestOSSApply 写入域名证书并强制 HTTPS
func TestOSSApply(t *testing.T) {
	m := newMockServerWithResolver(t, ossActionResolver, func(action string, r *http.Request) (int, string) {
		switch action {
		case "ListBucketCname":
			return 200, ossCnameXML("static.example.com", "AA:BB:CC")
		case "PutBucketCname":
			return 200, ""
		}
		return 400, "<Error><Code>InvalidRequest</Code></Error>"
	})

	p, err := newOSS(testConfig(), conf.Target{
		Type:   conf.TypeOSS,
		Bucket: "my-bucket",
		Domain: "static.example.com",
	}, mockOptions(m.URL))
	if err != nil {
		t.Fatalf("创建 OSS 目标失败: %v", err)
	}

	bundle := newTestBundle(t)
	summary, err := p.Apply(t.Context(), bundle)
	if err != nil {
		t.Fatalf("下发 OSS 证书失败: %v", err)
	}
	if !strings.Contains(summary, "static.example.com") {
		t.Errorf("执行摘要不符合预期: %s", summary)
	}

	req := m.find(t, "PutBucketCname")
	if !strings.Contains(req.Body, "BucketCnameConfiguration") {
		t.Errorf("请求体应为 BucketCnameConfiguration: %s", req.Body)
	}
	if !strings.Contains(req.Body, "<Domain>static.example.com</Domain>") {
		t.Errorf("请求体应包含域名: %s", req.Body)
	}
	if !strings.Contains(req.Body, "BEGIN CERTIFICATE") {
		t.Errorf("请求体应包含证书内容: %s", req.Body)
	}
	if !strings.Contains(req.Body, "PRIVATE KEY") {
		t.Errorf("请求体应包含私钥内容: %s", req.Body)
	}
	if !strings.Contains(req.Body, "<Force>true</Force>") {
		t.Errorf("请求体应强制 HTTPS: %s", req.Body)
	}
}

// TestOSSApplySkipWhenUnchanged 云端指纹一致时不应重复写入
func TestOSSApplySkipWhenUnchanged(t *testing.T) {
	bundle := newTestBundle(t)
	fingerprint := strings.ToUpper(bundle.SHA1)

	m := newMockServerWithResolver(t, ossActionResolver, func(action string, r *http.Request) (int, string) {
		switch action {
		case "ListBucketCname":
			return 200, ossCnameXML("static.example.com", fingerprint)
		case "PutBucketCname":
			return 200, ""
		}
		return 400, "<Error><Code>InvalidRequest</Code></Error>"
	})

	p, err := newOSS(testConfig(), conf.Target{
		Type:   conf.TypeOSS,
		Bucket: "my-bucket",
		Domain: "static.example.com",
	}, mockOptions(m.URL))
	if err != nil {
		t.Fatalf("创建 OSS 目标失败: %v", err)
	}

	summary, err := p.Apply(t.Context(), bundle)
	if err != nil {
		t.Fatalf("下发 OSS 证书失败: %v", err)
	}
	if !strings.Contains(summary, "跳过") {
		t.Errorf("指纹一致时应跳过下发: %s", summary)
	}
	if n := m.count("PutBucketCname"); n != 0 {
		t.Errorf("指纹一致时不应写入证书,实际调用 %d 次", n)
	}
}

// TestOSSApplyError 接口报错时应返回错误
func TestOSSApplyError(t *testing.T) {
	m := newMockServerWithResolver(t, ossActionResolver, func(action string, r *http.Request) (int, string) {
		if action == "ListBucketCname" {
			return 200, ossCnameXML("static.example.com", "AA:BB:CC")
		}
		return 403, `<?xml version="1.0" encoding="UTF-8"?><Error><Code>SignatureDoesNotMatch</Code><Message>bad signature</Message></Error>`
	})

	p, err := newOSS(testConfig(), conf.Target{
		Type:   conf.TypeOSS,
		Bucket: "my-bucket",
		Domain: "static.example.com",
	}, mockOptions(m.URL))
	if err != nil {
		t.Fatalf("创建 OSS 目标失败: %v", err)
	}

	if _, err := p.Apply(t.Context(), newTestBundle(t)); err == nil {
		t.Fatal("接口报错时应返回错误")
	}
}

// TestOSSClientEndpoint 未指定 endpoint 时按地域推导
func TestOSSClientEndpoint(t *testing.T) {
	client, err := newOSSClient(Options{
		Region:          "cn-shanghai",
		AccessKeyID:     "id",
		AccessKeySecret: "secret",
	})
	if err != nil {
		t.Fatalf("创建 OSS 客户端失败: %v", err)
	}

	if client.Config.Endpoint != "https://oss-cn-shanghai.aliyuncs.com" {
		t.Errorf("endpoint 推导错误: %s", client.Config.Endpoint)
	}
}

// TestOSSVerify 回查确认证书已生效
func TestOSSVerify(t *testing.T) {
	bundle := newTestBundle(t)
	fingerprint := strings.ToUpper(bundle.SHA1)

	m := newMockServerWithResolver(t, ossActionResolver, func(action string, r *http.Request) (int, string) {
		if action == "ListBucketCname" {
			return 200, ossCnameXML("static.example.com", fingerprint)
		}
		return 400, "<Error><Code>AccessDenied</Code></Error>"
	})

	p, err := newOSS(testConfig(), conf.Target{
		Type:   conf.TypeOSS,
		Bucket: "my-bucket",
		Domain: "static.example.com",
	}, mockOptions(m.URL))
	if err != nil {
		t.Fatalf("创建 OSS 目标失败: %v", err)
	}

	summary, err := p.Verify(t.Context(), bundle)
	if err != nil {
		t.Fatalf("回查失败: %v", err)
	}
	if !strings.Contains(summary, fingerprint) {
		t.Errorf("回查结果应包含指纹: %s", summary)
	}
}

// TestOSSVerifyMismatch 云端指纹仍是旧证书时应返回错误
func TestOSSVerifyMismatch(t *testing.T) {
	m := newMockServerWithResolver(t, ossActionResolver, func(action string, r *http.Request) (int, string) {
		if action == "ListBucketCname" {
			return 200, ossCnameXML("static.example.com", "AA:BB")
		}
		return 400, "<Error><Code>AccessDenied</Code></Error>"
	})

	p, err := newOSS(testConfig(), conf.Target{
		Type:   conf.TypeOSS,
		Bucket: "my-bucket",
		Domain: "static.example.com",
	}, mockOptions(m.URL))
	if err != nil {
		t.Fatalf("创建 OSS 目标失败: %v", err)
	}

	if _, err := p.Verify(t.Context(), newTestBundle(t)); err == nil {
		t.Fatal("指纹不一致时应返回错误")
	}
}

// TestOSSClientProxyFromEnv 环境变量里的代理应被显式传给 SDK
func TestOSSClientProxyFromEnv(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:7890")
	t.Setenv("NO_PROXY", "")

	client, err := newOSSClient(Options{
		Region:          "cn-shanghai",
		AccessKeyID:     "id",
		AccessKeySecret: "secret",
	})
	if err != nil {
		t.Fatalf("创建 OSS 客户端失败: %v", err)
	}
	if !client.Config.IsUseProxy {
		t.Fatal("应启用代理")
	}
	if client.Config.ProxyHost != "http://127.0.0.1:7890" {
		t.Errorf("代理地址不正确: %s", client.Config.ProxyHost)
	}
}

// TestOSSClientNoProxy NO_PROXY 命中的主机不走代理
func TestOSSClientNoProxy(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:7890")
	t.Setenv("NO_PROXY", "oss-cn-shanghai.aliyuncs.com")

	client, err := newOSSClient(Options{
		Region:          "cn-shanghai",
		AccessKeyID:     "id",
		AccessKeySecret: "secret",
	})
	if err != nil {
		t.Fatalf("创建 OSS 客户端失败: %v", err)
	}
	if client.Config.IsUseProxy {
		t.Errorf("命中 NO_PROXY 时不应启用代理: %s", client.Config.ProxyHost)
	}
}

// TestProxyFor 代理选择规则
func TestProxyFor(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://http-proxy:1")
	t.Setenv("HTTPS_PROXY", "http://https-proxy:2")
	t.Setenv("ALL_PROXY", "socks5://all-proxy:3")
	t.Setenv("NO_PROXY", "internal.example.com")

	if got := proxyFor("http", "oss-cn-shanghai.aliyuncs.com"); got != "http://http-proxy:1" {
		t.Errorf("HTTP 应使用 HTTP_PROXY: %s", got)
	}
	if got := proxyFor("https", "oss-cn-shanghai.aliyuncs.com"); got != "http://https-proxy:2" {
		t.Errorf("HTTPS 应优先使用 HTTPS_PROXY: %s", got)
	}
	if got := proxyFor("http", "internal.example.com"); got != "" {
		t.Errorf("命中 NO_PROXY 时不应返回代理: %s", got)
	}
}

// TestProxyForHTTPSFallsBackToHTTPProxy 只设了 HTTP_PROXY 时 HTTPS 也应走它
func TestProxyForHTTPSFallsBackToHTTPProxy(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://http-proxy:1")
	t.Setenv("HTTPS_PROXY", "")
	t.Setenv("ALL_PROXY", "")
	t.Setenv("NO_PROXY", "")

	if got := proxyFor("https", "oss-eu-west-1.aliyuncs.com"); got != "http://http-proxy:1" {
		t.Errorf("HTTPS 应回退到 HTTP_PROXY: %s", got)
	}
}

// TestProxyForFallsBackToAllProxy 没有对应协议的环境变量时用 ALL_PROXY
func TestProxyForFallsBackToAllProxy(t *testing.T) {
	t.Setenv("HTTP_PROXY", "")
	t.Setenv("HTTPS_PROXY", "")
	t.Setenv("ALL_PROXY", "socks5://all-proxy:3")
	t.Setenv("NO_PROXY", "")

	if got := proxyFor("https", "oss-eu-west-1.aliyuncs.com"); got != "socks5://all-proxy:3" {
		t.Errorf("应回退到 ALL_PROXY: %s", got)
	}
}
