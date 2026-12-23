package aliyun

import (
	"net/http"
	"strings"
	"testing"

	"github.com/wuvikr-go/cert-deploy/conf"
)

// TestCDNApply 校验证书下发与参数传递
func TestCDNApply(t *testing.T) {
	m := newMockServer(t, func(action string, r *http.Request) (int, string) {
		switch action {
		case "DescribeCdnSSLCertificateList":
			return 200, `{"RequestId":"req-1","CertificateListModel":{"Count":1,"CertList":{"Cert":[{"CertId":1001,"CertName":"old-cert","Fingerprint":"AA:BB:CC"}]}}}`
		case "SetCdnDomainSSLCertificate":
			return 200, `{"RequestId":"req-2"}`
		}
		return 400, `{"Code":"InvalidAction.NotFound","Message":"unsupported action"}`
	})

	p, err := newCDN(testConfig(), conf.Target{
		Type:   conf.TypeCDN,
		Domain: "www.example.com",
	}, mockOptions(m.URL))
	if err != nil {
		t.Fatalf("创建 CDN 目标失败: %v", err)
	}

	bundle := newTestBundle(t)
	summary, err := p.Apply(t.Context(), bundle)
	if err != nil {
		t.Fatalf("下发 CDN 证书失败: %v", err)
	}
	if !strings.Contains(summary, "www.example.com") {
		t.Errorf("执行摘要不符合预期: %s", summary)
	}

	req := m.find(t, "SetCdnDomainSSLCertificate")
	if got := req.Query.Get("DomainName"); got != "www.example.com" {
		t.Errorf("DomainName 不正确: %s", got)
	}
	if got := req.Query.Get("CertType"); got != "upload" {
		t.Errorf("CertType 不正确: %s", got)
	}
	if got := req.Query.Get("SSLProtocol"); got != "on" {
		t.Errorf("SSLProtocol 不正确: %s", got)
	}
	if got := req.Query.Get("CertName"); got != "www.example.com" {
		t.Errorf("CertName 不正确: %s", got)
	}
	if got := req.Query.Get("SSLPub"); !strings.Contains(got, "BEGIN CERTIFICATE") {
		t.Errorf("SSLPub 应包含证书内容: %s", got)
	}
	if got := req.Query.Get("SSLPri"); !strings.Contains(got, "PRIVATE KEY") {
		t.Errorf("SSLPri 应包含私钥内容: %s", got)
	}
}

// TestCDNApplySkipWhenUnchanged 云端指纹一致时不应重复下发
func TestCDNApplySkipWhenUnchanged(t *testing.T) {
	bundle := newTestBundle(t)

	m := newMockServer(t, func(action string, r *http.Request) (int, string) {
		switch action {
		case "DescribeCdnSSLCertificateList":
			fp := strings.ReplaceAll(strings.ToUpper(bundle.SHA1), "", "")
			return 200, `{"RequestId":"req-1","CertificateListModel":{"Count":1,"CertList":{"Cert":[{"CertId":1001,"CertName":"www.example.com","Fingerprint":"` + fp + `"}]}}}`
		case "SetCdnDomainSSLCertificate":
			return 200, `{"RequestId":"req-2"}`
		}
		return 400, `{"Code":"InvalidAction.NotFound"}`
	})

	p, err := newCDN(testConfig(), conf.Target{
		Type:   conf.TypeCDN,
		Domain: "www.example.com",
	}, mockOptions(m.URL))
	if err != nil {
		t.Fatalf("创建 CDN 目标失败: %v", err)
	}

	summary, err := p.Apply(t.Context(), bundle)
	if err != nil {
		t.Fatalf("下发 CDN 证书失败: %v", err)
	}
	if !strings.Contains(summary, "跳过") {
		t.Errorf("指纹一致时应跳过下发: %s", summary)
	}
	if n := m.count("SetCdnDomainSSLCertificate"); n != 0 {
		t.Errorf("指纹一致时不应调用下发接口,实际调用 %d 次", n)
	}
}

// TestCDNApplyWithCertId 指定 cdn_cert_id 时走引用已有证书的分支
func TestCDNApplyWithCertId(t *testing.T) {
	m := newMockServer(t, func(action string, r *http.Request) (int, string) {
		if action == "SetCdnDomainSSLCertificate" {
			return 200, `{"RequestId":"req-1"}`
		}
		return 400, `{"Code":"InvalidAction.NotFound"}`
	})

	p, err := newCDN(testConfig(), conf.Target{
		Type:      conf.TypeCDN,
		Domain:    "www.example.com",
		CDNCertID: 8089870,
	}, mockOptions(m.URL))
	if err != nil {
		t.Fatalf("创建 CDN 目标失败: %v", err)
	}

	summary, err := p.Apply(t.Context(), newTestBundle(t))
	if err != nil {
		t.Fatalf("下发 CDN 证书失败: %v", err)
	}
	if !strings.Contains(summary, "8089870") {
		t.Errorf("执行摘要应包含 CertId: %s", summary)
	}

	req := m.find(t, "SetCdnDomainSSLCertificate")
	if got := req.Query.Get("CertId"); got != "8089870" {
		t.Errorf("CertId 不正确: %s", got)
	}
	if got := req.Query.Get("SSLPub"); got != "" {
		t.Errorf("引用已有证书时不应上传证书内容: %s", got)
	}
}

// TestCDNApplyError 接口报错时应返回错误
func TestCDNApplyError(t *testing.T) {
	m := newMockServer(t, func(action string, r *http.Request) (int, string) {
		return 400, `{"Code":"InvalidDomain.NotFound","Message":"domain not found"}`
	})

	p, err := newCDN(testConfig(), conf.Target{
		Type:   conf.TypeCDN,
		Domain: "not-exist.example.com",
	}, mockOptions(m.URL))
	if err != nil {
		t.Fatalf("创建 CDN 目标失败: %v", err)
	}

	if _, err := p.Apply(t.Context(), newTestBundle(t)); err == nil {
		t.Fatal("接口报错时应返回错误")
	}
}

// TestCDNVerify 回查确认证书已生效
func TestCDNVerify(t *testing.T) {
	bundle := newTestBundle(t)
	fingerprint := strings.ToUpper(bundle.SHA1)

	m := newMockServer(t, func(action string, r *http.Request) (int, string) {
		if action == "DescribeCdnSSLCertificateList" {
			return 200, `{"RequestId":"req-1","CertificateListModel":{"CertList":{"Cert":[{"CertId":1001,"CertName":"www.example.com","Fingerprint":"` + fingerprint + `"}]}}}`
		}
		return 400, `{"Code":"InvalidAction.NotFound"}`
	})

	p, err := newCDN(testConfig(), conf.Target{Type: conf.TypeCDN, Domain: "www.example.com"}, mockOptions(m.URL))
	if err != nil {
		t.Fatalf("创建 CDN 目标失败: %v", err)
	}

	summary, err := p.Verify(t.Context(), bundle)
	if err != nil {
		t.Fatalf("回查失败: %v", err)
	}
	if !strings.Contains(summary, fingerprint) {
		t.Errorf("回查结果应包含指纹: %s", summary)
	}
}

// TestCDNVerifyMismatch 云端指纹仍是旧证书时应返回错误
func TestCDNVerifyMismatch(t *testing.T) {
	m := newMockServer(t, func(action string, r *http.Request) (int, string) {
		if action == "DescribeCdnSSLCertificateList" {
			return 200, `{"RequestId":"req-1","CertificateListModel":{"CertList":{"Cert":[{"CertId":1001,"CertName":"old","Fingerprint":"AA:BB"}]}}}`
		}
		return 400, `{"Code":"InvalidAction.NotFound"}`
	})

	p, err := newCDN(testConfig(), conf.Target{Type: conf.TypeCDN, Domain: "www.example.com"}, mockOptions(m.URL))
	if err != nil {
		t.Fatalf("创建 CDN 目标失败: %v", err)
	}

	if _, err := p.Verify(t.Context(), newTestBundle(t)); err == nil {
		t.Fatal("指纹不一致时应返回错误")
	}
}
