package aliyun

import (
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/wuvikr-go/cert-deploy/conf"
)

// TestWAFApply 上传证书并绑定域名
func TestWAFApply(t *testing.T) {
	m := newMockServer(t, func(action string, r *http.Request) (int, string) {
		switch action {
		case "DescribeCerts":
			return 200, `{"RequestId":"req-1","TotalCount":0,"Certs":[]}`
		case "CreateCerts":
			return 200, `{"RequestId":"req-2","CertIdentifier":"1639000000000000-cn-hangzhou"}`
		case "ModifyDomainCert":
			return 200, `{"RequestId":"req-3"}`
		}
		return 400, `{"Code":"InvalidAction.NotFound","Message":"unsupported action"}`
	})

	p, err := newWAF(testConfig(), conf.Target{
		Type:       conf.TypeWAF,
		InstanceID: "waf_v2_public_cn-test",
		Domain:     "www.example.com",
	}, mockOptions(m.URL))
	if err != nil {
		t.Fatalf("创建 WAF 目标失败: %v", err)
	}

	bundle := newTestBundle(t)
	summary, err := p.Apply(t.Context(), bundle)
	if err != nil {
		t.Fatalf("下发 WAF 证书失败: %v", err)
	}
	if !strings.Contains(summary, "1639000000000000-cn-hangzhou") {
		t.Errorf("执行摘要应包含证书 ID: %s", summary)
	}

	upload := m.find(t, "CreateCerts")
	if got := upload.Query.Get("InstanceId"); got != "waf_v2_public_cn-test" {
		t.Errorf("InstanceId 不正确: %s", got)
	}
	if got := upload.Query.Get("CertName"); got != "www.example.com" {
		t.Errorf("CertName 不正确: %s", got)
	}
	if got := upload.Query.Get("CertContent"); !strings.Contains(got, "BEGIN CERTIFICATE") {
		t.Errorf("CertContent 应包含证书内容: %s", got)
	}
	if got := upload.Query.Get("CertKey"); !strings.Contains(got, "PRIVATE KEY") {
		t.Errorf("CertKey 应包含私钥内容: %s", got)
	}

	bind := m.find(t, "ModifyDomainCert")
	if got := bind.Query.Get("CertId"); got != "1639000000000000-cn-hangzhou" {
		t.Errorf("CertId 不正确: %s", got)
	}
	if got := bind.Query.Get("Domain"); got != "www.example.com" {
		t.Errorf("Domain 不正确: %s", got)
	}
	if got := bind.Query.Get("InstanceId"); got != "waf_v2_public_cn-test" {
		t.Errorf("InstanceId 不正确: %s", got)
	}
}

// TestWAFApplyReuseExistingCertificate 已有同名且到期时间一致的证书应复用
func TestWAFApplyReuseExistingCertificate(t *testing.T) {
	bundle := newTestBundle(t)
	expire := strconv.FormatInt(bundle.NotAfter.UnixMilli(), 10)

	m := newMockServer(t, func(action string, r *http.Request) (int, string) {
		switch action {
		case "DescribeCerts":
			return 200, `{"RequestId":"req-1","TotalCount":1,"Certs":[{"CertIdentifier":"1639000000000000-cn-hangzhou","CertName":"www.example.com","CommonName":"www.example.com","AfterDate":` + expire + `}]}`
		case "CreateCerts":
			return 200, `{"RequestId":"req-2","CertIdentifier":"unexpected"}`
		case "ModifyDomainCert":
			return 200, `{"RequestId":"req-3"}`
		}
		return 400, `{"Code":"InvalidAction.NotFound"}`
	})

	p, err := newWAF(testConfig(), conf.Target{
		Type:       conf.TypeWAF,
		InstanceID: "waf_v2_public_cn-test",
		Domain:     "www.example.com",
	}, mockOptions(m.URL))
	if err != nil {
		t.Fatalf("创建 WAF 目标失败: %v", err)
	}

	summary, err := p.Apply(t.Context(), bundle)
	if err != nil {
		t.Fatalf("下发 WAF 证书失败: %v", err)
	}
	if !strings.Contains(summary, "证书已存在") {
		t.Errorf("应复用已有证书: %s", summary)
	}
	if n := m.count("CreateCerts"); n != 0 {
		t.Errorf("不应重复上传证书,实际调用 %d 次", n)
	}
	if n := m.count("ModifyDomainCert"); n != 1 {
		t.Errorf("应重新绑定域名一次,实际调用 %d 次", n)
	}
}

// TestWAFApplyUploadWhenExpired 同名但已过期的证书应重新上传
func TestWAFApplyUploadWhenExpired(t *testing.T) {
	m := newMockServer(t, func(action string, r *http.Request) (int, string) {
		switch action {
		case "DescribeCerts":
			return 200, `{"RequestId":"req-1","TotalCount":1,"Certs":[{"CertIdentifier":"old-cn-hangzhou","CertName":"www.example.com","AfterDate":1000}]}`
		case "CreateCerts":
			return 200, `{"RequestId":"req-2","CertIdentifier":"new-cn-hangzhou"}`
		case "ModifyDomainCert":
			return 200, `{"RequestId":"req-3"}`
		}
		return 400, `{"Code":"InvalidAction.NotFound"}`
	})

	p, err := newWAF(testConfig(), conf.Target{
		Type:       conf.TypeWAF,
		InstanceID: "waf_v2_public_cn-test",
		Domain:     "www.example.com",
	}, mockOptions(m.URL))
	if err != nil {
		t.Fatalf("创建 WAF 目标失败: %v", err)
	}

	summary, err := p.Apply(t.Context(), newTestBundle(t))
	if err != nil {
		t.Fatalf("下发 WAF 证书失败: %v", err)
	}
	if !strings.Contains(summary, "new-cn-hangzhou") {
		t.Errorf("应使用新上传的证书: %s", summary)
	}
	if n := m.count("CreateCerts"); n != 1 {
		t.Errorf("应上传一次证书,实际调用 %d 次", n)
	}
}

// TestWAFApplyUploadError 上传失败时应返回错误
func TestWAFApplyUploadError(t *testing.T) {
	m := newMockServer(t, func(action string, r *http.Request) (int, string) {
		if action == "DescribeCerts" {
			return 200, `{"RequestId":"req-1","Certs":[]}`
		}
		return 400, `{"Code":"InvalidParameter","Message":"cert content invalid"}`
	})

	p, err := newWAF(testConfig(), conf.Target{
		Type:       conf.TypeWAF,
		InstanceID: "waf_v2_public_cn-test",
		Domain:     "www.example.com",
	}, mockOptions(m.URL))
	if err != nil {
		t.Fatalf("创建 WAF 目标失败: %v", err)
	}

	if _, err := p.Apply(t.Context(), newTestBundle(t)); err == nil {
		t.Fatal("上传失败时应返回错误")
	}
}

// TestWAFVerify 回查确认已绑定上新证书
func TestWAFVerify(t *testing.T) {
	bundle := newTestBundle(t)
	expire := strconv.FormatInt(bundle.NotAfter.UnixMilli(), 10)

	m := newMockServer(t, func(action string, r *http.Request) (int, string) {
		if action == "DescribeCerts" {
			return 200, `{"RequestId":"req-1","Certs":[{"CertIdentifier":"1639-cn-hangzhou","CertName":"www.example.com","AfterDate":` + expire + `}]}`
		}
		return 400, `{"Code":"InvalidAction.NotFound"}`
	})

	p, err := newWAF(testConfig(), conf.Target{
		Type:       conf.TypeWAF,
		InstanceID: "waf_v2_public_cn-test",
		Domain:     "www.example.com",
	}, mockOptions(m.URL))
	if err != nil {
		t.Fatalf("创建 WAF 目标失败: %v", err)
	}

	summary, err := p.Verify(t.Context(), bundle)
	if err != nil {
		t.Fatalf("回查失败: %v", err)
	}
	if !strings.Contains(summary, "1639-cn-hangzhou") {
		t.Errorf("回查结果应包含证书 ID: %s", summary)
	}
}

// TestWAFVerifyMismatch 实例里没有新证书时应返回错误
func TestWAFVerifyMismatch(t *testing.T) {
	m := newMockServer(t, func(action string, r *http.Request) (int, string) {
		if action == "DescribeCerts" {
			return 200, `{"RequestId":"req-1","Certs":[{"CertIdentifier":"old-cn-hangzhou","CertName":"old","AfterDate":1000}]}`
		}
		return 400, `{"Code":"InvalidAction.NotFound"}`
	})

	p, err := newWAF(testConfig(), conf.Target{
		Type:       conf.TypeWAF,
		InstanceID: "waf_v2_public_cn-test",
		Domain:     "www.example.com",
	}, mockOptions(m.URL))
	if err != nil {
		t.Fatalf("创建 WAF 目标失败: %v", err)
	}

	if _, err := p.Verify(t.Context(), newTestBundle(t)); err == nil {
		t.Fatal("没有新证书时应返回错误")
	}
}
