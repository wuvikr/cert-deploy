package aliyun

import (
	"net/http"
	"strings"
	"testing"

	"github.com/wuvikr-go/cert-deploy/conf"
)

// TestNLBApplyWithCertID 配置了 cert_id 时直接绑定该证书
func TestNLBApplyWithCertID(t *testing.T) {
	m := newMockServer(t, func(action string, r *http.Request) (int, string) {
		switch action {
		case "UpdateListenerAttribute":
			return 200, `{"RequestId":"req-1"}`
		}
		return 400, `{"Code":"InvalidAction.NotFound","Message":"unsupported action"}`
	})

	p, err := newNLB(testConfig(), conf.Target{
		Type:       conf.TypeNLB,
		ListenerID: "lbl-test",
		CertID:     "1231570000",
	}, mockOptions(m.URL))
	if err != nil {
		t.Fatalf("创建 NLB 目标失败: %v", err)
	}

	summary, err := p.Apply(t.Context(), newTestBundle(t))
	if err != nil {
		t.Fatalf("下发 NLB 证书失败: %v", err)
	}
	if !strings.Contains(summary, "1231570000") {
		t.Errorf("执行摘要应包含证书 ID: %s", summary)
	}

	req := m.find(t, "UpdateListenerAttribute")
	if got := req.Query.Get("ListenerId"); got != "lbl-test" {
		t.Errorf("ListenerId 不正确: %s", got)
	}
	if got := queryValue(req.Query, "CertificateIds"); got != "1231570000" {
		t.Errorf("绑定的证书 ID 不正确: %s (参数: %v)", got, req.Query)
	}
	if n := m.count("UploadUserCertificate"); n != 0 {
		t.Errorf("指定 cert_id 时不应上传证书,实际调用 %d 次", n)
	}
}

// TestNLBApplyUploadToCertCenter 未指定 cert_id 时先上传到证书中心再绑定
func TestNLBApplyUploadToCertCenter(t *testing.T) {
	m := newMockServer(t, func(action string, r *http.Request) (int, string) {
		switch action {
		case "ListCertificates":
			return 200, `{"RequestId":"req-1","TotalCount":0,"CertificateList":[]}`
		case "UploadUserCertificate":
			return 200, `{"RequestId":"req-2","CertId":1,"ResourceId":"4930000000000000-cn-hangzhou"}`
		case "UpdateListenerAttribute":
			return 200, `{"RequestId":"req-3"}`
		}
		return 400, `{"Code":"InvalidAction.NotFound"}`
	})

	p, err := newNLB(testConfig(), conf.Target{
		Type:       conf.TypeNLB,
		ListenerID: "lbl-test",
	}, mockOptions(m.URL))
	if err != nil {
		t.Fatalf("创建 NLB 目标失败: %v", err)
	}

	summary, err := p.Apply(t.Context(), newTestBundle(t))
	if err != nil {
		t.Fatalf("下发 NLB 证书失败: %v", err)
	}
	if !strings.Contains(summary, "4930000000000000-cn-hangzhou") {
		t.Errorf("执行摘要应包含证书中心的证书 ID: %s", summary)
	}
	if n := m.count("UploadUserCertificate"); n != 1 {
		t.Errorf("应上传一次证书到证书中心,实际调用 %d 次", n)
	}

	req := m.find(t, "UpdateListenerAttribute")
	if got := queryValue(req.Query, "CertificateIds"); got != "4930000000000000-cn-hangzhou" {
		t.Errorf("绑定的证书 ID 不正确: %s (参数: %v)", got, req.Query)
	}
}

// TestNLBApplyError 接口报错时应返回错误
func TestNLBApplyError(t *testing.T) {
	m := newMockServer(t, func(action string, r *http.Request) (int, string) {
		return 400, `{"Code":"InvalidListenerId.NotFound","Message":"listener not found"}`
	})

	p, err := newNLB(testConfig(), conf.Target{
		Type:       conf.TypeNLB,
		ListenerID: "lbl-not-exist",
		CertID:     "1231570000",
	}, mockOptions(m.URL))
	if err != nil {
		t.Fatalf("创建 NLB 目标失败: %v", err)
	}

	if _, err := p.Apply(t.Context(), newTestBundle(t)); err == nil {
		t.Fatal("接口报错时应返回错误")
	}
}

// TestNLBVerify 回查确认监听已绑定本次下发的证书
func TestNLBVerify(t *testing.T) {
	m := newMockServer(t, func(action string, r *http.Request) (int, string) {
		switch action {
		case "UpdateListenerAttribute":
			return 200, `{"RequestId":"req-1"}`
		case "ListListenerCertificates":
			return 200, `{"RequestId":"req-2","Certificates":[{"CertificateId":"1231570000","IsDefault":true}]}`
		}
		return 400, `{"Code":"InvalidAction.NotFound"}`
	})

	p, err := newNLB(testConfig(), conf.Target{
		Type:       conf.TypeNLB,
		ListenerID: "lbl-test",
		CertID:     "1231570000",
	}, mockOptions(m.URL))
	if err != nil {
		t.Fatalf("创建 NLB 目标失败: %v", err)
	}

	bundle := newTestBundle(t)
	if _, err := p.Apply(t.Context(), bundle); err != nil {
		t.Fatalf("下发失败: %v", err)
	}

	summary, err := p.Verify(t.Context(), bundle)
	if err != nil {
		t.Fatalf("回查失败: %v", err)
	}
	if !strings.Contains(summary, "1231570000") {
		t.Errorf("回查结果应包含证书 ID: %s", summary)
	}
}

// TestNLBVerifyMismatch 监听没有绑定本次证书时应返回错误
func TestNLBVerifyMismatch(t *testing.T) {
	m := newMockServer(t, func(action string, r *http.Request) (int, string) {
		switch action {
		case "UpdateListenerAttribute":
			return 200, `{"RequestId":"req-1"}`
		case "ListListenerCertificates":
			return 200, `{"RequestId":"req-2","Certificates":[{"CertificateId":"other-cert"}]}`
		}
		return 400, `{"Code":"InvalidAction.NotFound"}`
	})

	p, err := newNLB(testConfig(), conf.Target{
		Type:       conf.TypeNLB,
		ListenerID: "lbl-test",
		CertID:     "1231570000",
	}, mockOptions(m.URL))
	if err != nil {
		t.Fatalf("创建 NLB 目标失败: %v", err)
	}

	bundle := newTestBundle(t)
	if _, err := p.Apply(t.Context(), bundle); err != nil {
		t.Fatalf("下发失败: %v", err)
	}

	if _, err := p.Verify(t.Context(), bundle); err == nil {
		t.Fatal("证书未绑定时应返回错误")
	}
}
