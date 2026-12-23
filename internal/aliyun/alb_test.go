package aliyun

import (
	"net/http"
	"strings"
	"testing"

	"github.com/wuvikr-go/cert-deploy/conf"
)

// queryValue 返回第一个匹配的参数值
//
// 数组参数会被展开成 CertificateIds.1 这样的形式,所以同时匹配前缀与后缀
func queryValue(query map[string][]string, name string) string {
	for k, v := range query {
		if len(v) == 0 {
			continue
		}
		if k == name || strings.HasSuffix(k, "."+name) || strings.HasPrefix(k, name+".") {
			return v[0]
		}
	}
	return ""
}

// TestALBApplyWithCertID 配置了 cert_id 时直接绑定该证书
func TestALBApplyWithCertID(t *testing.T) {
	m := newMockServer(t, func(action string, r *http.Request) (int, string) {
		switch action {
		case "UpdateListenerAttribute":
			return 200, `{"RequestId":"req-1"}`
		}
		return 400, `{"Code":"InvalidAction.NotFound","Message":"unsupported action"}`
	})

	p, err := newALB(testConfig(), conf.Target{
		Type:       conf.TypeALB,
		ListenerID: "lbl-test",
		CertID:     "1231570000",
	}, mockOptions(m.URL))
	if err != nil {
		t.Fatalf("创建 ALB 目标失败: %v", err)
	}

	summary, err := p.Apply(t.Context(), newTestBundle(t))
	if err != nil {
		t.Fatalf("下发 ALB 证书失败: %v", err)
	}
	if !strings.Contains(summary, "1231570000") {
		t.Errorf("执行摘要应包含证书 ID: %s", summary)
	}

	req := m.find(t, "UpdateListenerAttribute")
	if got := req.Query.Get("ListenerId"); got != "lbl-test" {
		t.Errorf("ListenerId 不正确: %s", got)
	}
	if got := queryValue(req.Query, "CertificateId"); got != "1231570000" {
		t.Errorf("绑定的证书 ID 不正确: %s (参数: %v)", got, req.Query)
	}
	if n := m.count("UploadUserCertificate"); n != 0 {
		t.Errorf("指定 cert_id 时不应上传证书,实际调用 %d 次", n)
	}
}

// TestALBApplyUploadToCertCenter 未指定 cert_id 时先上传到证书中心再绑定
func TestALBApplyUploadToCertCenter(t *testing.T) {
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

	p, err := newALB(testConfig(), conf.Target{
		Type:       conf.TypeALB,
		ListenerID: "lbl-test",
	}, mockOptions(m.URL))
	if err != nil {
		t.Fatalf("创建 ALB 目标失败: %v", err)
	}

	summary, err := p.Apply(t.Context(), newTestBundle(t))
	if err != nil {
		t.Fatalf("下发 ALB 证书失败: %v", err)
	}
	if !strings.Contains(summary, "4930000000000000-cn-hangzhou") {
		t.Errorf("执行摘要应包含证书中心的证书 ID: %s", summary)
	}
	if n := m.count("UploadUserCertificate"); n != 1 {
		t.Errorf("应上传一次证书到证书中心,实际调用 %d 次", n)
	}

	req := m.find(t, "UpdateListenerAttribute")
	if got := queryValue(req.Query, "CertificateId"); got != "4930000000000000-cn-hangzhou" {
		t.Errorf("绑定的证书 ID 不正确: %s (参数: %v)", got, req.Query)
	}
}

// TestALBApplyError 接口报错时应返回错误
func TestALBApplyError(t *testing.T) {
	m := newMockServer(t, func(action string, r *http.Request) (int, string) {
		return 400, `{"Code":"InvalidListenerId.NotFound","Message":"listener not found"}`
	})

	p, err := newALB(testConfig(), conf.Target{
		Type:       conf.TypeALB,
		ListenerID: "lbl-not-exist",
		CertID:     "1231570000",
	}, mockOptions(m.URL))
	if err != nil {
		t.Fatalf("创建 ALB 目标失败: %v", err)
	}

	if _, err := p.Apply(t.Context(), newTestBundle(t)); err == nil {
		t.Fatal("接口报错时应返回错误")
	}
}

// TestALBVerify 回查确认监听已绑定本次下发的证书
func TestALBVerify(t *testing.T) {
	m := newMockServer(t, func(action string, r *http.Request) (int, string) {
		switch action {
		case "UpdateListenerAttribute":
			return 200, `{"RequestId":"req-1"}`
		case "ListListenerCertificates":
			return 200, `{"RequestId":"req-2","Certificates":[{"CertificateId":"1231570000","CertificateType":"ServerCertificate"}]}`
		}
		return 400, `{"Code":"InvalidAction.NotFound"}`
	})

	p, err := newALB(testConfig(), conf.Target{
		Type:       conf.TypeALB,
		ListenerID: "lbl-test",
		CertID:     "1231570000",
	}, mockOptions(m.URL))
	if err != nil {
		t.Fatalf("创建 ALB 目标失败: %v", err)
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

// TestALBVerifyMismatch 监听没有绑定本次证书时应返回错误
func TestALBVerifyMismatch(t *testing.T) {
	m := newMockServer(t, func(action string, r *http.Request) (int, string) {
		switch action {
		case "UpdateListenerAttribute":
			return 200, `{"RequestId":"req-1"}`
		case "ListListenerCertificates":
			return 200, `{"RequestId":"req-2","Certificates":[{"CertificateId":"other-cert","CertificateType":"ServerCertificate"}]}`
		}
		return 400, `{"Code":"InvalidAction.NotFound"}`
	})

	p, err := newALB(testConfig(), conf.Target{
		Type:       conf.TypeALB,
		ListenerID: "lbl-test",
		CertID:     "1231570000",
	}, mockOptions(m.URL))
	if err != nil {
		t.Fatalf("创建 ALB 目标失败: %v", err)
	}

	bundle := newTestBundle(t)
	if _, err := p.Apply(t.Context(), bundle); err != nil {
		t.Fatalf("下发失败: %v", err)
	}

	if _, err := p.Verify(t.Context(), bundle); err == nil {
		t.Fatal("证书未绑定时应返回错误")
	}
}
