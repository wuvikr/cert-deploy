package aliyun

import (
	"net/http"
	"strings"
	"testing"

	"github.com/wuvikr-go/cert-deploy/conf"
)

// TestCLBApply 上传证书并更新 HTTPS 监听
func TestCLBApply(t *testing.T) {
	m := newMockServer(t, func(action string, r *http.Request) (int, string) {
		switch action {
		case "DescribeLoadBalancerHTTPSListenerAttribute":
			return 200, `{"RequestId":"req-1","Description":"https","ServerCertificateId":"old-cert-id"}`
		case "UploadServerCertificate":
			return 200, `{"RequestId":"req-2","ServerCertificateId":"new-cert-id"}`
		case "SetLoadBalancerHTTPSListenerAttribute":
			return 200, `{"RequestId":"req-3"}`
		}
		return 400, `{"Code":"InvalidAction.NotFound","Message":"unsupported action"}`
	})

	opts := mockOptions(m.URL)
	opts.Region = "cn-shanghai"

	p, err := newCLB(testConfig(), conf.Target{
		Type:           conf.TypeCLB,
		LoadBalancerID: "lb-test",
		ListenerPort:   443,
		Region:         "cn-shanghai",
	}, opts)
	if err != nil {
		t.Fatalf("创建 CLB 目标失败: %v", err)
	}

	bundle := newTestBundle(t)
	summary, err := p.Apply(t.Context(), bundle)
	if err != nil {
		t.Fatalf("下发 CLB 证书失败: %v", err)
	}
	if !strings.Contains(summary, "new-cert-id") {
		t.Errorf("执行摘要应包含新证书 ID: %s", summary)
	}

	upload := m.find(t, "UploadServerCertificate")
	if got := upload.Query.Get("RegionId"); got != "cn-shanghai" {
		t.Errorf("RegionId 不正确: %s", got)
	}
	if got := upload.Query.Get("ServerCertificate"); !strings.Contains(got, "BEGIN CERTIFICATE") {
		t.Errorf("ServerCertificate 应包含证书内容: %s", got)
	}
	if got := upload.Query.Get("PrivateKey"); !strings.Contains(got, "PRIVATE KEY") {
		t.Errorf("PrivateKey 应包含私钥内容: %s", got)
	}
	if got := upload.Query.Get("ServerCertificateName"); got != "clb-lb-test" {
		t.Errorf("ServerCertificateName 不正确: %s", got)
	}

	set := m.find(t, "SetLoadBalancerHTTPSListenerAttribute")
	if got := set.Query.Get("ServerCertificateId"); got != "new-cert-id" {
		t.Errorf("ServerCertificateId 不正确: %s", got)
	}
	if got := set.Query.Get("LoadBalancerId"); got != "lb-test" {
		t.Errorf("LoadBalancerId 不正确: %s", got)
	}
	if got := set.Query.Get("ListenerPort"); got != "443" {
		t.Errorf("ListenerPort 不正确: %s", got)
	}
	if got := set.Query.Get("DryRun"); got != "false" {
		t.Errorf("DryRun 不正确: %s", got)
	}
}

// TestCLBApplyCleanupOld 开启 cleanup_old 后应删除旧证书
func TestCLBApplyCleanupOld(t *testing.T) {
	m := newMockServer(t, func(action string, r *http.Request) (int, string) {
		switch action {
		case "DescribeLoadBalancerHTTPSListenerAttribute":
			return 200, `{"RequestId":"req-1","ServerCertificateId":"old-cert-id"}`
		case "UploadServerCertificate":
			return 200, `{"RequestId":"req-2","ServerCertificateId":"new-cert-id"}`
		case "SetLoadBalancerHTTPSListenerAttribute":
			return 200, `{"RequestId":"req-3"}`
		case "DeleteServerCertificate":
			return 200, `{"RequestId":"req-4"}`
		}
		return 400, `{"Code":"InvalidAction.NotFound"}`
	})

	p, err := newCLB(testConfig(), conf.Target{
		Type:           conf.TypeCLB,
		LoadBalancerID: "lb-test",
		ListenerPort:   443,
		CleanupOld:     true,
	}, mockOptions(m.URL))
	if err != nil {
		t.Fatalf("创建 CLB 目标失败: %v", err)
	}

	summary, err := p.Apply(t.Context(), newTestBundle(t))
	if err != nil {
		t.Fatalf("下发 CLB 证书失败: %v", err)
	}
	if !strings.Contains(summary, "old-cert-id") {
		t.Errorf("执行摘要应说明旧证书已删除: %s", summary)
	}

	del := m.find(t, "DeleteServerCertificate")
	if got := del.Query.Get("ServerCertificateId"); got != "old-cert-id" {
		t.Errorf("应删除旧证书,实际: %s", got)
	}
}

// TestCLBApplyWithoutCleanupOld 默认不删除旧证书
func TestCLBApplyWithoutCleanupOld(t *testing.T) {
	m := newMockServer(t, func(action string, r *http.Request) (int, string) {
		switch action {
		case "DescribeLoadBalancerHTTPSListenerAttribute":
			return 200, `{"RequestId":"req-1","ServerCertificateId":"old-cert-id"}`
		case "UploadServerCertificate":
			return 200, `{"RequestId":"req-2","ServerCertificateId":"new-cert-id"}`
		case "SetLoadBalancerHTTPSListenerAttribute":
			return 200, `{"RequestId":"req-3"}`
		}
		return 400, `{"Code":"InvalidAction.NotFound"}`
	})

	p, err := newCLB(testConfig(), conf.Target{
		Type:           conf.TypeCLB,
		LoadBalancerID: "lb-test",
		ListenerPort:   443,
	}, mockOptions(m.URL))
	if err != nil {
		t.Fatalf("创建 CLB 目标失败: %v", err)
	}

	if _, err := p.Apply(t.Context(), newTestBundle(t)); err != nil {
		t.Fatalf("下发 CLB 证书失败: %v", err)
	}
	if n := m.count("DeleteServerCertificate"); n != 0 {
		t.Errorf("默认不应删除旧证书,实际调用 %d 次", n)
	}
}

// TestCLBApplyError 接口报错时应返回错误
func TestCLBApplyError(t *testing.T) {
	m := newMockServer(t, func(action string, r *http.Request) (int, string) {
		return 400, `{"Code":"InvalidLoadBalancerId.NotFound","Message":"lb not found"}`
	})

	p, err := newCLB(testConfig(), conf.Target{
		Type:           conf.TypeCLB,
		LoadBalancerID: "lb-not-exist",
		ListenerPort:   443,
	}, mockOptions(m.URL))
	if err != nil {
		t.Fatalf("创建 CLB 目标失败: %v", err)
	}

	if _, err := p.Apply(t.Context(), newTestBundle(t)); err == nil {
		t.Fatal("接口报错时应返回错误")
	}
}

// TestCLBVerify 回查确认监听已绑定本次下发的证书
func TestCLBVerify(t *testing.T) {
	m := newMockServer(t, func(action string, r *http.Request) (int, string) {
		switch action {
		case "DescribeLoadBalancerHTTPSListenerAttribute":
			return 200, `{"RequestId":"req-1","ServerCertificateId":"current-cert-id"}`
		case "UploadServerCertificate":
			return 200, `{"RequestId":"req-2","ServerCertificateId":"current-cert-id"}`
		case "SetLoadBalancerHTTPSListenerAttribute":
			return 200, `{"RequestId":"req-3"}`
		}
		return 400, `{"Code":"InvalidAction.NotFound"}`
	})

	p, err := newCLB(testConfig(), conf.Target{
		Type:           conf.TypeCLB,
		LoadBalancerID: "lb-test",
		ListenerPort:   443,
	}, mockOptions(m.URL))
	if err != nil {
		t.Fatalf("创建 CLB 目标失败: %v", err)
	}

	bundle := newTestBundle(t)
	if _, err := p.Apply(t.Context(), bundle); err != nil {
		t.Fatalf("下发失败: %v", err)
	}

	summary, err := p.Verify(t.Context(), bundle)
	if err != nil {
		t.Fatalf("回查失败: %v", err)
	}
	if !strings.Contains(summary, "current-cert-id") {
		t.Errorf("回查结果应包含证书 ID: %s", summary)
	}
}

// TestCLBVerifyMismatch 监听绑定的证书与下发的不一致时应返回错误
func TestCLBVerifyMismatch(t *testing.T) {
	applied := false
	m := newMockServer(t, func(action string, r *http.Request) (int, string) {
		switch action {
		case "DescribeLoadBalancerHTTPSListenerAttribute":
			if applied {
				return 200, `{"RequestId":"req-1","ServerCertificateId":"old-cert-id"}`
			}
			return 200, `{"RequestId":"req-1","ServerCertificateId":"old-cert-id"}`
		case "UploadServerCertificate":
			applied = true
			return 200, `{"RequestId":"req-2","ServerCertificateId":"new-cert-id"}`
		case "SetLoadBalancerHTTPSListenerAttribute":
			return 200, `{"RequestId":"req-3"}`
		}
		return 400, `{"Code":"InvalidAction.NotFound"}`
	})

	p, err := newCLB(testConfig(), conf.Target{
		Type:           conf.TypeCLB,
		LoadBalancerID: "lb-test",
		ListenerPort:   443,
	}, mockOptions(m.URL))
	if err != nil {
		t.Fatalf("创建 CLB 目标失败: %v", err)
	}

	bundle := newTestBundle(t)
	if _, err := p.Apply(t.Context(), bundle); err != nil {
		t.Fatalf("下发失败: %v", err)
	}

	if _, err := p.Verify(t.Context(), bundle); err == nil {
		t.Fatal("绑定证书不一致时应返回错误")
	}
}

// TestCLBVerifyWithoutApply 没有下发记录时应返回错误
func TestCLBVerifyWithoutApply(t *testing.T) {
	m := newMockServer(t, func(action string, r *http.Request) (int, string) {
		return 200, `{"RequestId":"req-1"}`
	})

	p, err := newCLB(testConfig(), conf.Target{
		Type:           conf.TypeCLB,
		LoadBalancerID: "lb-test",
		ListenerPort:   443,
	}, mockOptions(m.URL))
	if err != nil {
		t.Fatalf("创建 CLB 目标失败: %v", err)
	}

	if _, err := p.Verify(t.Context(), newTestBundle(t)); err == nil {
		t.Fatal("没有下发记录时应返回错误")
	}
}

// TestCLBApplyExtensionDomain 指定扩展域名时只更新该扩展域名的证书
func TestCLBApplyExtensionDomain(t *testing.T) {
	// 下发后扩展域名绑定的证书应变成新证书
	updated := false
	m := newMockServer(t, func(action string, r *http.Request) (int, string) {
		switch action {
		case "DescribeDomainExtensions":
			certID := "old-cert-id"
			if updated {
				certID = "new-cert-id"
			}
			return 200, `{"RequestId":"req-1","DomainExtensions":{"DomainExtension":[{"DomainExtensionId":"de-1","Domain":"www.example.com","ServerCertificateId":"` + certID + `"}]}}`
		case "UploadServerCertificate":
			return 200, `{"RequestId":"req-2","ServerCertificateId":"new-cert-id"}`
		case "SetDomainExtensionAttribute":
			updated = true
			return 200, `{"RequestId":"req-3"}`
		}
		return 400, `{"Code":"InvalidAction.NotFound"}`
	})

	p, err := newCLB(testConfig(), conf.Target{
		Type:              conf.TypeCLB,
		LoadBalancerID:    "lb-test",
		ListenerPort:      443,
		DomainExtensionID: "de-1",
	}, mockOptions(m.URL))
	if err != nil {
		t.Fatalf("创建 CLB 目标失败: %v", err)
	}

	bundle := newTestBundle(t)
	summary, err := p.Apply(t.Context(), bundle)
	if err != nil {
		t.Fatalf("下发失败: %v", err)
	}
	if !strings.Contains(summary, "扩展域名") {
		t.Errorf("摘要应说明更新的是扩展域名: %s", summary)
	}
	if n := m.count("SetDomainExtensionAttribute"); n != 1 {
		t.Errorf("应调用扩展域名更新接口,实际 %d 次", n)
	}
	if n := m.count("SetLoadBalancerHTTPSListenerAttribute"); n != 0 {
		t.Errorf("不应改动监听默认证书,实际调用 %d 次", n)
	}

	req := m.find(t, "SetDomainExtensionAttribute")
	if got := req.Query.Get("DomainExtensionId"); got != "de-1" {
		t.Errorf("DomainExtensionId 不正确: %s", got)
	}
	if got := req.Query.Get("ServerCertificateId"); got != "new-cert-id" {
		t.Errorf("ServerCertificateId 不正确: %s", got)
	}

	// 回查也应走扩展域名
	verified, err := p.Verify(t.Context(), bundle)
	if err != nil {
		t.Fatalf("回查失败: %v", err)
	}
	if !strings.Contains(verified, "new-cert-id") {
		t.Errorf("回查结果应包含新证书 ID: %s", verified)
	}
}
