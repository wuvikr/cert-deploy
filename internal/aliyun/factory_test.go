package aliyun

import (
	"testing"

	"github.com/wuvikr-go/cert-deploy/conf"
)

// TestBuildProviders 各类目标都应能正确构造
func TestBuildProviders(t *testing.T) {
	disabled := false

	cfg := &conf.Config{
		Aliyun: conf.Aliyun{Region: "cn-hangzhou"},
		Targets: []conf.Target{
			{Type: conf.TypeCDN, Domain: "www.example.com"},
			{Type: conf.TypeWAF, InstanceID: "waf_v2_public_cn-test", Domain: "www.example.com"},
			{Type: conf.TypeOSS, Bucket: "my-bucket", Domain: "static.example.com"},
			{Type: conf.TypeCLB, LoadBalancerID: "lb-test", ListenerPort: 443},
			{Type: conf.TypeALB, ListenerID: "lbl-test"},
			{Type: conf.TypeNLB, ListenerID: "lbl-test"},
			{Type: conf.TypeCDN, Domain: "skip.example.com", Enabled: &disabled},
		},
	}

	providers, err := BuildProviders(cfg, cfg.Targets)
	if err != nil {
		t.Fatalf("构造部署目标失败: %v", err)
	}
	if len(providers) != 6 {
		t.Fatalf("启用的目标数量不正确: %d", len(providers))
	}

	want := []string{conf.TypeCDN, conf.TypeWAF, conf.TypeOSS, conf.TypeCLB, conf.TypeALB, conf.TypeNLB}
	for i, p := range providers {
		if p.Type() != want[i] {
			t.Errorf("目标类型不正确: %s != %s", p.Type(), want[i])
		}
		if p.Describe() == "" {
			t.Errorf("目标描述不应为空: %s", p.Type())
		}
	}
}

// TestBuildProvidersUnsupportedType 不支持的类型应返回错误
func TestBuildProvidersUnsupportedType(t *testing.T) {
	cfg := &conf.Config{
		Aliyun:  conf.Aliyun{Region: "cn-hangzhou"},
		Targets: []conf.Target{{Type: "unknown"}},
	}

	if _, err := BuildProviders(cfg, cfg.Targets); err == nil {
		t.Fatal("不支持的目标类型应返回错误")
	}
}

// TestBuildProvidersEmpty 没有启用的目标时应返回错误
func TestBuildProvidersEmpty(t *testing.T) {
	disabled := false
	cfg := &conf.Config{
		Aliyun: conf.Aliyun{Region: "cn-hangzhou"},
		Targets: []conf.Target{
			{Type: conf.TypeCDN, Domain: "www.example.com", Enabled: &disabled},
		},
	}

	if _, err := BuildProviders(cfg, cfg.Targets); err == nil {
		t.Fatal("没有启用的目标时应返回错误")
	}
}
