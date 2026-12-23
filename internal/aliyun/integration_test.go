package aliyun

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/wuvikr-go/cert-deploy/conf"
	"github.com/wuvikr-go/cert-deploy/internal/cert"
)

// 集成测试开关:
//
//	CERT_DEPLOY_CONFIG=/path/to/cert.yaml CERT_DEPLOY_APPLY=1 go test ./internal/aliyun/ -run TestIntegration -v
//
// 必须显式设置 CERT_DEPLOY_APPLY=1 才会真正下发,避免误触生产资源
func TestIntegration(t *testing.T) {
	configPath := os.Getenv("CERT_DEPLOY_CONFIG")
	if configPath == "" {
		t.Skip("未设置 CERT_DEPLOY_CONFIG,跳过集成测试")
	}
	if os.Getenv("CERT_DEPLOY_APPLY") != "1" {
		t.Skip("未设置 CERT_DEPLOY_APPLY=1,跳过下发")
	}

	cfg, err := conf.Load(configPath)
	if err != nil {
		t.Fatalf("加载配置失败: %v", err)
	}

	providers, err := BuildProviders(cfg, cfg.Targets)
	if err != nil {
		t.Fatalf("构造部署目标失败: %v", err)
	}

	bundle, err := cert.Load(cfg.Cert)
	if err != nil {
		t.Fatalf("加载证书失败: %v", err)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
	defer cancel()

	for _, p := range providers {
		summary, err := p.Apply(ctx, bundle)
		if err != nil {
			t.Errorf("[%s] %s 下发失败: %v", p.Type(), p.Describe(), err)
			continue
		}
		t.Logf("[%s] %s -> %s", p.Type(), p.Describe(), summary)
	}
}
