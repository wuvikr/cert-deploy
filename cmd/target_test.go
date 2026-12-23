package cmd

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/wuvikr-go/cert-deploy/conf"
	"github.com/wuvikr-go/cert-deploy/internal/cert"
	"github.com/wuvikr-go/cert-deploy/internal/deploy"
)

// writeMultiTargetConfig 生成一个包含多个目标、且部分目标单独配置证书的配置文件
func writeMultiTargetConfig(t *testing.T) (configPath string) {
	t.Helper()

	dir := t.TempDir()
	certFile, keyFile := writeSelfSigned(t, dir, "www.example.com")
	staticCert, staticKey := writeSelfSigned(t, dir, "static.example.com")

	configPath = filepath.Join(dir, "cert.yaml")
	content := `aliyun:
  region: cn-hangzhou
certificate:
  name: www.example.com
  cert_file: ` + certFile + `
  key_file: ` + keyFile + `
targets:
  - type: cdn
    domain: www.example.com
  - type: cdn
    domain: static.example.com
    certificate:
      cert_file: ` + staticCert + `
      key_file: ` + staticKey + `
  - type: waf
    instance_id: waf_v2_public_cn-test
    domain: www.example.com
  - type: clb
    load_balancer_id: lb-test
    listener_port: 443
    enabled: false
`
	if err := os.WriteFile(configPath, []byte(content), 0o600); err != nil {
		t.Fatalf("写入配置失败: %v", err)
	}
	return configPath
}

// TestApplyDryRunTargets 只处理指定目标
func TestApplyDryRunTargets(t *testing.T) {
	configPath := writeMultiTargetConfig(t)
	stubMatchAll(t, nil, nil)
	captureStdout(t)

	cmd := newApplyCommand()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs([]string{"-c", configPath, "--dry-run", "--targets", "cdn:static.example.com"})

	if err := cmd.Execute(); err != nil {
		t.Fatalf("dry-run 执行失败: %v", err)
	}
}

// TestApplyDryRunTypes 只处理指定类型
func TestApplyDryRunTypes(t *testing.T) {
	configPath := writeMultiTargetConfig(t)
	stubMatchAll(t, nil, nil)
	captureStdout(t)

	cmd := newApplyCommand()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs([]string{"-c", configPath, "--dry-run", "--types", "waf"})

	if err := cmd.Execute(); err != nil {
		t.Fatalf("dry-run 执行失败: %v", err)
	}
}

// TestApplyNoMatchedTarget 没有候选目标时应返回错误
func TestApplyNoMatchedTarget(t *testing.T) {
	configPath := writeMultiTargetConfig(t)
	stubMatchAll(t, nil, nil)
	captureStdout(t)

	cmd := newApplyCommand()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs([]string{"-c", configPath, "--dry-run", "--targets", "cdn:not-exist.example.com"})

	err := cmd.Execute()
	if err == nil {
		t.Fatal("没有匹配的目标时应返回错误")
	}
	if !strings.Contains(err.Error(), "没有待替换的目标") {
		t.Errorf("错误信息不符合预期: %v", err)
	}
}

// TestPreparePerTargetCertificate 每个目标应使用自己的证书
func TestPreparePerTargetCertificate(t *testing.T) {
	configPath := writeMultiTargetConfig(t)

	stubMatchAll(t, nil, nil)
	stubStdin(t, "\n", true)
	captureStdout(t)

	p, err := prepareCandidates(configPath, nil, nil)
	if err != nil {
		t.Fatalf("准备执行失败: %v", err)
	}

	cdnDefault := p.bundles["cdn:www.example.com"]
	cdnStatic := p.bundles["cdn:static.example.com"]
	if cdnDefault == nil || cdnStatic == nil {
		t.Fatalf("证书加载不完整: %v", p.bundles)
	}
	if cdnDefault.Leaf.Subject.CommonName != "www.example.com" {
		t.Errorf("默认证书不正确: %s", cdnDefault.Leaf.Subject.CommonName)
	}
	if cdnStatic.Leaf.Subject.CommonName != "static.example.com" {
		t.Errorf("目标级证书不正确: %s", cdnStatic.Leaf.Subject.CommonName)
	}
	if cdnDefault.SHA1 == cdnStatic.SHA1 {
		t.Error("两个目标应使用不同的证书")
	}
}

// TestPrepareCandidatesSkipsDisabled 未启用的配置目标不应进入候选
func TestPrepareCandidatesSkipsDisabled(t *testing.T) {
	configPath := writeMultiTargetConfig(t)

	stubMatchAll(t, nil, nil)
	stubStdin(t, "\n", true)
	captureStdout(t)

	p, err := prepareCandidates(configPath, nil, nil)
	if err != nil {
		t.Fatalf("准备执行失败: %v", err)
	}

	for _, provider := range p.providers {
		if provider.Type() == "clb" {
			t.Error("enabled=false 的目标不应被构造")
		}
	}
	if len(p.providers) != 3 {
		t.Errorf("启用的目标数量不正确: %d", len(p.providers))
	}
}

// TestPrepareCandidatesSelection 按标识筛选后只构造选中的目标
func TestPrepareCandidatesSelection(t *testing.T) {
	configPath := writeMultiTargetConfig(t)

	stubMatchAll(t, nil, nil)
	stubStdin(t, "\n", true)
	captureStdout(t)

	p, err := prepareCandidates(configPath, nil, []string{"cdn:static.example.com"})
	if err != nil {
		t.Fatalf("准备执行失败: %v", err)
	}

	if len(p.providers) != 1 {
		t.Fatalf("选中的目标数量不正确: %d", len(p.providers))
	}
	if p.providers[0].Key() != "cdn:static.example.com" {
		t.Errorf("选中的目标不正确: %s", p.providers[0].Key())
	}
}

// TestHumanDuration 剩余有效期格式化
func TestHumanDuration(t *testing.T) {
	cases := map[string]string{
		"已过期":     humanDuration(-1),
		"23小时":    humanDuration(23 * time.Hour),
		"29天12小时": humanDuration(29*24*time.Hour + 12*time.Hour),
	}

	for want, got := range cases {
		if got != want {
			t.Errorf("格式化结果不正确: %s != %s", got, want)
		}
	}
}

// TestWarnDomainMismatch 域名不在证书覆盖范围内时应告警
func TestWarnDomainMismatch(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile := writeSelfSigned(t, dir, "www.example.com")

	bundle, err := cert.Load(conf.Cert{CertFile: certFile, KeyFile: keyFile})
	if err != nil {
		t.Fatalf("加载证书失败: %v", err)
	}

	targets := []conf.Target{
		{Type: conf.TypeCDN, Domain: "www.example.com"},
		{Type: conf.TypeCDN, Domain: "other.example.com"},
	}
	bundles := map[string]*cert.Bundle{
		"cdn:www.example.com":   bundle,
		"cdn:other.example.com": bundle,
	}

	// 不匹配时不应 panic,也不应修改任何状态
	warnDomainMismatch(targets, bundles)
}

// TestApplyWithoutTargets 配置里没有 targets 且没匹配到资源时应报错
func TestApplyWithoutTargets(t *testing.T) {
	configPath, _, _ := writeTestFiles(t)
	stubMatchAll(t, nil, nil)
	captureStdout(t)

	// 去掉配置里的 targets
	content, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatalf("读取配置失败: %v", err)
	}
	trimmed := strings.SplitN(string(content), "targets:", 2)[0]
	if err := os.WriteFile(configPath, []byte(trimmed), 0o600); err != nil {
		t.Fatalf("写入配置失败: %v", err)
	}

	cmd := newApplyCommand()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs([]string{"-c", configPath, "--dry-run"})

	err = cmd.Execute()
	if err == nil {
		t.Fatal("没有候选目标时应返回错误")
	}
	if !strings.Contains(err.Error(), "没有待替换的目标") {
		t.Errorf("错误信息不符合预期: %v", err)
	}
}

// TestTypeAliasFlag --type 与 --types 应指向同一个变量
func TestTypeAliasFlag(t *testing.T) {
	configPath := writeMultiTargetConfig(t)
	stubMatchAll(t, nil, nil)
	captureStdout(t)

	for _, flag := range []string{"--type", "--types"} {
		t.Run(flag, func(t *testing.T) {
			cmd := newApplyCommand()
			var out bytes.Buffer
			cmd.SetOut(&out)
			cmd.SetErr(&out)
			cmd.SetArgs([]string{"-c", configPath, "--dry-run", flag, "cdn"})

			if err := cmd.Execute(); err != nil {
				t.Fatalf("%s 执行失败: %v", flag, err)
			}
		})
	}
}

// TestReportConsole 成功与失败的目标都应清晰列出
func TestReportConsole(t *testing.T) {
	buf := captureStdout(t)

	results := []deploy.Result{
		{
			Provider: fakeProvider{typ: "oss", key: "oss:syncxjpchina:syncxjpchina.smartee.cn", desc: "OSS Bucket syncxjpchina 域名 syncxjpchina.smartee.cn"},
			Summary:  "已更新 OSS 域名证书 syncxjpchina.smartee.cn; 回查: 指纹=56:30:3F:80 有效期=2026-12-11 ~ 2027-06-28",
			Duration: 3418 * time.Millisecond,
		},
		{
			Provider: fakeProvider{typ: "cdn", key: "cdn:www.smartee.cn", desc: "CDN 域名 www.smartee.cn"},
			Err:      errors.New("回查失败: 指纹不一致"),
			Duration: 800 * time.Millisecond,
		},
	}

	err := report(results, false)
	if err == nil {
		t.Fatal("存在失败目标时应返回错误")
	}

	out := buf.String()
	if !strings.Contains(out, "[成功] oss") || !strings.Contains(out, "[失败] cdn") {
		t.Errorf("应区分成功与失败: %s", out)
	}
	if !strings.Contains(out, "下发: 已更新 OSS 域名证书") {
		t.Errorf("应包含下发结果: %s", out)
	}
	if !strings.Contains(out, "回查: 指纹=56:30:3F:80") {
		t.Errorf("应包含回查结果: %s", out)
	}
	if !strings.Contains(out, "标识: oss:syncxjpchina:syncxjpchina.smartee.cn") {
		t.Errorf("应包含目标标识: %s", out)
	}
	if !strings.Contains(out, "原因: 回查失败") {
		t.Errorf("应包含失败原因: %s", out)
	}
	if !strings.Contains(out, "耗时: 3.4s") || !strings.Contains(out, "耗时: 800ms") {
		t.Errorf("应包含耗时: %s", out)
	}
}

// TestReportConsoleAllSuccess 全部成功时不应返回错误
func TestReportConsoleAllSuccess(t *testing.T) {
	captureStdout(t)

	results := []deploy.Result{
		{Provider: fakeProvider{typ: "oss", key: "oss:a:a.smartee.cn"}, Summary: "已更新"},
	}
	if err := report(results, false); err != nil {
		t.Fatalf("全部成功时不应返回错误: %v", err)
	}
}

// TestSplitSummary 摘要应拆成下发与回查两行
func TestSplitSummary(t *testing.T) {
	parts := splitSummary("已更新证书; 回查: 指纹=AA")
	if len(parts) != 2 {
		t.Fatalf("应拆成两行: %v", parts)
	}
	if parts[0] != "下发: 已更新证书" || parts[1] != "回查: 指纹=AA" {
		t.Errorf("拆分结果不正确: %v", parts)
	}

	single := splitSummary("已更新证书")
	if len(single) != 1 || single[0] != "下发: 已更新证书" {
		t.Errorf("没有回查结果时应只有一行: %v", single)
	}
}

// TestFormatDuration 耗时格式化
func TestFormatDuration(t *testing.T) {
	if got := formatDuration(800 * time.Millisecond); got != "800ms" {
		t.Errorf("毫秒格式化不正确: %s", got)
	}
	if got := formatDuration(3418 * time.Millisecond); got != "3.4s" {
		t.Errorf("秒格式化不正确: %s", got)
	}
}
