package conf

import (
	"os"
	"path/filepath"
	"testing"
)

func writeConfig(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "cert.yaml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("写入配置失败: %v", err)
	}
	return path
}

func TestLoad(t *testing.T) {
	path := writeConfig(t, `
aliyun:
  region: cn-hangzhou
certificate:
  cert_file: ./certs/a.pem
  key_file: ./certs/a.key
targets:
  - type: cdn
    domain: www.example.com
  - type: clb
    load_balancer_id: lb-xxx
    listener_port: 443
    region: cn-shanghai
`)

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("加载配置失败: %v", err)
	}

	if len(cfg.Targets) != 2 {
		t.Fatalf("目标数量不正确: %d", len(cfg.Targets))
	}
	if !cfg.Targets[0].IsEnabled() {
		t.Error("未显式配置 enabled 时应默认启用")
	}
	if cfg.Region(cfg.Targets[0]) != "cn-hangzhou" {
		t.Errorf("默认地域不正确: %s", cfg.Region(cfg.Targets[0]))
	}
	if cfg.Region(cfg.Targets[1]) != "cn-shanghai" {
		t.Errorf("目标地域应覆盖默认地域: %s", cfg.Region(cfg.Targets[1]))
	}
	if cfg.Timeout != 60 {
		t.Errorf("默认超时时间不正确: %d", cfg.Timeout)
	}
}

func TestLoadInvalid(t *testing.T) {
	cases := map[string]string{
		"缺少证书路径": `
aliyun:
  region: cn-hangzhou
targets:
  - type: cdn
    domain: www.example.com
`,
		"目标类型不支持": `
aliyun:
  region: cn-hangzhou
certificate:
  cert_file: a.pem
  key_file: a.key
targets:
  - type: unknown
`,
		"cdn 缺少域名": `
aliyun:
  region: cn-hangzhou
certificate:
  cert_file: a.pem
  key_file: a.key
targets:
  - type: cdn
`,
	}

	for name, content := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Load(writeConfig(t, content)); err == nil {
				t.Fatal("配置非法时应返回错误")
			}
		})
	}
}

func TestTargetKey(t *testing.T) {
	cases := []struct {
		target Target
		want   string
	}{
		{Target{Type: TypeCDN, Domain: "www.example.com"}, "cdn:www.example.com"},
		{Target{Type: TypeWAF, InstanceID: "waf-1", Domain: "www.example.com"}, "waf:waf-1:www.example.com"},
		{Target{Type: TypeOSS, Bucket: "my-bucket", Domain: "static.example.com"}, "oss:my-bucket:static.example.com"},
		{Target{Type: TypeCLB, LoadBalancerID: "lb-1", ListenerPort: 443}, "clb:lb-1:443"},
		{Target{Type: TypeALB, ListenerID: "lbl-1"}, "alb:lbl-1"},
		{Target{Type: TypeNLB, ListenerID: "lbl-2"}, "nlb:lbl-2"},
	}

	for _, c := range cases {
		if got := c.target.Key(); got != c.want {
			t.Errorf("Key 不正确: %s != %s", got, c.want)
		}
	}
}

func TestSelectTargets(t *testing.T) {
	cfg := &Config{
		Targets: []Target{
			{Type: TypeCDN, Domain: "www.example.com"},
			{Type: TypeCDN, Domain: "static.example.com"},
			{Type: TypeWAF, InstanceID: "waf-1", Domain: "www.example.com"},
			{Type: TypeCLB, LoadBalancerID: "lb-1", ListenerPort: 443},
		},
	}

	cases := []struct {
		name  string
		types []string
		keys  []string
		want  []string
	}{
		{
			name: "不过滤",
			want: []string{"cdn:www.example.com", "cdn:static.example.com", "waf:waf-1:www.example.com", "clb:lb-1:443"},
		},
		{
			name:  "按类型",
			types: []string{"cdn"},
			want:  []string{"cdn:www.example.com", "cdn:static.example.com"},
		},
		{
			name: "按完整标识",
			keys: []string{"cdn:www.example.com"},
			want: []string{"cdn:www.example.com"},
		},
		{
			name: "按片段",
			keys: []string{"static.example.com"},
			want: []string{"cdn:static.example.com"},
		},
		{
			name:  "类型与标识同时生效",
			types: []string{"cdn"},
			keys:  []string{"www.example.com"},
			want:  []string{"cdn:www.example.com"},
		},
		{
			name:  "类型与标识无交集",
			types: []string{"waf"},
			keys:  []string{"cdn:www.example.com"},
			want:  []string{},
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := cfg.SelectTargets(c.types, c.keys)
			if len(got) != len(c.want) {
				t.Fatalf("选中数量不正确: %d != %d (%v)", len(got), len(c.want), got)
			}
			for i := range got {
				if got[i].Key() != c.want[i] {
					t.Errorf("选中目标不正确: %s != %s", got[i].Key(), c.want[i])
				}
			}
		})
	}
}

func TestCertFor(t *testing.T) {
	cfg := &Config{
		Cert: Cert{CertFile: "global.pem", KeyFile: "global.key"},
	}

	global := cfg.CertFor(Target{Type: TypeCDN, Domain: "www.example.com"})
	if global.CertFile != "global.pem" {
		t.Errorf("默认应使用全局证书: %s", global.CertFile)
	}

	override := cfg.CertFor(Target{
		Type:        TypeCDN,
		Domain:      "www.example.com",
		Certificate: &Cert{CertFile: "special.pem", KeyFile: "special.key"},
	})
	if override.CertFile != "special.pem" {
		t.Errorf("应使用目标单独配置的证书: %s", override.CertFile)
	}
}

func TestLoadPerTargetCertificate(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "cert.yaml")
	content := `
aliyun:
  region: cn-hangzhou
certificate:
  cert_file: ./global.pem
  key_file: ./global.key
targets:
  - type: cdn
    domain: www.example.com
  - type: cdn
    domain: static.example.com
    certificate:
      cert_file: ./static.pem
      key_file: ./static.key
`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("写入配置失败: %v", err)
	}

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("加载配置失败: %v", err)
	}
	if cfg.Cert.CertFile != filepath.Join(dir, "global.pem") {
		t.Errorf("全局证书路径未按配置文件目录展开: %s", cfg.Cert.CertFile)
	}
	if cfg.Targets[1].Certificate == nil {
		t.Fatal("目标级证书配置未解析")
	}
	if cfg.Targets[1].Certificate.CertFile != filepath.Join(dir, "static.pem") {
		t.Errorf("目标级证书路径未按配置文件目录展开: %s", cfg.Targets[1].Certificate.CertFile)
	}
}

func TestLoadWithoutTargets(t *testing.T) {
	path := writeConfig(t, `
aliyun:
  region: cn-hangzhou
certificate:
  cert_file: a.pem
  key_file: a.key
`)

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("没有 targets 时不应报错: %v", err)
	}
	if len(cfg.Targets) != 0 {
		t.Errorf("目标数量不正确: %d", len(cfg.Targets))
	}
}

func TestLoadVerifyDefaults(t *testing.T) {
	path := writeConfig(t, `
aliyun:
  region: cn-hangzhou
certificate:
  cert_file: a.pem
  key_file: a.key
`)

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("加载配置失败: %v", err)
	}
	if cfg.VerifyTimeout != 90 {
		t.Errorf("默认回查超时时间不正确: %d", cfg.VerifyTimeout)
	}
	if cfg.VerifyInterval != 3 {
		t.Errorf("默认回查间隔不正确: %d", cfg.VerifyInterval)
	}
}

func TestLoadVerifyCustom(t *testing.T) {
	path := writeConfig(t, `
aliyun:
  region: cn-hangzhou
certificate:
  cert_file: a.pem
  key_file: a.key
timeout_seconds: 30
verify_timeout_seconds: 180
verify_interval_seconds: 5
`)

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("加载配置失败: %v", err)
	}
	if cfg.Timeout != 30 || cfg.VerifyTimeout != 180 || cfg.VerifyInterval != 5 {
		t.Errorf("超时配置未生效: %d %d %d", cfg.Timeout, cfg.VerifyTimeout, cfg.VerifyInterval)
	}
}

func TestLoadKeepsRegionExact(t *testing.T) {
	path := writeConfig(t, `
aliyun:
  region: cn-shanghai
certificate:
  cert_file: a.pem
  key_file: a.key
targets:
  - type: clb
    load_balancer_id: lb-1
    listener_port: 443
    region: cn-beijing
`)

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("加载配置失败: %v", err)
	}
	if cfg.Aliyun.Region != "cn-shanghai" {
		t.Errorf("地域应原样保留: %s", cfg.Aliyun.Region)
	}
	if cfg.Region(cfg.Targets[0]) != "cn-beijing" {
		t.Errorf("目标地域应原样保留: %s", cfg.Region(cfg.Targets[0]))
	}
}

// TestLoadRejectsIncompleteRegion 地域写法不完整时应直接报错,不做补全
func TestLoadRejectsIncompleteRegion(t *testing.T) {
	path := writeConfig(t, `
aliyun:
  region: shanghai
certificate:
  cert_file: a.pem
  key_file: a.key
`)

	if _, err := Load(path); err == nil {
		t.Fatal("地域缺少 cn- 前缀时应报错")
	}
}
