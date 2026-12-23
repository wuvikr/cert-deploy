// Package conf 定义证书部署工具的配置结构与加载校验
package conf

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

// 目标类型
const (
	TypeCDN = "cdn"
	TypeWAF = "waf"
	TypeOSS = "oss"
	TypeCLB = "clb"
	TypeALB = "alb"
	TypeNLB = "nlb"
)

// Config 工具的完整配置
type Config struct {
	Aliyun  Aliyun   `yaml:"aliyun"`
	Cert    Cert     `yaml:"certificate"`
	Targets []Target `yaml:"targets"`
	Timeout int      `yaml:"timeout_seconds"`
	// VerifyTimeout 回查确认证书生效的最长等待时间
	VerifyTimeout int `yaml:"verify_timeout_seconds"`
	// VerifyInterval 回查间隔
	VerifyInterval int `yaml:"verify_interval_seconds"`
	Log            Log `yaml:"log"`
}

// Log 日志配置
type Log struct {
	// Level 日志级别:debug | info | warn | error
	Level string `yaml:"level"`
	// Format 输出格式:console | json
	Format string `yaml:"format"`
	// Caller 是否输出调用位置
	Caller bool `yaml:"caller"`
}

// Aliyun 阿里云账号与地域配置
type Aliyun struct {
	// Region 地域 ID,必须是阿里云的完整写法(如 cn-shanghai),不做任何补全
	Region          string `yaml:"region"`
	AccessKeyID     string `yaml:"access_key_id"`
	AccessKeySecret string `yaml:"access_key_secret"`
	SecurityToken   string `yaml:"security_token"`
}

// Cert 本地证书文件配置
type Cert struct {
	// Name 证书在云端的展示名称,为空时按域名自动生成
	Name string `yaml:"name"`
	// CertFile 叶子证书(PEM)
	CertFile string `yaml:"cert_file"`
	// KeyFile 私钥(PEM)
	KeyFile string `yaml:"key_file"`
	// ChainFile 中间证书链(PEM),可选
	ChainFile string `yaml:"chain_file"`
}

// Target 单个部署目标
type Target struct {
	// Type 目标类型:cdn/waf/oss/clb/alb/nlb
	Type string `yaml:"type"`
	// Enabled 是否启用,默认启用
	Enabled *bool `yaml:"enabled"`
	// Region 目标所在地域,为空时使用 aliyun.region
	Region string `yaml:"region"`

	// Domain 域名,cdn/waf/oss 使用
	Domain string `yaml:"domain"`
	// CertName 云端证书名称,为空时使用 certificate.name
	CertName string `yaml:"cert_name"`
	// CDNCertID 直接引用 CDN 已有证书 ID,与 SSLPub 互斥
	CDNCertID int64 `yaml:"cdn_cert_id"`
	// SSLProtocol CDN HTTPS 开关:on/off
	SSLProtocol string `yaml:"ssl_protocol"`

	// InstanceID WAF 实例 ID
	InstanceID string `yaml:"instance_id"`
	// TLSVersion WAF 域名 TLS 版本,如 tlsv1.2
	TLSVersion string `yaml:"tls_version"`

	// Bucket OSS Bucket 名
	Bucket string `yaml:"bucket"`
	// Endpoint OSS 服务端地址,如 oss-cn-hangzhou.aliyuncs.com
	Endpoint string `yaml:"endpoint"`

	// LoadBalancerID CLB 实例 ID
	LoadBalancerID string `yaml:"load_balancer_id"`
	// ListenerPort CLB HTTPS 监听端口
	ListenerPort int `yaml:"listener_port"`
	// DomainExtensionID CLB 监听上的扩展域名 ID,指定后只更新该扩展域名的证书
	DomainExtensionID string `yaml:"domain_extension_id"`
	// ListenerID ALB/NLB 监听 ID
	ListenerID string `yaml:"listener_id"`
	// CertID ALB/NLB 使用的数字证书管理服务证书 ID,为空时自动上传
	CertID string `yaml:"cert_id"`

	// CleanupOld 是否清理被替换掉的旧证书(CLB 生效)
	CleanupOld bool `yaml:"cleanup_old"`

	// Certificate 该目标使用的证书,为空时使用全局 certificate
	Certificate *Cert `yaml:"certificate"`
}

// IsEnabled 目标是否启用,默认启用
func (t Target) IsEnabled() bool {
	if t.Enabled == nil {
		return true
	}
	return *t.Enabled
}

// Load 读取并校验配置文件
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("读取配置文件失败: %w", err)
	}

	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("解析配置文件失败: %w", err)
	}

	// 证书文件路径为相对路径时,以配置文件所在目录为基准
	base, err := filepath.Abs(filepath.Dir(path))
	if err != nil {
		return nil, fmt.Errorf("解析配置文件目录失败: %w", err)
	}
	cfg.Cert.CertFile = resolvePath(base, cfg.Cert.CertFile)
	cfg.Cert.KeyFile = resolvePath(base, cfg.Cert.KeyFile)
	cfg.Cert.ChainFile = resolvePath(base, cfg.Cert.ChainFile)

	for i := range cfg.Targets {
		if cfg.Targets[i].Certificate == nil {
			continue
		}
		c := cfg.Targets[i].Certificate
		c.CertFile = resolvePath(base, c.CertFile)
		c.KeyFile = resolvePath(base, c.KeyFile)
		c.ChainFile = resolvePath(base, c.ChainFile)
	}

	if err := cfg.validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// resolvePath 相对路径按基准目录展开,绝对路径保持不变
func resolvePath(base, path string) string {
	if path == "" || filepath.IsAbs(path) {
		return path
	}
	return filepath.Join(base, path)
}

func (c *Config) validate() error {
	if c.Cert.CertFile == "" && c.Cert.KeyFile != "" {
		return fmt.Errorf("certificate.key_file 已配置但 certificate.cert_file 为空")
	}
	if c.Cert.CertFile != "" && c.Cert.KeyFile == "" {
		return fmt.Errorf("certificate.cert_file 已配置但 certificate.key_file 为空")
	}
	// 全局证书为空时,每个目标都必须单独配置证书
	if c.Cert.CertFile == "" {
		for i, t := range c.Targets {
			if t.Certificate == nil || t.Certificate.CertFile == "" || t.Certificate.KeyFile == "" {
				return fmt.Errorf("未配置全局证书时,targets[%d] 必须单独配置 certificate", i)
			}
		}
	}
	if err := validateRegion(c.Aliyun.Region); err != nil {
		return fmt.Errorf("aliyun.region: %w", err)
	}
	if c.Timeout <= 0 {
		c.Timeout = 60
	}
	if c.VerifyTimeout <= 0 {
		c.VerifyTimeout = 90
	}
	if c.VerifyInterval <= 0 {
		c.VerifyInterval = 3
	}
	// targets 可以为空:候选目标由证书域名反查得到,这里只用于补充无法反查的资源(如 NLB)

	for i, t := range c.Targets {
		if err := t.validate(); err != nil {
			return fmt.Errorf("targets[%d]: %w", i, err)
		}
		if t.Region != "" {
			if err := validateRegion(t.Region); err != nil {
				return fmt.Errorf("targets[%d].region: %w", i, err)
			}
		}
	}
	return nil
}

// validateRegion 校验地域 ID
//
// 不做补全:必须写完整的地域 ID(如 cn-shanghai、ap-southeast-1),
// 写 shanghai 这类不完整的写法直接报错,避免静默地请求到错误的地域
func validateRegion(region string) error {
	if region == "" {
		return fmt.Errorf("必须配置")
	}
	if strings.TrimSpace(region) != region || strings.ToLower(region) != region {
		return fmt.Errorf("%q 含空格或大写字母,地域 ID 应为小写且无空格", region)
	}
	if !strings.Contains(region, "-") {
		return fmt.Errorf("%q 不是完整的地域 ID,应写成 cn-shanghai、cn-hangzhou、ap-southeast-1 这样的完整形式", region)
	}
	return nil
}

func (t Target) validate() error {
	switch strings.ToLower(t.Type) {
	case TypeCDN:
		if t.Domain == "" {
			return fmt.Errorf("cdn 目标缺少 domain")
		}
	case TypeWAF:
		if t.InstanceID == "" || t.Domain == "" {
			return fmt.Errorf("waf 目标缺少 instance_id 或 domain")
		}
	case TypeOSS:
		if t.Bucket == "" || t.Domain == "" {
			return fmt.Errorf("oss 目标缺少 bucket 或 domain")
		}
	case TypeCLB:
		if t.LoadBalancerID == "" || t.ListenerPort <= 0 {
			return fmt.Errorf("clb 目标缺少 load_balancer_id 或 listener_port")
		}
	case TypeALB, TypeNLB:
		if t.ListenerID == "" {
			return fmt.Errorf("%s 目标缺少 listener_id", t.Type)
		}
	default:
		return fmt.Errorf("不支持的目标类型: %s", t.Type)
	}
	return nil
}

// Region 返回目标地域,未单独配置时回落到账号默认地域
func (c *Config) Region(t Target) string {
	if t.Region != "" {
		return t.Region
	}
	return c.Aliyun.Region
}

// Key 目标的唯一标识,用于命令行选择与日志展示
//
// 形如 cdn:www.example.com、clb:lb-xxx:443
func (t Target) Key() string {
	switch strings.ToLower(t.Type) {
	case TypeCDN:
		return fmt.Sprintf("%s:%s", TypeCDN, t.Domain)
	case TypeWAF:
		return fmt.Sprintf("%s:%s:%s", TypeWAF, t.InstanceID, t.Domain)
	case TypeOSS:
		return fmt.Sprintf("%s:%s:%s", TypeOSS, t.Bucket, t.Domain)
	case TypeCLB:
		return fmt.Sprintf("%s:%s:%d", TypeCLB, t.LoadBalancerID, t.ListenerPort)
	case TypeALB:
		return fmt.Sprintf("%s:%s", TypeALB, t.ListenerID)
	case TypeNLB:
		return fmt.Sprintf("%s:%s", TypeNLB, t.ListenerID)
	default:
		return t.Type
	}
}

// CertFor 返回目标实际使用的证书配置,目标单独配置了证书时优先
func (c *Config) CertFor(t Target) Cert {
	if t.Certificate != nil {
		return *t.Certificate
	}
	return c.Cert
}

// SelectTargets 按类型与目标标识筛选要处理的目标
//
// types 匹配目标类型;keys 支持三种写法:
//   - 完整标识:cdn:www.example.com
//   - 目标类型:cdn
//   - 片段:www.example.com
//
// 两个条件同时给出时取交集
func (c *Config) SelectTargets(types, keys []string) []Target {
	selected := make([]Target, 0, len(c.Targets))

	for _, t := range c.Targets {
		if !matchType(t.Type, types) {
			continue
		}
		if !KeyMatched(t.Key(), keys) {
			continue
		}
		selected = append(selected, t)
	}
	return selected
}

func matchType(targetType string, types []string) bool {
	if len(types) == 0 {
		return true
	}
	for _, want := range types {
		if strings.EqualFold(strings.TrimSpace(want), targetType) {
			return true
		}
	}
	return false
}

// KeyMatched 判断目标标识是否命中任意选择器
//
// 选择器支持三种写法:完整标识、目标类型、标识片段
func KeyMatched(key string, keys []string) bool {
	if len(keys) == 0 {
		return true
	}
	for _, want := range keys {
		want = strings.TrimSpace(want)
		if want == "" {
			continue
		}
		if want == key || strings.EqualFold(want, strings.SplitN(key, ":", 2)[0]) || strings.Contains(key, want) {
			return true
		}
	}
	return false
}
