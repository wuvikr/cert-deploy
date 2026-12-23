// Package aliyun 封装各云产品的证书部署能力
package aliyun

import (
	"fmt"
	"os"
	"strings"
	"time"

	openapi "github.com/alibabacloud-go/darabonba-openapi/v2/client"
	"github.com/alibabacloud-go/tea/dara"
	"github.com/aliyun/aliyun-oss-go-sdk/oss"
	"github.com/wuvikr-go/cert-deploy/conf"
	"github.com/wuvikr-go/cert-deploy/internal/logger"
)

// Options 客户端初始化参数
type Options struct {
	Region          string
	AccessKeyID     string
	AccessKeySecret string
	SecurityToken   string
	Endpoint        string
	// Protocol 请求协议,默认 HTTPS
	Protocol string
	// ConnectTimeout 连接超时,默认 5 秒
	ConnectTimeout time.Duration
	// ReadWriteTimeout 读写超时,默认 15 秒
	ReadWriteTimeout time.Duration
}

// 访问凭证相关的环境变量,按优先级排列
var (
	accessKeyIDEnv     = []string{"ALIBABA_CLOUD_ACCESS_KEY_ID", "ALICLOUD_ACCESS_KEY_ID", "ALIBABA_ACCESS_KEY_ID"}
	accessKeySecretEnv = []string{"ALIBABA_CLOUD_ACCESS_KEY_SECRET", "ALICLOUD_ACCESS_KEY_SECRET", "ALIBABA_ACCESS_KEY_SECRET"}
	securityTokenEnv   = []string{"ALIBABA_CLOUD_SECURITY_TOKEN", "ALICLOUD_SECURITY_TOKEN"}
)

// 代理相关的环境变量
var (
	httpProxyEnv  = []string{"HTTP_PROXY", "http_proxy"}
	httpsProxyEnv = []string{"HTTPS_PROXY", "https_proxy"}
	allProxyEnv   = []string{"ALL_PROXY", "all_proxy"}
	noProxyEnv    = []string{"NO_PROXY", "no_proxy"}
)

// proxyFor 按协议从环境变量里取代理地址
//
// SDK 默认不读代理环境变量,这里显式接上:
// HTTPS 请求优先用 HTTPS_PROXY,没有则回退到 HTTP_PROXY(很多本地代理只设了这一个),
// 最后才是 ALL_PROXY;HTTP 请求用 HTTP_PROXY,没有则用 ALL_PROXY。
// 命中 NO_PROXY 的主机不走代理
func proxyFor(scheme, host string) string {
	if inNoProxy(host) {
		return ""
	}

	var keys []string
	switch scheme {
	case "https":
		keys = append(append(append([]string{}, httpsProxyEnv...), httpProxyEnv...), allProxyEnv...)
	default:
		keys = append(append([]string{}, httpProxyEnv...), allProxyEnv...)
	}

	for _, k := range keys {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			return v
		}
	}
	return ""
}

// inNoProxy 判断主机是否在 NO_PROXY 列表里
func inNoProxy(host string) bool {
	list := firstEnv(noProxyEnv)
	if list == "" || host == "" {
		return false
	}

	for _, item := range strings.Split(list, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if item == "*" || host == item || strings.HasSuffix(host, strings.TrimPrefix(item, ".")) {
			return true
		}
	}
	return false
}

// newOpenAPIConfig 构造 OpenAPI 客户端配置
//
// 未显式配置 AK/SK 时保持为空,由 SDK 自行读取环境变量或 ECS 实例 RAM 角色
func newOpenAPIConfig(o Options) *openapi.Config {
	protocol := o.Protocol
	if protocol == "" {
		protocol = "HTTPS"
	}

	cfg := &openapi.Config{
		RegionId: dara.String(o.Region),
		Protocol: dara.String(protocol),
	}

	if o.Endpoint != "" {
		cfg.Endpoint = dara.String(o.Endpoint)
	}

	// SDK 不会自动读代理环境变量,这里显式传入
	if proxy := proxyFor("https", ""); proxy != "" {
		cfg.HttpsProxy = dara.String(proxy)
	}
	if proxy := proxyFor("http", ""); proxy != "" {
		cfg.HttpProxy = dara.String(proxy)
	}

	id, secret, token := resolveCredential(o)
	if id != "" && secret != "" {
		cfg.AccessKeyId = dara.String(id)
		cfg.AccessKeySecret = dara.String(secret)
		if token != "" {
			cfg.SecurityToken = dara.String(token)
		}
	}
	return cfg
}

// resolveCredential 依次从配置、环境变量中查找访问凭证
func resolveCredential(o Options) (id, secret, token string) {
	if o.AccessKeyID != "" && o.AccessKeySecret != "" {
		return o.AccessKeyID, o.AccessKeySecret, o.SecurityToken
	}
	return firstEnv(accessKeyIDEnv), firstEnv(accessKeySecretEnv), firstEnv(securityTokenEnv)
}

func firstEnv(keys []string) string {
	for _, k := range keys {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			return v
		}
	}
	return ""
}

// newOSSClient 构造 OSS 客户端
func newOSSClient(o Options) (*oss.Client, error) {
	id, secret, token := resolveCredential(o)
	if id == "" || secret == "" {
		return nil, fmt.Errorf("缺少 OSS 访问凭证,请配置 aliyun.access_key_id/access_key_secret 或设置环境变量 %s", accessKeyIDEnv[0])
	}
	o.AccessKeyID, o.AccessKeySecret = id, secret
	if o.SecurityToken == "" {
		o.SecurityToken = token
	}

	endpoint := o.Endpoint
	if endpoint == "" {
		endpoint = ossEndpoint(o.Region)
	}

	connectTimeout := o.ConnectTimeout
	if connectTimeout <= 0 {
		connectTimeout = 5 * time.Second
	}
	readWriteTimeout := o.ReadWriteTimeout
	if readWriteTimeout <= 0 {
		readWriteTimeout = 15 * time.Second
	}

	option := []oss.ClientOption{
		oss.Timeout(int64(connectTimeout.Seconds()), int64(readWriteTimeout.Seconds())),
	}
	if o.SecurityToken != "" {
		option = append(option, oss.SecurityToken(o.SecurityToken))
	}

	// OSS SDK 不会自动读代理环境变量,这里按 endpoint 的协议显式指定
	scheme := "http"
	if strings.HasPrefix(endpoint, "https://") {
		scheme = "https"
	}
	host := strings.TrimPrefix(strings.TrimPrefix(endpoint, "https://"), "http://")
	if idx := strings.Index(host, "/"); idx > 0 {
		host = host[:idx]
	}
	if proxy := proxyFor(scheme, host); proxy != "" {
		option = append(option, oss.Proxy(proxy))
		logger.L().Debug().Str("endpoint", endpoint).Str("proxy", proxy).Msg("OSS 请求走代理")
	}

	client, err := oss.New(endpoint, o.AccessKeyID, o.AccessKeySecret, option...)
	if err != nil {
		return nil, fmt.Errorf("创建 OSS 客户端失败: %w", err)
	}

	// 默认会重试 5 次,跨境访问超时时会拖很久
	client.Config.RetryTimes = 1
	return client, nil
}

// certName 计算云端证书展示名称
func certName(cfg *conf.Config, t conf.Target) string {
	if t.CertName != "" {
		return t.CertName
	}
	if cfg.Cert.Name != "" {
		return cfg.Cert.Name
	}
	if t.Domain != "" {
		return t.Domain
	}
	if t.LoadBalancerID != "" {
		return fmt.Sprintf("%s-%s", t.Type, t.LoadBalancerID)
	}
	return fmt.Sprintf("%s-%s", t.Type, t.ListenerID)
}
