package aliyun

import (
	"context"
	"fmt"
	"sync"

	"github.com/aliyun/aliyun-oss-go-sdk/oss"
	"github.com/wuvikr-go/cert-deploy/conf"
	"github.com/wuvikr-go/cert-deploy/internal/cert"
	"github.com/wuvikr-go/cert-deploy/internal/logger"
)

// OSS 负责更新 OSS 自定义域名的 HTTPS 证书
type OSS struct {
	opts   Options
	target conf.Target

	once   sync.Once
	client *oss.Client
	err    error
}

// NewOSS 创建 OSS 部署目标
//
// OSS 客户端需要显式凭证,这里延迟创建,避免凭证缺失时影响其他目标
func NewOSS(cfg *conf.Config, t conf.Target) (*OSS, error) {
	return newOSS(cfg, t, Options{
		Region:          cfg.Region(t),
		AccessKeyID:     cfg.Aliyun.AccessKeyID,
		AccessKeySecret: cfg.Aliyun.AccessKeySecret,
		SecurityToken:   cfg.Aliyun.SecurityToken,
		Endpoint:        t.Endpoint,
	})
}

// newOSS 创建 OSS 部署目标,可指定客户端参数
func newOSS(cfg *conf.Config, t conf.Target, opts Options) (*OSS, error) {
	return &OSS{opts: opts, target: t}, nil
}

// getClient 惰性创建 OSS 客户端
func (p *OSS) getClient() (*oss.Client, error) {
	p.once.Do(func() {
		p.client, p.err = newOSSClient(p.opts)
	})
	return p.client, p.err
}

// Type 目标类型
func (p *OSS) Type() string { return conf.TypeOSS }

// Key 目标唯一标识
func (p *OSS) Key() string { return p.target.Key() }

// Describe 目标描述
func (p *OSS) Describe() string {
	return fmt.Sprintf("OSS Bucket %s 域名 %s", p.target.Bucket, p.target.Domain)
}

// Apply 写入自定义域名证书并强制 HTTPS
func (p *OSS) Apply(ctx context.Context, b *cert.Bundle) (string, error) {
	if _, err := p.getClient(); err != nil {
		return "", err
	}
	remote, err := p.remoteCname()
	switch {
	case err != nil:
		logger.L().Warn().Err(err).Str("domain", p.target.Domain).Msg("查询 OSS 现有证书失败,继续下发")
	case remote != nil && cert.NormalizeFingerprint(remote.Certificate.Fingerprint) == cert.NormalizeFingerprint(b.SHA1):
		logger.L().Info().
			Str("domain", p.target.Domain).
			Str("fingerprint", b.SHA1).
			Msg("云端证书指纹未变化,跳过下发")
		return "证书指纹未变化,跳过下发", nil
	case remote != nil:
		logger.L().Info().
			Str("domain", p.target.Domain).
			Str("remote_fingerprint", remote.Certificate.Fingerprint).
			Str("local_fingerprint", b.SHA1).
			Msg("云端证书已过期或将更新")
	}

	cfg := oss.PutBucketCname{
		Cname: p.target.Domain,
		CertificateConfiguration: &oss.CertificateConfiguration{
			Certificate: b.CertPEM,
			PrivateKey:  b.KeyPEM,
			Force:       true,
		},
	}

	client, err := p.getClient()
	if err != nil {
		return "", err
	}
	if err := client.PutBucketCnameWithCertificate(p.target.Bucket, cfg); err != nil {
		logger.L().Error().Err(err).Str("domain", p.target.Domain).Msg("更新 OSS 域名证书失败")
		return "", fmt.Errorf("更新 OSS 域名证书失败: %w", err)
	}

	logger.L().Info().
		Str("bucket", p.target.Bucket).
		Str("domain", p.target.Domain).
		Str("fingerprint", b.SHA1).
		Msg("OSS 域名证书已更新")
	return fmt.Sprintf("已更新 OSS 域名证书 %s", p.target.Domain), nil
}

// Verify 回查 OSS 自定义域名,确认证书已生效
func (p *OSS) Verify(ctx context.Context, b *cert.Bundle) (string, error) {
	remote, err := p.remoteCname()
	if err != nil {
		return "", fmt.Errorf("回查失败: %w", err)
	}
	if remote == nil {
		return "", fmt.Errorf("回查失败: Bucket %s 上没有绑定域名 %s", p.target.Bucket, p.target.Domain)
	}
	if cert.NormalizeFingerprint(remote.Certificate.Fingerprint) != cert.NormalizeFingerprint(b.SHA1) {
		return "", fmt.Errorf("回查失败: 域名 %s 的证书指纹仍是 %s,期望 %s",
			p.target.Domain, remote.Certificate.Fingerprint, b.SHA1)
	}

	logger.L().Info().
		Str("bucket", p.target.Bucket).
		Str("domain", p.target.Domain).
		Str("fingerprint", remote.Certificate.Fingerprint).
		Str("valid", formatCertDates(remote.Certificate.ValidStartDate, remote.Certificate.ValidEndDate)).
		Msg("回查确认证书已生效")
	return fmt.Sprintf("指纹=%s 有效期=%s",
		remote.Certificate.Fingerprint,
		formatCertDates(remote.Certificate.ValidStartDate, remote.Certificate.ValidEndDate)), nil
}

// remoteCname 查找目标域名的绑定信息
func (p *OSS) remoteCname() (*oss.Cname, error) {
	client, err := p.getClient()
	if err != nil {
		return nil, err
	}
	res, err := client.ListBucketCname(p.target.Bucket)
	if err != nil {
		return nil, err
	}
	for i := range res.Cname {
		if res.Cname[i].Domain == p.target.Domain {
			return &res.Cname[i], nil
		}
	}
	return nil, nil
}
