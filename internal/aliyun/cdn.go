package aliyun

import (
	"context"
	"fmt"

	cdn "github.com/alibabacloud-go/cdn-20180510/v10/client"
	"github.com/alibabacloud-go/tea/dara"
	"github.com/wuvikr-go/cert-deploy/conf"
	"github.com/wuvikr-go/cert-deploy/internal/cert"
	"github.com/wuvikr-go/cert-deploy/internal/logger"
)

// CDN 负责更新 CDN 加速域名的 HTTPS 证书
type CDN struct {
	client *cdn.Client
	target conf.Target
	region string
	name   string
}

// NewCDN 创建 CDN 部署目标
func NewCDN(cfg *conf.Config, t conf.Target) (*CDN, error) {
	return newCDN(cfg, t, Options{
		Region:          cfg.Region(t),
		AccessKeyID:     cfg.Aliyun.AccessKeyID,
		AccessKeySecret: cfg.Aliyun.AccessKeySecret,
		SecurityToken:   cfg.Aliyun.SecurityToken,
	})
}

// newCDN 创建 CDN 部署目标,可指定客户端参数
func newCDN(cfg *conf.Config, t conf.Target, opts Options) (*CDN, error) {
	client, err := cdn.NewClient(newOpenAPIConfig(opts))
	if err != nil {
		return nil, fmt.Errorf("创建 CDN 客户端失败: %w", err)
	}

	return &CDN{
		client: client,
		target: t,
		region: opts.Region,
		name:   certName(cfg, t),
	}, nil
}

// Type 目标类型
func (p *CDN) Type() string { return conf.TypeCDN }

// Key 目标唯一标识
func (p *CDN) Key() string { return p.target.Key() }

// Describe 目标描述
func (p *CDN) Describe() string { return fmt.Sprintf("CDN 域名 %s", p.target.Domain) }

// Apply 设置域名证书并开启 HTTPS
func (p *CDN) Apply(ctx context.Context, b *cert.Bundle) (string, error) {
	if p.target.CDNCertID > 0 {
		req := &cdn.SetCdnDomainSSLCertificateRequest{
			DomainName:  dara.String(p.target.Domain),
			SSLProtocol: dara.String(p.sslProtocol()),
			CertId:      dara.Int64(p.target.CDNCertID),
			CertRegion:  dara.String(p.region),
		}
		if _, err := p.client.SetCdnDomainSSLCertificate(req); err != nil {
			return "", fmt.Errorf("设置 CDN 证书失败: %w", err)
		}
		return fmt.Sprintf("已绑定 CDN 已有证书 CertId=%d", p.target.CDNCertID), nil
	}

	// 证书指纹一致时无需重复下发
	remote, err := p.remoteCert()
	switch {
	case err != nil:
		logger.L().Warn().Err(err).Str("domain", p.target.Domain).Msg("查询 CDN 现有证书失败,继续下发")
	case remote != nil && cert.NormalizeFingerprint(remote.fingerprint) == cert.NormalizeFingerprint(b.SHA1):
		logger.L().Info().
			Str("domain", p.target.Domain).
			Str("fingerprint", b.SHA1).
			Msg("云端证书指纹未变化,跳过下发")
		return "证书指纹未变化,跳过下发", nil
	case remote != nil:
		logger.L().Info().
			Str("domain", p.target.Domain).
			Str("remote_fingerprint", remote.fingerprint).
			Str("local_fingerprint", b.SHA1).
			Msg("云端证书已过期或将更新")
	}

	req := &cdn.SetCdnDomainSSLCertificateRequest{
		DomainName:  dara.String(p.target.Domain),
		SSLProtocol: dara.String(p.sslProtocol()),
		CertName:    dara.String(p.name),
		CertType:    dara.String("upload"),
		CertRegion:  dara.String(p.region),
		SSLPub:      dara.String(b.CertPEM),
		SSLPri:      dara.String(b.KeyPEM),
	}
	if _, err := p.client.SetCdnDomainSSLCertificate(req); err != nil {
		logger.L().Error().Err(err).Str("domain", p.target.Domain).Msg("设置 CDN 证书失败")
		return "", fmt.Errorf("设置 CDN 证书失败: %w", err)
	}

	logger.L().Info().
		Str("domain", p.target.Domain).
		Str("cert_name", p.name).
		Str("fingerprint", b.SHA1).
		Msg("CDN 证书已更新")
	return fmt.Sprintf("已更新 CDN 域名证书 %s", p.name), nil
}

// Verify 回查 CDN 域名,确认证书已生效
func (p *CDN) Verify(ctx context.Context, b *cert.Bundle) (string, error) {
	remote, err := p.remoteCert()
	if err != nil {
		return "", err
	}
	if remote == nil {
		return "", fmt.Errorf("回查失败: 域名 %s 上没有查到证书", p.target.Domain)
	}
	if cert.NormalizeFingerprint(remote.fingerprint) != cert.NormalizeFingerprint(b.SHA1) {
		return "", fmt.Errorf("回查失败: 域名 %s 的证书指纹仍是 %s,期望 %s",
			p.target.Domain, remote.fingerprint, b.SHA1)
	}

	logger.L().Info().
		Str("domain", p.target.Domain).
		Str("cert_name", remote.name).
		Str("fingerprint", remote.fingerprint).
		Msg("回查确认证书已生效")
	return fmt.Sprintf("CertName=%s 指纹=%s", remote.name, remote.fingerprint), nil
}

type cdnRemoteCert struct {
	id          int64
	name        string
	fingerprint string
}

func (p *CDN) remoteCert() (*cdnRemoteCert, error) {
	req := &cdn.DescribeCdnSSLCertificateListRequest{
		DomainName: dara.String(p.target.Domain),
		PageSize:   dara.Int64(50),
	}
	resp, err := p.client.DescribeCdnSSLCertificateList(req)
	if err != nil {
		return nil, fmt.Errorf("查询 CDN 证书列表失败: %w", err)
	}
	if resp.Body == nil || resp.Body.CertificateListModel == nil || resp.Body.CertificateListModel.CertList == nil {
		return nil, nil
	}
	for _, item := range resp.Body.CertificateListModel.CertList.Cert {
		if item == nil {
			continue
		}
		return &cdnRemoteCert{
			id:          dara.Int64Value(item.CertId),
			name:        dara.StringValue(item.CertName),
			fingerprint: dara.StringValue(item.Fingerprint),
		}, nil
	}
	return nil, nil
}

func (p *CDN) sslProtocol() string {
	if p.target.SSLProtocol != "" {
		return p.target.SSLProtocol
	}
	return "on"
}
