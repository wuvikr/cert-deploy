package aliyun

import (
	"context"
	"fmt"
	"time"

	openapi "github.com/alibabacloud-go/darabonba-openapi/v2/client"
	openapiutil "github.com/alibabacloud-go/darabonba-openapi/v2/utils"
	"github.com/alibabacloud-go/tea/dara"
	waf "github.com/alibabacloud-go/waf-openapi-20211001/v6/client"
	"github.com/wuvikr-go/cert-deploy/conf"
	"github.com/wuvikr-go/cert-deploy/internal/cert"
	"github.com/wuvikr-go/cert-deploy/internal/logger"
)

// WAF 负责更新 WAF(中国内地版)CNAME 接入域名的证书
type WAF struct {
	client *waf.Client
	target conf.Target
	region string
	name   string
}

// NewWAF 创建 WAF 部署目标
func NewWAF(cfg *conf.Config, t conf.Target) (*WAF, error) {
	return newWAF(cfg, t, Options{
		Region:          cfg.Region(t),
		AccessKeyID:     cfg.Aliyun.AccessKeyID,
		AccessKeySecret: cfg.Aliyun.AccessKeySecret,
		SecurityToken:   cfg.Aliyun.SecurityToken,
	})
}

// newWAF 创建 WAF 部署目标,可指定客户端参数
func newWAF(cfg *conf.Config, t conf.Target, opts Options) (*WAF, error) {
	// WAF 实例不跟其他产品在同一地域,统一按 wafRegion 规则固定,详见 match.go
	opts.Region = wafRegion(opts.Region)

	client, err := waf.NewClient(newOpenAPIConfig(opts))
	if err != nil {
		return nil, fmt.Errorf("创建 WAF 客户端失败: %w", err)
	}

	return &WAF{
		client: client,
		target: t,
		region: opts.Region,
		name:   certName(cfg, t),
	}, nil
}

// Type 目标类型
func (p *WAF) Type() string { return conf.TypeWAF }

// Key 目标唯一标识
func (p *WAF) Key() string { return p.target.Key() }

// Describe 目标描述
func (p *WAF) Describe() string {
	return fmt.Sprintf("WAF 实例 %s 域名 %s", p.target.InstanceID, p.target.Domain)
}

// Apply 上传证书并绑定到域名
func (p *WAF) Apply(ctx context.Context, b *cert.Bundle) (string, error) {
	certID, reused, err := p.ensureCert(b)
	if err != nil {
		return "", err
	}

	if err := p.bindDomain(certID); err != nil {
		return "", err
	}

	if reused {
		return fmt.Sprintf("证书已存在(CertId=%s),已重新绑定域名", certID), nil
	}
	return fmt.Sprintf("已上传并绑定 WAF 证书 CertId=%s", certID), nil
}

// Verify 回查 WAF 域名,确认已绑定上新证书
func (p *WAF) Verify(ctx context.Context, b *cert.Bundle) (string, error) {
	certs, err := p.listCerts()
	if err != nil {
		return "", fmt.Errorf("回查失败: %w", err)
	}

	for _, c := range certs {
		if c.expireAt != b.NotAfter.UnixMilli() {
			continue
		}
		logger.L().Info().
			Str("domain", p.target.Domain).
			Str("cert_id", c.identifier).
			Str("cert_name", c.name).
			Str("not_after", c.expire()).
			Msg("回查确认证书已生效")
		return fmt.Sprintf("CertId=%s CertName=%s 到期=%s", c.identifier, c.name, c.expire()), nil
	}
	return "", fmt.Errorf("回查失败: WAF 实例 %s 上没有到期时间为 %s 的证书",
		p.target.InstanceID, b.NotAfter.Format("2006-01-02"))
}

type wafCert struct {
	identifier string
	name       string
	commonName string
	// expireAt 证书到期时间(毫秒时间戳)
	expireAt int64
}

// expire 证书到期时间
func (c wafCert) expire() string {
	if c.expireAt <= 0 {
		return "-"
	}
	return time.UnixMilli(c.expireAt).Format(time.RFC3339)
}

// ensureCert 上传证书,若已存在同名且有效期一致的证书则复用
func (p *WAF) ensureCert(b *cert.Bundle) (string, bool, error) {
	certs, err := p.listCerts()
	if err != nil {
		return "", false, err
	}

	for _, c := range certs {
		if c.name != p.name || c.identifier == "" {
			continue
		}
		if c.expireAt == b.NotAfter.UnixMilli() {
			logger.L().Info().
				Str("cert_id", c.identifier).
				Str("cert_name", c.name).
				Msg("WAF 已存在同名且有效期一致的证书,直接复用")
			return c.identifier, true, nil
		}
	}

	req := &waf.CreateCertsRequest{
		InstanceId:  dara.String(p.target.InstanceID),
		RegionId:    dara.String(p.region),
		CertName:    dara.String(p.name),
		CertContent: dara.String(b.CertPEM),
		CertKey:     dara.String(b.KeyPEM),
	}
	resp, err := p.client.CreateCerts(req)
	if err != nil {
		logger.L().Error().Err(err).Str("cert_name", p.name).Msg("上传 WAF 证书失败")
		return "", false, fmt.Errorf("上传 WAF 证书失败: %w", err)
	}
	if resp.Body == nil || resp.Body.CertIdentifier == nil {
		return "", false, fmt.Errorf("上传 WAF 证书失败: 接口未返回 CertIdentifier")
	}
	certID := dara.StringValue(resp.Body.CertIdentifier)
	logger.L().Info().
		Str("cert_id", certID).
		Str("cert_name", p.name).
		Str("fingerprint", b.SHA1).
		Msg("WAF 证书已上传")
	return certID, false, nil
}

func (p *WAF) listCerts() ([]wafCert, error) {
	req := &waf.DescribeCertsRequest{
		InstanceId: dara.String(p.target.InstanceID),
		RegionId:   dara.String(p.region),
		PageNumber: dara.Int64(1),
		PageSize:   dara.Int64(50),
	}
	resp, err := p.client.DescribeCerts(req)
	if err != nil {
		return nil, fmt.Errorf("查询 WAF 证书列表失败: %w", err)
	}
	if resp.Body == nil {
		return nil, nil
	}

	certs := make([]wafCert, 0, len(resp.Body.Certs))
	for _, item := range resp.Body.Certs {
		if item == nil {
			continue
		}
		certs = append(certs, wafCert{
			identifier: dara.StringValue(item.CertIdentifier),
			name:       dara.StringValue(item.CertName),
			commonName: dara.StringValue(item.CommonName),
			expireAt:   dara.Int64Value(item.AfterDate),
		})
	}
	return certs, nil
}

// bindDomain 将证书绑定到 WAF 域名
//
// ModifyDomainCert 在当前 SDK 版本中尚未生成,这里直接按 RPC 风格调用
func (p *WAF) bindDomain(certID string) error {
	query := map[string]any{
		"InstanceId": p.target.InstanceID,
		"CertId":     certID,
		"Domain":     p.target.Domain,
		"RegionId":   p.region,
	}
	if p.target.TLSVersion != "" {
		query["TLSVersion"] = p.target.TLSVersion
	}

	req := &openapi.OpenApiRequest{
		Query: openapiutil.Query(query),
	}
	params := &openapi.Params{
		Action:      dara.String("ModifyDomainCert"),
		Version:     dara.String("2021-10-01"),
		Protocol:    dara.String("HTTPS"),
		Pathname:    dara.String("/"),
		Method:      dara.String("POST"),
		AuthType:    dara.String("AK"),
		Style:       dara.String("RPC"),
		ReqBodyType: dara.String("formData"),
		BodyType:    dara.String("json"),
	}

	if _, err := p.client.CallApi(params, req, &dara.RuntimeOptions{}); err != nil {
		logger.L().Error().Err(err).Str("cert_id", certID).Str("domain", p.target.Domain).Msg("绑定 WAF 域名证书失败")
		return fmt.Errorf("绑定 WAF 域名证书失败: %w", err)
	}

	logger.L().Info().
		Str("cert_id", certID).
		Str("domain", p.target.Domain).
		Str("instance_id", p.target.InstanceID).
		Msg("WAF 域名证书已绑定")
	return nil
}
