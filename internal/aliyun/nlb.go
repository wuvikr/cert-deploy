package aliyun

import (
	"context"
	"fmt"

	nlb "github.com/alibabacloud-go/nlb-20220430/v2/client"
	"github.com/alibabacloud-go/tea/dara"
	"github.com/wuvikr-go/cert-deploy/conf"
	"github.com/wuvikr-go/cert-deploy/internal/cert"
	"github.com/wuvikr-go/cert-deploy/internal/logger"
)

// NLB 负责更新网络型负载均衡监听上的服务器证书
type NLB struct {
	client *nlb.Client
	target conf.Target
	region string
	name   string
	center *CertCenter
	// appliedCertID 本次下发绑定的证书 ID,用于回查校验
	appliedCertID string
}

// NewNLB 创建 NLB 部署目标
func NewNLB(cfg *conf.Config, t conf.Target) (*NLB, error) {
	return newNLB(cfg, t, Options{
		Region:          cfg.Region(t),
		AccessKeyID:     cfg.Aliyun.AccessKeyID,
		AccessKeySecret: cfg.Aliyun.AccessKeySecret,
		SecurityToken:   cfg.Aliyun.SecurityToken,
	})
}

// newNLB 创建 NLB 部署目标,可指定客户端参数
func newNLB(cfg *conf.Config, t conf.Target, opts Options) (*NLB, error) {
	client, err := nlb.NewClient(newOpenAPIConfig(opts))
	if err != nil {
		return nil, fmt.Errorf("创建 NLB 客户端失败: %w", err)
	}

	center, err := newCertCenter(cfg, opts.Region, opts)
	if err != nil {
		return nil, err
	}

	return &NLB{
		client: client,
		target: t,
		region: opts.Region,
		name:   certName(cfg, t),
		center: center,
	}, nil
}

// Type 目标类型
func (p *NLB) Type() string { return conf.TypeNLB }

// Key 目标唯一标识
func (p *NLB) Key() string { return p.target.Key() }

// Describe 目标描述
func (p *NLB) Describe() string {
	return fmt.Sprintf("NLB 监听 %s", p.target.ListenerID)
}

// Apply 更新监听的服务器证书
func (p *NLB) Apply(ctx context.Context, b *cert.Bundle) (string, error) {
	certID, err := p.certID(ctx, b)
	if err != nil {
		return "", err
	}

	p.appliedCertID = certID

	req := &nlb.UpdateListenerAttributeRequest{
		ListenerId:     dara.String(p.target.ListenerID),
		RegionId:       dara.String(p.region),
		CertificateIds: []*string{dara.String(certID)},
	}
	if _, err := p.client.UpdateListenerAttribute(req); err != nil {
		logger.L().Error().Err(err).
			Str("listener_id", p.target.ListenerID).
			Msg("更新 NLB 监听证书失败")
		return "", fmt.Errorf("更新 NLB 监听证书失败: %w", err)
	}
	logger.L().Info().
		Str("listener_id", p.target.ListenerID).
		Str("cert_id", certID).
		Msg("NLB 监听证书已更新")
	return fmt.Sprintf("已更新 NLB 监听证书 CertId=%s", certID), nil
}

// Verify 回查 NLB 监听,确认已绑定上本次下发的证书
func (p *NLB) Verify(ctx context.Context, b *cert.Bundle) (string, error) {
	if p.appliedCertID == "" {
		return "", fmt.Errorf("回查失败: 没有记录本次下发的证书 ID")
	}

	resp, err := p.client.ListListenerCertificates(&nlb.ListListenerCertificatesRequest{
		ListenerId: dara.String(p.target.ListenerID),
	})
	if err != nil {
		return "", fmt.Errorf("回查失败: %w", err)
	}
	if resp.Body == nil {
		return "", fmt.Errorf("回查失败: 监听 %s 没有绑定任何证书", p.target.ListenerID)
	}

	bound := make([]string, 0, len(resp.Body.Certificates))
	for _, item := range resp.Body.Certificates {
		if item == nil {
			continue
		}
		id := dara.StringValue(item.CertificateId)
		bound = append(bound, id)
		if id == p.appliedCertID {
			logger.L().Info().
				Str("listener_id", p.target.ListenerID).
				Str("cert_id", id).
				Msg("回查确认证书已生效")
			return fmt.Sprintf("CertId=%s", id), nil
		}
	}
	return "", fmt.Errorf("回查失败: 监听 %s 未绑定证书 %s,当前绑定 %v", p.target.ListenerID, p.appliedCertID, bound)
}

// certID 取配置中指定的证书 ID,未指定时上传到数字证书管理服务后再引用
func (p *NLB) certID(ctx context.Context, b *cert.Bundle) (string, error) {
	if p.target.CertID != "" {
		return p.target.CertID, nil
	}
	return p.center.CertID(ctx, b, p.name)
}
