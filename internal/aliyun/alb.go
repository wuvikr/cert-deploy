package aliyun

import (
	"context"
	"fmt"

	alb "github.com/alibabacloud-go/alb-20200616/v2/client"
	"github.com/alibabacloud-go/tea/dara"
	"github.com/wuvikr-go/cert-deploy/conf"
	"github.com/wuvikr-go/cert-deploy/internal/cert"
	"github.com/wuvikr-go/cert-deploy/internal/logger"
)

// ALB 负责更新应用型负载均衡监听上的默认服务器证书
type ALB struct {
	client *alb.Client
	target conf.Target
	region string
	name   string
	center *CertCenter
	// appliedCertID 本次下发绑定的证书 ID,用于回查校验
	appliedCertID string
}

// NewALB 创建 ALB 部署目标
func NewALB(cfg *conf.Config, t conf.Target) (*ALB, error) {
	return newALB(cfg, t, Options{
		Region:          cfg.Region(t),
		AccessKeyID:     cfg.Aliyun.AccessKeyID,
		AccessKeySecret: cfg.Aliyun.AccessKeySecret,
		SecurityToken:   cfg.Aliyun.SecurityToken,
	})
}

// newALB 创建 ALB 部署目标,可指定客户端参数
func newALB(cfg *conf.Config, t conf.Target, opts Options) (*ALB, error) {
	client, err := alb.NewClient(newOpenAPIConfig(opts))
	if err != nil {
		return nil, fmt.Errorf("创建 ALB 客户端失败: %w", err)
	}

	center, err := newCertCenter(cfg, opts.Region, opts)
	if err != nil {
		return nil, err
	}

	return &ALB{
		client: client,
		target: t,
		region: opts.Region,
		name:   certName(cfg, t),
		center: center,
	}, nil
}

// Type 目标类型
func (p *ALB) Type() string { return conf.TypeALB }

// Key 目标唯一标识
func (p *ALB) Key() string { return p.target.Key() }

// Describe 目标描述
func (p *ALB) Describe() string {
	return fmt.Sprintf("ALB 监听 %s", p.target.ListenerID)
}

// Apply 更新监听的默认服务器证书
func (p *ALB) Apply(ctx context.Context, b *cert.Bundle) (string, error) {
	certID, err := p.certID(ctx, b)
	if err != nil {
		return "", err
	}

	p.appliedCertID = certID

	req := &alb.UpdateListenerAttributeRequest{
		ListenerId: dara.String(p.target.ListenerID),
		Certificates: []*alb.UpdateListenerAttributeRequestCertificates{
			{CertificateId: dara.String(certID)},
		},
	}
	if _, err := p.client.UpdateListenerAttribute(req); err != nil {
		logger.L().Error().Err(err).
			Str("listener_id", p.target.ListenerID).
			Msg("更新 ALB 监听证书失败")
		return "", fmt.Errorf("更新 ALB 监听证书失败: %w", err)
	}
	logger.L().Info().
		Str("listener_id", p.target.ListenerID).
		Str("cert_id", certID).
		Msg("ALB 监听证书已更新")
	return fmt.Sprintf("已更新 ALB 监听证书 CertId=%s", certID), nil
}

// Verify 回查 ALB 监听,确认已绑定上本次下发的证书
func (p *ALB) Verify(ctx context.Context, b *cert.Bundle) (string, error) {
	if p.appliedCertID == "" {
		return "", fmt.Errorf("回查失败: 没有记录本次下发的证书 ID")
	}

	resp, err := p.client.ListListenerCertificates(&alb.ListListenerCertificatesRequest{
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
func (p *ALB) certID(ctx context.Context, b *cert.Bundle) (string, error) {
	if p.target.CertID != "" {
		return p.target.CertID, nil
	}
	return p.center.CertID(ctx, b, p.name)
}
