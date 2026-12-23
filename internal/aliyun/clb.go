package aliyun

import (
	"context"
	"fmt"

	slb "github.com/alibabacloud-go/slb-20140515/v4/client"
	"github.com/alibabacloud-go/tea/dara"
	"github.com/wuvikr-go/cert-deploy/conf"
	"github.com/wuvikr-go/cert-deploy/internal/cert"
	"github.com/wuvikr-go/cert-deploy/internal/logger"
)

// CLB 负责更新传统型负载均衡(CLB)HTTPS 监听上的服务器证书
type CLB struct {
	client *slb.Client
	target conf.Target
	region string
	name   string
	// appliedCertID 本次下发绑定的证书 ID,用于回查校验
	appliedCertID string
}

// NewCLB 创建 CLB 部署目标
func NewCLB(cfg *conf.Config, t conf.Target) (*CLB, error) {
	return newCLB(cfg, t, Options{
		Region:          cfg.Region(t),
		AccessKeyID:     cfg.Aliyun.AccessKeyID,
		AccessKeySecret: cfg.Aliyun.AccessKeySecret,
		SecurityToken:   cfg.Aliyun.SecurityToken,
	})
}

// newCLB 创建 CLB 部署目标,可指定客户端参数
func newCLB(cfg *conf.Config, t conf.Target, opts Options) (*CLB, error) {
	client, err := slb.NewClient(newOpenAPIConfig(opts))
	if err != nil {
		return nil, fmt.Errorf("创建 CLB 客户端失败: %w", err)
	}

	return &CLB{
		client: client,
		target: t,
		region: opts.Region,
		name:   certName(cfg, t),
	}, nil
}

// Type 目标类型
func (p *CLB) Type() string { return conf.TypeCLB }

// Key 目标唯一标识
func (p *CLB) Key() string { return p.target.Key() }

// Describe 目标描述
func (p *CLB) Describe() string {
	if p.target.DomainExtensionID != "" {
		return fmt.Sprintf("CLB 实例 %s 监听端口 %d 扩展域名 %s",
			p.target.LoadBalancerID, p.target.ListenerPort, p.target.DomainExtensionID)
	}
	return fmt.Sprintf("CLB 实例 %s 监听端口 %d 默认证书", p.target.LoadBalancerID, p.target.ListenerPort)
}

// Apply 上传服务器证书并更新 HTTPS 监听
func (p *CLB) Apply(ctx context.Context, b *cert.Bundle) (string, error) {
	oldCertID, err := p.currentCertID()
	if err != nil {
		return "", err
	}

	uploadReq := &slb.UploadServerCertificateRequest{
		RegionId:              dara.String(p.region),
		ServerCertificate:     dara.String(b.CertPEM),
		PrivateKey:            dara.String(b.KeyPEM),
		ServerCertificateName: dara.String(p.name),
	}
	uploadResp, err := p.client.UploadServerCertificate(uploadReq)
	if err != nil {
		return "", fmt.Errorf("上传 CLB 服务器证书失败: %w", err)
	}
	if uploadResp.Body == nil || uploadResp.Body.ServerCertificateId == nil {
		return "", fmt.Errorf("上传 CLB 服务器证书失败: 接口未返回 ServerCertificateId")
	}
	certID := dara.StringValue(uploadResp.Body.ServerCertificateId)
	p.appliedCertID = certID
	logger.L().Info().
		Str("cert_id", certID).
		Str("cert_name", p.name).
		Str("fingerprint", b.SHA1).
		Msg("CLB 服务器证书已上传")

	// 扩展域名有自己的证书,只能改扩展域名;没有指定时才是监听默认证书
	if p.target.DomainExtensionID != "" {
		extReq := &slb.SetDomainExtensionAttributeRequest{
			RegionId:            dara.String(p.region),
			DomainExtensionId:   dara.String(p.target.DomainExtensionID),
			ServerCertificateId: dara.String(certID),
		}
		if _, err := p.client.SetDomainExtensionAttribute(extReq); err != nil {
			logger.L().Error().Err(err).
				Str("domain_extension_id", p.target.DomainExtensionID).
				Msg("更新 CLB 扩展域名证书失败")
			return "", fmt.Errorf("更新 CLB 扩展域名证书失败: %w", err)
		}

		logger.L().Info().
			Str("domain_extension_id", p.target.DomainExtensionID).
			Str("cert_id", certID).
			Str("previous_cert_id", oldCertID).
			Msg("CLB 扩展域名证书已更新")
		return fmt.Sprintf("已更新 CLB 扩展域名证书 CertId=%s", certID), nil
	}

	setReq := &slb.SetLoadBalancerHTTPSListenerAttributeRequest{
		RegionId:            dara.String(p.region),
		LoadBalancerId:      dara.String(p.target.LoadBalancerID),
		ListenerPort:        dara.Int32(int32(p.target.ListenerPort)),
		ServerCertificateId: dara.String(certID),
		DryRun:              dara.Bool(false),
	}
	if _, err := p.client.SetLoadBalancerHTTPSListenerAttribute(setReq); err != nil {
		logger.L().Error().Err(err).
			Str("load_balancer_id", p.target.LoadBalancerID).
			Int("port", p.target.ListenerPort).
			Msg("更新 CLB HTTPS 监听证书失败")
		return "", fmt.Errorf("更新 CLB HTTPS 监听证书失败: %w", err)
	}

	logger.L().Info().
		Str("load_balancer_id", p.target.LoadBalancerID).
		Int("port", p.target.ListenerPort).
		Str("cert_id", certID).
		Str("previous_cert_id", oldCertID).
		Msg("CLB HTTPS 监听证书已更新")

	summary := fmt.Sprintf("已更新 CLB 监听证书 CertId=%s", certID)
	if oldCertID != "" && oldCertID != certID && p.target.CleanupOld {
		if err := p.deleteCert(oldCertID); err != nil {
			return summary, fmt.Errorf("清理旧证书失败: %w", err)
		}
		logger.L().Info().Str("cert_id", oldCertID).Msg("CLB 旧证书已删除")
		summary += fmt.Sprintf(",已删除旧证书 %s", oldCertID)
	}
	return summary, nil
}

// Verify 回查 CLB 监听,确认已绑定上本次下发的证书
func (p *CLB) Verify(ctx context.Context, b *cert.Bundle) (string, error) {
	if p.appliedCertID == "" {
		return "", fmt.Errorf("回查失败: 没有记录本次下发的证书 ID")
	}

	current, err := p.currentCertID()
	if err != nil {
		return "", fmt.Errorf("回查失败: %w", err)
	}
	if current != p.appliedCertID {
		return "", fmt.Errorf("回查失败: 监听绑定的证书仍是 %s,期望 %s", current, p.appliedCertID)
	}

	logger.L().Info().
		Str("load_balancer_id", p.target.LoadBalancerID).
		Int("port", p.target.ListenerPort).
		Str("cert_id", current).
		Msg("回查确认证书已生效")
	return fmt.Sprintf("ServerCertificateId=%s", current), nil
}

// currentCertID 读取当前绑定的服务器证书 ID
func (p *CLB) currentCertID() (string, error) {
	if p.target.DomainExtensionID != "" {
		return p.extensionCertID()
	}

	req := &slb.DescribeLoadBalancerHTTPSListenerAttributeRequest{
		RegionId:       dara.String(p.region),
		LoadBalancerId: dara.String(p.target.LoadBalancerID),
		ListenerPort:   dara.Int32(int32(p.target.ListenerPort)),
	}
	resp, err := p.client.DescribeLoadBalancerHTTPSListenerAttribute(req)
	if err != nil {
		return "", fmt.Errorf("查询 CLB HTTPS 监听配置失败: %w", err)
	}
	if resp.Body == nil {
		return "", nil
	}
	return dara.StringValue(resp.Body.ServerCertificateId), nil
}

// extensionCertID 读取扩展域名当前绑定的证书 ID
func (p *CLB) extensionCertID() (string, error) {
	resp, err := p.client.DescribeDomainExtensions(&slb.DescribeDomainExtensionsRequest{
		RegionId:       dara.String(p.region),
		LoadBalancerId: dara.String(p.target.LoadBalancerID),
		ListenerPort:   dara.Int32(int32(p.target.ListenerPort)),
	})
	if err != nil {
		return "", fmt.Errorf("查询 CLB 扩展域名失败: %w", err)
	}
	if resp.Body == nil || resp.Body.DomainExtensions == nil {
		return "", nil
	}

	for _, ext := range resp.Body.DomainExtensions.DomainExtension {
		if ext == nil {
			continue
		}
		if dara.StringValue(ext.DomainExtensionId) == p.target.DomainExtensionID {
			return dara.StringValue(ext.ServerCertificateId), nil
		}
	}
	return "", nil
}

func (p *CLB) deleteCert(certID string) error {
	req := &slb.DeleteServerCertificateRequest{
		RegionId:            dara.String(p.region),
		ServerCertificateId: dara.String(certID),
	}
	if _, err := p.client.DeleteServerCertificate(req); err != nil {
		return fmt.Errorf("删除 CLB 服务器证书 %s 失败: %w", certID, err)
	}
	return nil
}
