package aliyun

import (
	"fmt"
	"slices"
	"time"

	slb "github.com/alibabacloud-go/slb-20140515/v4/client"
	"github.com/alibabacloud-go/tea/dara"
	"github.com/wuvikr-go/cert-deploy/conf"
	"github.com/wuvikr-go/cert-deploy/internal/cert"
	"github.com/wuvikr-go/cert-deploy/internal/logger"
)

// matchCLB 找出与证书域名匹配的 CLB 监听
//
// CLB 的 HTTPS 监听有两类证书:
//   - 监听默认证书:控制台里的「默认域名」,域名取自证书本身的 CN 与 SAN
//   - 扩展域名:每个扩展域名单独绑定一张证书,域名来自 DescribeDomainExtensions
//
// 两类都会匹配,下发时按 Target.DomainExtensionID 区分改哪一张
func matchCLB(opts Options, b *cert.Bundle, _ Hints) ([]Match, ScanStats, error) {
	client, err := slb.NewClient(newOpenAPIConfig(opts))
	if err != nil {
		return nil, ScanStats{}, fmt.Errorf("创建 CLB 客户端失败: %w", err)
	}

	lbs, err := listCLBInstances(client, opts.Region)
	if err != nil {
		return nil, ScanStats{}, err
	}
	if len(lbs) == 0 {
		logger.L().Info().Str("region", opts.Region).Msg("该地域没有 CLB 实例")
		return nil, ScanStats{}, nil
	}

	certs, err := listCLBServerCertificates(client, opts.Region)
	if err != nil {
		return nil, ScanStats{}, err
	}

	scanner := &clbScanner{client: client, region: opts.Region, bundle: b, certs: certs}
	for _, lb := range lbs {
		ports, err := clbListenerPorts(client, opts.Region, lb.id)
		if err != nil {
			logger.L().Warn().Err(err).Str("load_balancer_id", lb.id).Msg("查询 CLB 监听端口失败,已跳过")
			continue
		}
		for _, port := range ports {
			scanner.scanListener(lb, port)
		}
	}

	stats := ScanStats{
		Resources: len(scanner.scanned),
		Detail:    fmt.Sprintf("实例=%d 监听=%d 域名=%d", len(lbs), scanner.listeners, len(scanner.scanned)),
	}
	if len(scanner.scanned) > 0 && len(scanner.matches) == 0 {
		logger.L().Warn().
			Int("domains", len(scanner.scanned)).
			Strs("scanned", scanner.scanned).
			Msg("CLB 上的域名都不在证书覆盖范围内")
	}
	return scanner.matches, stats, nil
}

// clbScanner 逐个监听扫描 CLB 上的域名并收集匹配结果
type clbScanner struct {
	client *slb.Client
	region string
	bundle *cert.Bundle
	certs  map[string]clbCert

	matches   []Match
	scanned   []string
	listeners int
}

// scanListener 扫描一个监听端口:扩展域名与监听默认证书都要看
func (s *clbScanner) scanListener(lb clbInstance, port int32) {
	attr, err := s.client.DescribeLoadBalancerHTTPSListenerAttribute(&slb.DescribeLoadBalancerHTTPSListenerAttributeRequest{
		RegionId:       dara.String(s.region),
		LoadBalancerId: dara.String(lb.id),
		ListenerPort:   dara.Int32(port),
	})
	if err != nil {
		// 非 HTTPS 监听没有证书,直接跳过
		return
	}
	s.listeners++

	s.scanExtensions(lb, port)
	if attr.Body != nil {
		s.scanDefaultCert(lb, port, dara.StringValue(attr.Body.ServerCertificateId))
	}
}

// scanExtensions 匹配扩展域名,每个扩展域名单独绑定一张证书
func (s *clbScanner) scanExtensions(lb clbInstance, port int32) {
	resp, err := s.client.DescribeDomainExtensions(&slb.DescribeDomainExtensionsRequest{
		RegionId:       dara.String(s.region),
		LoadBalancerId: dara.String(lb.id),
		ListenerPort:   dara.Int32(port),
	})
	if err != nil || resp.Body == nil || resp.Body.DomainExtensions == nil {
		return
	}

	for _, ext := range resp.Body.DomainExtensions.DomainExtension {
		if ext == nil {
			continue
		}
		domain := dara.StringValue(ext.Domain)
		if domain == "" {
			continue
		}
		s.scanned = append(s.scanned, domain)
		if !s.bundle.Covers(domain) {
			continue
		}

		certID := dara.StringValue(ext.ServerCertificateId)
		current, upToDate := clbCurrentCert(s.certs, certID, s.bundle)
		s.matches = append(s.matches, Match{
			Type:        conf.TypeCLB,
			Key:         fmt.Sprintf("%s:%s:%d", conf.TypeCLB, lb.id, port),
			Domain:      domain,
			Detail:      fmt.Sprintf("实例=%s 端口=%d 扩展域名=%s", lb.id, port, domain),
			CurrentCert: current,
			UpToDate:    upToDate,
			MatchedBy:   matchedDomain(s.bundle, domain),
			Target: conf.Target{
				Type:              conf.TypeCLB,
				LoadBalancerID:    lb.id,
				ListenerPort:      int(port),
				DomainExtensionID: dara.StringValue(ext.DomainExtensionId),
				Region:            s.region,
			},
		})
	}
}

// scanDefaultCert 匹配监听默认证书,域名取自证书的 CN 与 SAN
//
// 默认证书覆盖的域名可能有多个,命中第一个就够:一个监听只需要换一次默认证书
func (s *clbScanner) scanDefaultCert(lb clbInstance, port int32, certID string) {
	c, ok := s.certs[certID]
	if !ok {
		return
	}

	for _, domain := range c.domains() {
		s.scanned = append(s.scanned, domain)
		if !s.bundle.Covers(domain) {
			continue
		}

		current, upToDate := clbCurrentCert(s.certs, certID, s.bundle)
		s.matches = append(s.matches, Match{
			Type:        conf.TypeCLB,
			Key:         fmt.Sprintf("%s:%s:%d", conf.TypeCLB, lb.id, port),
			Domain:      domain,
			Detail:      fmt.Sprintf("实例=%s 端口=%d 默认证书", lb.id, port),
			CurrentCert: current,
			UpToDate:    upToDate,
			MatchedBy:   matchedDomain(s.bundle, domain),
			Target: conf.Target{
				Type:           conf.TypeCLB,
				LoadBalancerID: lb.id,
				ListenerPort:   int(port),
				Region:         s.region,
			},
		})
		return
	}
}

// clbInstance CLB 实例的简要信息
type clbInstance struct {
	id      string
	address string
}

// listCLBInstances 列出地域下的 CLB 实例
func listCLBInstances(client *slb.Client, region string) ([]clbInstance, error) {
	instances := make([]clbInstance, 0)

	for page := int32(1); page <= 10; page++ {
		resp, err := client.DescribeLoadBalancers(&slb.DescribeLoadBalancersRequest{
			RegionId:   dara.String(region),
			PageNumber: dara.Int32(page),
			PageSize:   dara.Int32(100),
		})
		if err != nil {
			return nil, fmt.Errorf("查询 CLB 实例失败: %w", err)
		}
		if resp.Body == nil || resp.Body.LoadBalancers == nil {
			break
		}

		for _, item := range resp.Body.LoadBalancers.LoadBalancer {
			if item == nil {
				continue
			}
			id := dara.StringValue(item.LoadBalancerId)
			if id == "" {
				continue
			}
			instances = append(instances, clbInstance{id: id, address: dara.StringValue(item.Address)})
		}

		if len(resp.Body.LoadBalancers.LoadBalancer) < 100 {
			break
		}
	}
	return instances, nil
}

// clbListenerPorts 查询实例的监听端口
func clbListenerPorts(client *slb.Client, region, lbID string) ([]int32, error) {
	resp, err := client.DescribeLoadBalancerAttribute(&slb.DescribeLoadBalancerAttributeRequest{
		RegionId:       dara.String(region),
		LoadBalancerId: dara.String(lbID),
	})
	if err != nil {
		return nil, err
	}
	if resp.Body == nil || resp.Body.ListenerPorts == nil {
		return nil, nil
	}

	ports := make([]int32, 0, len(resp.Body.ListenerPorts.ListenerPort))
	for _, port := range resp.Body.ListenerPorts.ListenerPort {
		if port == nil {
			continue
		}
		ports = append(ports, dara.Int32Value(port))
	}
	return ports, nil
}

// clbCert CLB 服务器证书的简要信息
type clbCert struct {
	name        string
	fingerprint string
	expire      int64
	commonName  string
	sans        []string
}

// domains 返回证书覆盖的域名(主体 + 扩展),已去重且保持顺序
func (c clbCert) domains() []string {
	domains := make([]string, 0, len(c.sans)+1)
	for _, d := range append([]string{c.commonName}, c.sans...) {
		if d != "" && !slices.Contains(domains, d) {
			domains = append(domains, d)
		}
	}
	return domains
}

// listCLBServerCertificates 列出地域下的服务器证书
//
// 该接口不支持分页,一次返回地域下的全部服务器证书
func listCLBServerCertificates(client *slb.Client, region string) (map[string]clbCert, error) {
	certs := make(map[string]clbCert)

	resp, err := client.DescribeServerCertificates(&slb.DescribeServerCertificatesRequest{
		RegionId: dara.String(region),
	})
	if err != nil {
		return nil, fmt.Errorf("查询 CLB 服务器证书失败: %w", err)
	}
	if resp.Body == nil || resp.Body.ServerCertificates == nil {
		return certs, nil
	}

	for _, item := range resp.Body.ServerCertificates.ServerCertificate {
		if item == nil {
			continue
		}
		id := dara.StringValue(item.ServerCertificateId)
		if id == "" {
			continue
		}
		cert := clbCert{
			name:        dara.StringValue(item.ServerCertificateName),
			fingerprint: dara.StringValue(item.Fingerprint),
			expire:      dara.Int64Value(item.ExpireTimeStamp),
			commonName:  dara.StringValue(item.CommonName),
		}
		if item.SubjectAlternativeNames != nil {
			for _, san := range item.SubjectAlternativeNames.SubjectAlternativeName {
				cert.sans = append(cert.sans, dara.StringValue(san))
			}
		}
		certs[id] = cert
	}
	return certs, nil
}

// clbCurrentCert 描述扩展域名当前绑定的证书,并判断是否已是本地证书
func clbCurrentCert(certs map[string]clbCert, certID string, b *cert.Bundle) (string, bool) {
	if certID == "" {
		return "未绑定证书", false
	}

	c, ok := certs[certID]
	if !ok {
		return fmt.Sprintf("CertId=%s", certID), false
	}

	expire := "-"
	if c.expire > 0 {
		expire = time.UnixMilli(c.expire).Format("2006-01-02")
	}

	upToDate := false
	if c.fingerprint != "" {
		upToDate = cert.NormalizeFingerprint(c.fingerprint) == cert.NormalizeFingerprint(b.SHA1) ||
			cert.NormalizeFingerprint(c.fingerprint) == cert.NormalizeFingerprint(b.SHA256)
	}
	return fmt.Sprintf("%s 指纹=%s 到期=%s", c.name, c.fingerprint, expire), upToDate
}
