package aliyun

import (
	"fmt"
	"strings"

	alb "github.com/alibabacloud-go/alb-20200616/v2/client"
	"github.com/alibabacloud-go/tea/dara"
	"github.com/wuvikr-go/cert-deploy/conf"
	"github.com/wuvikr-go/cert-deploy/internal/cert"
	"github.com/wuvikr-go/cert-deploy/internal/logger"
)

// matchALB 找出与证书域名匹配的 ALB 监听
//
// ALB 的监听本身不带域名,域名体现在转发规则的主机名条件里
func matchALB(opts Options, b *cert.Bundle, _ Hints) ([]Match, ScanStats, error) {
	client, err := alb.NewClient(newOpenAPIConfig(opts))
	if err != nil {
		return nil, ScanStats{}, fmt.Errorf("创建 ALB 客户端失败: %w", err)
	}

	lbResp, err := client.ListLoadBalancers(&alb.ListLoadBalancersRequest{MaxResults: dara.Int32(100)})
	if err != nil {
		return nil, ScanStats{}, fmt.Errorf("查询 ALB 实例失败: %w", err)
	}
	if lbResp.Body == nil || len(lbResp.Body.LoadBalancers) == 0 {
		logger.L().Info().Str("region", opts.Region).Msg("该地域没有 ALB 实例")
		return nil, ScanStats{}, nil
	}

	scanner := &albScanner{client: client, region: opts.Region, bundle: b}
	if err := scanner.scan(lbResp.Body.LoadBalancers); err != nil {
		return nil, ScanStats{}, err
	}

	instances := len(lbResp.Body.LoadBalancers)
	stats := ScanStats{
		Resources: instances,
		Detail: fmt.Sprintf("实例=%d 监听=%d 规则=%d 规则主机名=[%s]",
			instances, scanner.listeners, scanner.rules, strings.Join(scanner.hosts, " ")),
	}
	scanner.logWhyNoMatch(instances)
	return scanner.matches, stats, nil
}

// albScanner 逐个监听扫描 ALB 转发规则里的主机名
type albScanner struct {
	client *alb.Client
	region string
	bundle *cert.Bundle

	matches   []Match
	hosts     []string
	listeners int
	rules     int
}

// scan 遍历实例与监听,收集转发规则里的主机名
func (s *albScanner) scan(instances []*alb.ListLoadBalancersResponseBodyLoadBalancers) error {
	for _, lb := range instances {
		if lb == nil || dara.StringValue(lb.LoadBalancerId) == "" {
			continue
		}
		lbID := dara.StringValue(lb.LoadBalancerId)

		listenerResp, err := s.client.ListListeners(&alb.ListListenersRequest{
			LoadBalancerIds: []*string{dara.String(lbID)},
			MaxResults:      dara.Int32(100),
		})
		if err != nil {
			return fmt.Errorf("查询 ALB 监听失败: %w", err)
		}
		if listenerResp.Body == nil {
			continue
		}

		for _, listener := range listenerResp.Body.Listeners {
			if listener == nil || dara.StringValue(listener.ListenerId) == "" {
				continue
			}
			if err := s.scanListener(lbID, listener); err != nil {
				return err
			}
		}
	}
	return nil
}

// scanListener 扫描一个监听的转发规则,命中主机名时生成候选
func (s *albScanner) scanListener(lbID string, listener *alb.ListListenersResponseBodyListeners) error {
	listenerID := dara.StringValue(listener.ListenerId)
	s.listeners++

	ruleResp, err := s.client.ListRules(&alb.ListRulesRequest{
		LoadBalancerIds: []*string{dara.String(lbID)},
		ListenerIds:     []*string{dara.String(listenerID)},
		MaxResults:      dara.Int32(100),
	})
	if err != nil {
		return fmt.Errorf("查询 ALB 转发规则失败: %w", err)
	}
	if ruleResp.Body == nil {
		return nil
	}
	s.rules += len(ruleResp.Body.Rules)

	domain := s.matchedHost(ruleResp.Body.Rules)
	if domain == "" {
		return nil
	}

	s.matches = append(s.matches, Match{
		Type:   conf.TypeALB,
		Key:    fmt.Sprintf("%s:%s", conf.TypeALB, listenerID),
		Domain: domain,
		Detail: fmt.Sprintf("实例=%s 协议=%s 端口=%d",
			lbID, dara.StringValue(listener.ListenerProtocol), dara.Int32Value(listener.ListenerPort)),
		CurrentCert: s.currentCert(listenerID),
		MatchedBy:   matchedDomain(s.bundle, domain),
		Target: conf.Target{
			Type:       conf.TypeALB,
			ListenerID: listenerID,
			Region:     s.region,
		},
	})
	return nil
}

// matchedHost 记录规则里的所有主机名,返回第一个被证书覆盖的
func (s *albScanner) matchedHost(rules []*alb.ListRulesResponseBodyRules) string {
	for _, rule := range rules {
		if rule == nil {
			continue
		}
		for _, condition := range rule.RuleConditions {
			if condition == nil || condition.HostConfig == nil {
				continue
			}
			for _, v := range condition.HostConfig.Values {
				host := dara.StringValue(v)
				if host == "" {
					continue
				}
				s.hosts = append(s.hosts, host)
				if s.bundle.Covers(host) {
					return host
				}
			}
		}
	}
	return ""
}

// currentCert 查询监听当前绑定的证书
func (s *albScanner) currentCert(listenerID string) string {
	resp, err := s.client.ListListenerCertificates(&alb.ListListenerCertificatesRequest{
		ListenerId: dara.String(listenerID),
	})
	if err != nil || resp.Body == nil || len(resp.Body.Certificates) == 0 {
		return "未知"
	}

	ids := make([]string, 0, len(resp.Body.Certificates))
	for _, item := range resp.Body.Certificates {
		if item != nil {
			ids = append(ids, dara.StringValue(item.CertificateId))
		}
	}
	return strings.Join(ids, ", ")
}

// logWhyNoMatch 没有候选时说明卡在哪一步
func (s *albScanner) logWhyNoMatch(instances int) {
	if len(s.matches) > 0 {
		return
	}

	switch {
	case s.rules == 0:
		logger.L().Warn().
			Int("instances", instances).
			Int("listeners", s.listeners).
			Msg("ALB 监听上没有转发规则,无法按域名匹配")
	case len(s.hosts) == 0:
		logger.L().Warn().
			Int("rules", s.rules).
			Msg("ALB 转发规则里没有主机名条件(可能是路径或 Header 规则),无法按域名匹配")
	default:
		logger.L().Warn().
			Strs("hosts", s.hosts).
			Msg("ALB 转发规则里的主机名都不在证书覆盖范围内")
	}
}
