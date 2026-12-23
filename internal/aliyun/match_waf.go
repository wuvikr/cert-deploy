package aliyun

import (
	"fmt"
	"time"

	"github.com/alibabacloud-go/tea/dara"
	waf "github.com/alibabacloud-go/waf-openapi-20211001/v6/client"
	"github.com/wuvikr-go/cert-deploy/conf"
	"github.com/wuvikr-go/cert-deploy/internal/cert"
	"github.com/wuvikr-go/cert-deploy/internal/logger"
)

const (
	wafRegionCN   = "cn-hangzhou"
	wafRegionIntl = "ap-southeast-1"
)

// WAF 地域
//
// WAF 3.0 的实例不跟其他云产品放在同一个地域:
//   - 中国内地实例固定在 cn-hangzhou
//   - 非中国内地实例固定在 ap-southeast-1
//
// 因此这里不跟随配置的地域,而是按上面的规则固定,否则用 cn-shanghai 去查会查不到实例
func wafRegion(configured string) string {
	if configured == wafRegionIntl {
		return wafRegionIntl
	}
	return wafRegionCN
}

// matchWAF 找出与证书域名匹配的 WAF 域名
func matchWAF(opts Options, b *cert.Bundle, _ Hints) ([]Match, ScanStats, error) {
	opts.Region = wafRegion(opts.Region)
	client, err := waf.NewClient(newOpenAPIConfig(opts))
	if err != nil {
		return nil, ScanStats{}, fmt.Errorf("创建 WAF 客户端失败: %w", err)
	}

	instanceResp, err := client.DescribeInstance(&waf.DescribeInstanceRequest{
		RegionId: dara.String(opts.Region),
	})
	if err != nil {
		return nil, ScanStats{}, fmt.Errorf("查询 WAF 实例失败: %w", err)
	}
	if instanceResp.Body == nil || dara.StringValue(instanceResp.Body.InstanceId) == "" {
		logger.L().Info().
			Str("region", opts.Region).
			Msg("该地域没有 WAF 实例")
		return nil, ScanStats{}, nil
	}
	instanceID := dara.StringValue(instanceResp.Body.InstanceId)

	domainResp, err := client.DescribeDomains(&waf.DescribeDomainsRequest{
		InstanceId: dara.String(instanceID),
		RegionId:   dara.String(opts.Region),
		PageNumber: dara.Int64(1),
		PageSize:   dara.Int64(100),
	})
	if err != nil {
		return nil, ScanStats{}, fmt.Errorf("查询 WAF 域名失败: %w", err)
	}
	if domainResp.Body == nil {
		return nil, ScanStats{}, nil
	}

	matches := make([]Match, 0)
	domainCount := len(domainResp.Body.Domains)
	for _, item := range domainResp.Body.Domains {
		if item == nil {
			continue
		}
		domain := dara.StringValue(item.Domain)
		if domain == "" || !b.Covers(domain) {
			continue
		}

		currentCert, upToDate := wafCurrentCert(client, instanceID, opts.Region, domain, b)
		matches = append(matches, Match{
			Type:        conf.TypeWAF,
			Key:         fmt.Sprintf("%s:%s:%s", conf.TypeWAF, instanceID, domain),
			Domain:      domain,
			Detail:      dara.StringValue(item.Cname),
			CurrentCert: currentCert,
			UpToDate:    upToDate,
			MatchedBy:   matchedDomain(b, domain),
			Target: conf.Target{
				Type:       conf.TypeWAF,
				InstanceID: instanceID,
				Domain:     domain,
				Region:     opts.Region,
			},
		})
	}

	stats := ScanStats{
		Resources: domainCount,
		Detail:    fmt.Sprintf("实例=%s 域名=%d", instanceID, domainCount),
	}
	if domainCount > 0 && len(matches) == 0 {
		logger.L().Warn().
			Str("instance_id", instanceID).
			Int("domains", domainCount).
			Msg("WAF 已接入的域名都不在证书覆盖范围内")
	}
	return matches, stats, nil
}

// wafCurrentCert 查询 WAF 域名当前使用的证书,并判断是否已是本地证书
func wafCurrentCert(client *waf.Client, instanceID, region, domain string, b *cert.Bundle) (string, bool) {
	resp, err := client.DescribeCerts(&waf.DescribeCertsRequest{
		InstanceId: dara.String(instanceID),
		RegionId:   dara.String(region),
		Domain:     dara.String(domain),
		PageNumber: dara.Int64(1),
		PageSize:   dara.Int64(50),
	})
	if err != nil || resp.Body == nil {
		return "未知", false
	}
	for _, item := range resp.Body.Certs {
		if item == nil {
			continue
		}
		expire := "-"
		after := dara.Int64Value(item.AfterDate)
		if after > 0 {
			expire = time.UnixMilli(after).Format("2006-01-02")
		}
		return fmt.Sprintf("%s 到期=%s", dara.StringValue(item.CertName), expire), after == b.NotAfter.UnixMilli()
	}
	return "未绑定证书", false
}
