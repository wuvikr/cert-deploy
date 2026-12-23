package aliyun

import (
	"fmt"

	cdn "github.com/alibabacloud-go/cdn-20180510/v10/client"
	"github.com/alibabacloud-go/tea/dara"
	"github.com/wuvikr-go/cert-deploy/conf"
	"github.com/wuvikr-go/cert-deploy/internal/cert"
)

// matchCDN 找出与证书域名匹配的 CDN 加速域名
func matchCDN(opts Options, b *cert.Bundle, _ Hints) ([]Match, ScanStats, error) {
	client, err := cdn.NewClient(newOpenAPIConfig(opts))
	if err != nil {
		return nil, ScanStats{}, fmt.Errorf("创建 CDN 客户端失败: %w", err)
	}

	resp, err := client.DescribeUserDomains(&cdn.DescribeUserDomainsRequest{
		PageNumber: dara.Int32(1),
		PageSize:   dara.Int32(100),
	})
	if err != nil {
		return nil, ScanStats{}, fmt.Errorf("查询 CDN 域名失败: %w", err)
	}
	if resp.Body == nil || resp.Body.Domains == nil {
		return nil, ScanStats{}, nil
	}

	domains := resp.Body.Domains.PageData
	stats := ScanStats{Resources: len(domains), Detail: fmt.Sprintf("域名=%d", len(domains))}

	var matches []Match
	for _, item := range domains {
		if item == nil {
			continue
		}
		domain := dara.StringValue(item.DomainName)
		if domain == "" || !b.Covers(domain) {
			continue
		}

		currentCert, upToDate := cdnCurrentCert(client, domain, b)
		matches = append(matches, Match{
			Type:        conf.TypeCDN,
			Key:         fmt.Sprintf("%s:%s", conf.TypeCDN, domain),
			Domain:      domain,
			Detail:      dara.StringValue(item.Cname),
			CurrentCert: currentCert,
			UpToDate:    upToDate,
			MatchedBy:   matchedDomain(b, domain),
			Target: conf.Target{
				Type:   conf.TypeCDN,
				Domain: domain,
				Region: opts.Region,
			},
		})
	}
	return matches, stats, nil
}

// cdnCurrentCert 查询 CDN 域名当前绑定的证书,并判断是否已是本地证书
func cdnCurrentCert(client *cdn.Client, domain string, b *cert.Bundle) (string, bool) {
	resp, err := client.DescribeCdnSSLCertificateList(&cdn.DescribeCdnSSLCertificateListRequest{
		DomainName: dara.String(domain),
		PageSize:   dara.Int64(50),
	})
	if err != nil || resp.Body == nil || resp.Body.CertificateListModel == nil || resp.Body.CertificateListModel.CertList == nil {
		return "未知", false
	}

	for _, item := range resp.Body.CertificateListModel.CertList.Cert {
		if item == nil {
			continue
		}
		name := dara.StringValue(item.CertName)
		if name == "" {
			return "未绑定证书", false
		}
		fingerprint := dara.StringValue(item.Fingerprint)
		upToDate := cert.NormalizeFingerprint(fingerprint) == cert.NormalizeFingerprint(b.SHA1)
		return fmt.Sprintf("%s 指纹=%s", name, fingerprint), upToDate
	}
	return "未绑定证书", false
}
