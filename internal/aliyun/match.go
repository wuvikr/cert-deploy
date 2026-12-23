// Package aliyun 封装各云产品的证书部署与按证书域名反查资源的能力。
package aliyun

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/wuvikr-go/cert-deploy/conf"
	"github.com/wuvikr-go/cert-deploy/internal/cert"
	"github.com/wuvikr-go/cert-deploy/internal/logger"
)

// Match 一个与证书域名匹配、等待替换证书的资源
type Match struct {
	// Type 目标类型
	Type string
	// Key 与配置一致的标识
	Key string
	// Domain 资源上的域名
	Domain string
	// Detail 补充说明
	Detail string
	// CurrentCert 云端当前证书的描述
	CurrentCert string
	// UpToDate 云端证书与本地证书一致,无需替换
	UpToDate bool
	// MatchedBy 命中的证书域名
	MatchedBy string
	// Target 可直接用于下发
	Target conf.Target
}

// Hints 匹配时用来缩小范围的提示
type Hints struct {
	// Buckets 只扫描这些 OSS Bucket,为空时扫描全部
	Buckets []string
}

// ScanStats 单个产品的扫描统计,用来说明为什么没有匹配结果
type ScanStats struct {
	// Resources 扫描到的资源数量(域名、实例、监听等)
	Resources int
	// Detail 补充说明,例如 ALB 规则里的主机名
	Detail string
}

// MatchFunc 按证书域名匹配某一类资源的函数
type MatchFunc func(Options, *cert.Bundle, Hints) ([]Match, ScanStats, error)

// matchFuncs 支持按域名匹配的产品
var matchFuncs = map[string]MatchFunc{
	conf.TypeCDN: matchCDN,
	conf.TypeWAF: matchWAF,
	conf.TypeOSS: matchOSS,
	conf.TypeCLB: matchCLB,
	conf.TypeALB: matchALB,
}

// MatchProducts 返回支持按域名匹配的产品列表,顺序即匹配顺序
//
// NLB 不在其中:它是四层负载均衡,监听和证书都不带域名字段,域名只存在于 DNS 解析里
func MatchProducts() []string {
	return []string{conf.TypeCDN, conf.TypeWAF, conf.TypeOSS, conf.TypeCLB, conf.TypeALB}
}

// MatchAll 按证书域名在多个产品里匹配等待替换的资源
//
// products 为空时匹配全部支持的产品;单个产品失败只告警跳过,不影响其他产品。
// 返回的 stats 以产品名为键,记录每个产品扫描到了什么。
func MatchAll(opts Options, b *cert.Bundle, products []string, hints Hints) ([]Match, map[string]ScanStats, error) {
	wanted := make(map[string]struct{}, len(products))
	for _, p := range products {
		wanted[strings.ToLower(strings.TrimSpace(p))] = struct{}{}
	}

	var matches []Match
	stats := make(map[string]ScanStats, len(matchFuncs))

	for _, product := range MatchProducts() {
		if len(wanted) > 0 {
			if _, ok := wanted[product]; !ok {
				continue
			}
		}

		match, ok := matchFuncs[product]
		if !ok {
			continue
		}

		logger.L().Info().Str("type", product).Str("region", opts.Region).Msg("开始匹配")

		found, productStats, err := match(opts, b, hints)
		if err != nil {
			logger.L().Warn().Err(err).Str("type", product).Msg("匹配失败,已跳过该产品")
			continue
		}

		stats[product] = productStats
		logger.L().Info().
			Str("type", product).
			Int("count", len(found)).
			Str("scanned", productStats.Detail).
			Msg("匹配完成")
		matches = append(matches, found...)
	}
	return matches, stats, nil
}

// formatCertDates 把 OSS 返回的证书有效期格式化成日期区间
func formatCertDates(start, end string) string {
	const layout = "Jan 2 15:04:05 2006 MST"

	format := func(v string) string {
		if v == "" {
			return "-"
		}
		t, err := time.Parse(layout, v)
		if err != nil {
			return v
		}
		return t.Format("2006-01-02")
	}
	return fmt.Sprintf("%s ~ %s", format(start), format(end))
}

// matchedDomain 返回命中的证书域名
func matchedDomain(b *cert.Bundle, host string) string {
	domains := b.Domains()
	if slices.Contains(domains, host) {
		return host
	}
	if len(domains) > 0 {
		return domains[0]
	}
	return ""
}
