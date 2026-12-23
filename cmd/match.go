package cmd

import (
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/spf13/cobra"
	"github.com/wuvikr-go/cert-deploy/conf"
	"github.com/wuvikr-go/cert-deploy/internal/aliyun"
	"github.com/wuvikr-go/cert-deploy/internal/cert"
	"github.com/wuvikr-go/cert-deploy/internal/logger"
)

// stdout 候选列表与执行结果的输出位置,测试里会替换
var stdout io.Writer = os.Stdout

// matchAll 资源匹配函数,测试里会替换
var matchAll = func(opts aliyun.Options, b *cert.Bundle, products []string, hints aliyun.Hints) ([]aliyun.Match, map[string]aliyun.ScanStats, error) {
	return aliyun.MatchAll(opts, b, products, hints)
}

// newMatchCommand 创建 match 子命令
func newMatchCommand() *cobra.Command {
	var (
		configPath string
		products   []string
		targets    []string
	)

	cmd := &cobra.Command{
		Use:   "match",
		Short: "按证书域名找出云端等待替换证书的资源",
		Long:  "读取本地证书的域名(主体与扩展),在阿里云的 CDN、WAF、OSS、CLB、ALB 里反查匹配的资源,只读不做任何变更。",
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, bundle, err := loadConfigAndCert(configPath)
			if err != nil {
				return err
			}

			matches, err := matchTargets(cfg, bundle, products, targets)
			if err != nil {
				return err
			}
			printMatches(filterMatches(matches, targets), isJSONLog(cfg.Log.Format))
			return nil
		},
	}

	cmd.Flags().StringVarP(&configPath, "config", "c", defaultConfigPath, "配置文件路径")
	cmd.Flags().StringSliceVar(&products, "type", nil, "只匹配指定类型(--types 的简写)")
	cmd.Flags().StringSliceVar(&products, "types", nil, "只匹配指定类型,如 cdn,waf")
	cmd.Flags().StringSliceVar(&targets, "targets", nil, "只匹配指定目标,如 oss:syncxjpchina:syncxjpchina.smartee.cn")

	return cmd
}

// ossBuckets 从完整标识里取出要扫描的 Bucket
//
// 形如 oss:<bucket>:<domain> 的完整标识可以直接定位到 Bucket,
// 避免为了替换一个域名而扫描账号下所有 Bucket
func ossBuckets(selectors []string) []string {
	var buckets []string

	for _, selector := range selectors {
		product, rest, ok := strings.Cut(strings.TrimSpace(selector), ":")
		if !ok || !strings.EqualFold(product, conf.TypeOSS) {
			continue
		}
		bucket, _, ok := strings.Cut(rest, ":")
		if !ok || bucket == "" {
			continue
		}
		buckets = append(buckets, bucket)
	}
	return buckets
}

// filterMatches 按选择器过滤匹配结果,selectors 为空时保留全部
func filterMatches(matches []aliyun.Match, selectors []string) []aliyun.Match {
	if len(selectors) == 0 {
		return matches
	}

	filtered := make([]aliyun.Match, 0, len(matches))
	for _, m := range matches {
		if conf.KeyMatched(m.Key, selectors) {
			filtered = append(filtered, m)
		}
	}
	return filtered
}

// isJSONLog 判断是否为 JSON 日志格式
func isJSONLog(format string) bool {
	return strings.EqualFold(strings.TrimSpace(format), logger.FormatJSON)
}

// loadConfigAndCert 加载配置与证书并初始化日志
func loadConfigAndCert(configPath string) (*conf.Config, *cert.Bundle, error) {
	cfg, err := conf.Load(configPath)
	if err != nil {
		return nil, nil, err
	}

	logger.Init(logger.Options{
		Level:  cfg.Log.Level,
		Format: cfg.Log.Format,
		Caller: cfg.Log.Caller,
	})
	logger.L().Info().Str("config", configPath).Msg("配置加载完成")

	bundle, err := cert.Load(cfg.Cert)
	if err != nil {
		return nil, nil, err
	}
	logger.L().Info().
		Str("certificate", bundle.Leaf.Subject.CommonName).
		Strs("domains", bundle.Domains()).
		Str("not_after", bundle.NotAfter.Format("2006-01-02")).
		Msg("证书域名")

	return cfg, bundle, nil
}

// matchTargets 按证书域名匹配各产品资源
func matchTargets(cfg *conf.Config, bundle *cert.Bundle, products, selectors []string) ([]aliyun.Match, error) {
	scanned := products
	if len(scanned) == 0 {
		scanned = aliyun.MatchProducts()
	}
	opts := aliyun.Options{
		Region:          cfg.Aliyun.Region,
		AccessKeyID:     cfg.Aliyun.AccessKeyID,
		AccessKeySecret: cfg.Aliyun.AccessKeySecret,
		SecurityToken:   cfg.Aliyun.SecurityToken,
	}

	matches, stats, err := matchAll(opts, bundle, products, aliyun.Hints{Buckets: ossBuckets(selectors)})
	if err != nil {
		return nil, err
	}

	logger.L().Info().Int("count", len(matches)).Msg("匹配完成")
	printProductSummary(matches, scanned, stats, isJSONLog(cfg.Log.Format))
	return matches, nil
}

// loadCandidates 收集候选目标:按证书域名反查到的资源,加上配置里显式指定的目标
func loadCandidates(configPath string, products, selectors []string) (*conf.Config, []aliyun.Match, error) {
	cfg, bundle, err := loadConfigAndCert(configPath)
	if err != nil {
		return nil, nil, err
	}

	matches, err := matchTargets(cfg, bundle, products, selectors)
	if err != nil {
		return nil, nil, err
	}

	matches = filterMatches(matches, selectors)
	if len(selectors) > 0 {
		logger.L().Info().
			Int("count", len(matches)).
			Strs("selectors", selectors).
			Msg("按 --targets 过滤匹配结果")
	}

	candidates := slices.Concat(matches, configCandidates(cfg, products, selectors, matches))
	printMatches(candidates, isJSONLog(cfg.Log.Format))
	return cfg, candidates, nil
}

// buildPrepared 按选中的候选构造待执行的目标
func buildPrepared(cfg *conf.Config, chosen []aliyun.Match) (*prepared, error) {
	targets := make([]conf.Target, 0, len(chosen))
	for _, m := range chosen {
		targets = append(targets, m.Target)
	}

	providers, err := aliyun.BuildProviders(cfg, targets)
	if err != nil {
		return nil, err
	}
	bundles, err := loadBundles(cfg, targets)
	if err != nil {
		return nil, err
	}
	warnDomainMismatch(targets, bundles)

	logger.L().Info().Int("count", len(targets)).Msg("已选择目标")
	return &prepared{cfg: cfg, targets: targets, providers: providers, bundles: bundles}, nil
}

// prepareCandidates 收集候选并等待用户手动选择
//
// 必须交互选择,没有直接下发的入口
func prepareCandidates(configPath string, products, selectors []string) (*prepared, error) {
	cfg, candidates, err := loadCandidates(configPath, products, selectors)
	if err != nil {
		return nil, err
	}

	// 只在待替换的资源里做选择,已是最新的一致跳过
	pending, _ := splitMatches(candidates)
	if len(pending) == 0 {
		return nil, errNoPending(candidates)
	}

	chosen, err := selectMatches(groupMatches(pending))
	if err != nil {
		return nil, err
	}
	return buildPrepared(cfg, chosen)
}

// errNoPending 没有待替换目标时的错误
func errNoPending(candidates []aliyun.Match) error {
	if len(candidates) > 0 {
		return fmt.Errorf("匹配到的资源都已是最新证书,无需替换")
	}
	return fmt.Errorf("没有待替换的目标")
}

// configCandidates 把配置里显式指定、且没被反查到的目标也列为候选
func configCandidates(cfg *conf.Config, products, selectors []string, matched []aliyun.Match) []aliyun.Match {
	seen := make(map[string]struct{}, len(matched))
	for _, m := range matched {
		seen[m.Key] = struct{}{}
	}

	candidates := make([]aliyun.Match, 0, len(cfg.Targets))
	for _, t := range cfg.SelectTargets(products, selectors) {
		if !t.IsEnabled() {
			continue
		}
		if _, ok := seen[t.Key()]; ok {
			continue
		}

		candidates = append(candidates, aliyun.Match{
			Type:        t.Type,
			Key:         t.Key(),
			Domain:      t.Domain,
			Detail:      "配置里显式指定",
			CurrentCert: "未查询(无法按域名反查的资源)",
			Target:      t,
		})
	}
	return candidates
}
