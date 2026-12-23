package cmd

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/wuvikr-go/cert-deploy/conf"
	"github.com/wuvikr-go/cert-deploy/internal/aliyun"
	"github.com/wuvikr-go/cert-deploy/internal/cert"
	"github.com/wuvikr-go/cert-deploy/internal/deploy"
	"github.com/wuvikr-go/cert-deploy/internal/logger"
)

// defaultConfigPath 默认配置文件路径
const defaultConfigPath = "etc/cert.yaml"

// prepared 一次执行所需的全部数据
type prepared struct {
	cfg       *conf.Config
	targets   []conf.Target
	providers []deploy.Provider
	// bundles 每个目标使用的证书
	bundles map[string]*cert.Bundle
}

// warnDomainMismatch 目标域名不在证书覆盖范围内时告警
func warnDomainMismatch(targets []conf.Target, bundles map[string]*cert.Bundle) {
	for _, t := range targets {
		if t.Domain == "" {
			continue
		}
		b := bundles[t.Key()]
		if b == nil || b.Covers(t.Domain) {
			continue
		}
		logger.L().Warn().
			Str("target", t.Key()).
			Str("domain", t.Domain).
			Str("certificate", b.Leaf.Subject.CommonName).
			Strs("cert_domains", b.Leaf.DNSNames).
			Msg("目标域名不在证书覆盖范围内,下发后该域名会证书不匹配")
	}
}

// loadBundles 按目标加载证书,相同的证书文件只解析一次
func loadBundles(cfg *conf.Config, targets []conf.Target) (map[string]*cert.Bundle, error) {
	bundles := make(map[string]*cert.Bundle, len(targets))
	cache := make(map[string]*cert.Bundle, len(targets))

	for _, t := range targets {
		c := cfg.CertFor(t)
		cacheKey := fmt.Sprintf("%s|%s|%s", c.CertFile, c.KeyFile, c.ChainFile)

		bundle, ok := cache[cacheKey]
		if !ok {
			var err error
			bundle, err = cert.Load(c)
			if err != nil {
				return nil, fmt.Errorf("目标 %s 加载证书失败: %w", t.Key(), err)
			}
			cache[cacheKey] = bundle

			logger.L().Info().
				Str("certificate", bundle.Leaf.Subject.CommonName).
				Str("not_after", bundle.NotAfter.Format(time.RFC3339)).
				Str("fingerprint", bundle.SHA1).
				Str("file", c.CertFile).
				Msg("证书校验通过")

			if d := bundle.NotAfter.Sub(time.Now()); d < 30*24*time.Hour {
				logger.L().Warn().
					Str("expires_in", humanDuration(d)).
					Str("certificate", bundle.Leaf.Subject.CommonName).
					Msg("证书即将到期(不足 30 天)")
			}
		}
		bundles[t.Key()] = bundle
	}
	return bundles, nil
}

// jobs 组装待执行的任务
func (p *prepared) jobs() []deploy.Job {
	jobs := make([]deploy.Job, 0, len(p.providers))
	for _, provider := range p.providers {
		jobs = append(jobs, deploy.Job{
			Provider: provider,
			Bundle:   p.bundles[provider.Key()],
		})
	}
	return jobs
}

// newApplyCommand 创建 apply 子命令
func newApplyCommand() *cobra.Command {
	var (
		configPath  string
		concurrency int
		dryRun      bool
		types       []string
		targets     []string
	)

	cmd := &cobra.Command{
		Use:   "apply",
		Short: "匹配候选目标,手动选择后下发证书",
		Long:  "先按证书域名反查云端资源并列出候选,必须手动选择要替换哪些目标,没有直接下发的入口。",
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, candidates, err := loadCandidates(configPath, types, targets)
			if err != nil {
				return err
			}

			pending, _ := splitMatches(candidates)
			if len(pending) == 0 {
				return errNoPending(candidates)
			}

			if dryRun {
				for _, m := range pending {
					logger.L().Info().
						Str("type", m.Type).
						Str("target", m.Key).
						Str("detail", m.Detail).
						Msg("计划下发")
				}
				logger.L().Info().Int("targets", len(pending)).Msg("dry-run 结束,未做任何变更")
				return nil
			}

			// 必须手动选择要替换哪些目标
			chosen, err := selectMatches(groupMatches(pending))
			if err != nil {
				return err
			}
			p, err := buildPrepared(cfg, chosen)
			if err != nil {
				return err
			}

			// 单个目标的下发与回查各自有超时,整体不再设上限
			ctx := context.Background()
			opts := deploy.Options{
				JobTimeout:     time.Duration(p.cfg.Timeout) * time.Second,
				VerifyTimeout:  time.Duration(p.cfg.VerifyTimeout) * time.Second,
				VerifyInterval: time.Duration(p.cfg.VerifyInterval) * time.Second,
			}

			results := deploy.Run(ctx, p.jobs(), concurrency, opts)
			return report(results, isJSONLog(p.cfg.Log.Format))
		},
	}

	cmd.Flags().StringVarP(&configPath, "config", "c", defaultConfigPath, "配置文件路径")
	cmd.Flags().IntVar(&concurrency, "concurrency", 4, "并发下发的目标数")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "只打印将要执行的动作,不做任何变更")
	cmd.Flags().StringSliceVar(&types, "type", nil, "只处理指定类型(--types 的简写)")
	cmd.Flags().StringSliceVar(&types, "types", nil, "只处理指定的目标类型,如 cdn,waf")
	cmd.Flags().StringSliceVar(&targets, "targets", nil, "只处理指定的目标,如 cdn:www.example.com")

	return cmd
}

// humanDuration 把剩余有效期格式化成便于阅读的文本
func humanDuration(d time.Duration) string {
	if d <= 0 {
		return "已过期"
	}
	days := int(d.Hours()) / 24
	hours := int(d.Hours()) % 24
	if days > 0 {
		return fmt.Sprintf("%d天%d小时", days, hours)
	}
	return fmt.Sprintf("%d小时", hours)
}

// report 打印执行结果,存在失败时返回错误
func report(results []deploy.Result, jsonFormat bool) error {
	if jsonFormat {
		return reportJSON(results)
	}
	return reportConsole(results)
}

// reportConsole 控制台格式:逐个目标列出下发与回查结果
func reportConsole(results []deploy.Result) error {
	failed := 0
	fmt.Fprintf(stdout, "\n执行结果(共 %d 个):\n", len(results))

	for _, r := range results {
		fmt.Fprintln(stdout)
		if r.Err != nil {
			failed++
			fmt.Fprintf(stdout, "  [失败] %s  %s\n", r.Provider.Type(), resultTitle(r.Provider))
			fmt.Fprintf(stdout, "         标识: %s\n", r.Provider.Key())
			fmt.Fprintf(stdout, "         原因: %v\n", r.Err)
			fmt.Fprintf(stdout, "         耗时: %s\n", formatDuration(r.Duration))
			continue
		}

		fmt.Fprintf(stdout, "  [成功] %s  %s\n", r.Provider.Type(), resultTitle(r.Provider))
		fmt.Fprintf(stdout, "         标识: %s\n", r.Provider.Key())
		for _, part := range splitSummary(r.Summary) {
			fmt.Fprintf(stdout, "         %s\n", part)
		}
		fmt.Fprintf(stdout, "         耗时: %s\n", formatDuration(r.Duration))
	}

	fmt.Fprintln(stdout)
	if failed > 0 {
		aliyun.LogProxyHint(countTimeouts(results))
		logger.L().Error().Int("failed", failed).Int("total", len(results)).Msg("存在执行失败的目标")
		return fmt.Errorf("%d/%d 个目标执行失败", failed, len(results))
	}
	logger.L().Info().Int("targets", len(results)).Msg("全部目标执行成功")
	return nil
}

// reportJSON 结构化日志格式
func reportJSON(results []deploy.Result) error {
	failed := 0
	for _, r := range results {
		if r.Err != nil {
			failed++
			logger.L().Error().Err(r.Err).
				Str("type", r.Provider.Type()).
				Str("target", r.Provider.Key()).
				Int64("duration_ms", r.Duration.Milliseconds()).
				Msg("失败")
			continue
		}
		logger.L().Info().
			Str("type", r.Provider.Type()).
			Str("target", r.Provider.Key()).
			Str("result", r.Summary).
			Int64("duration_ms", r.Duration.Milliseconds()).
			Msg("完成")
	}

	if failed > 0 {
		aliyun.LogProxyHint(countTimeouts(results))
		return fmt.Errorf("%d/%d 个目标执行失败", failed, len(results))
	}
	logger.L().Info().Int("targets", len(results)).Msg("全部目标执行成功")
	return nil
}

// countTimeouts 统计因网络超时失败的目标数
func countTimeouts(results []deploy.Result) int {
	n := 0
	for _, r := range results {
		if aliyun.IsNetworkTimeout(r.Err) {
			n++
		}
	}
	return n
}

// resultTitle 结果里展示的目标名
func resultTitle(provider deploy.Provider) string {
	desc := provider.Describe()
	if desc == "" {
		return provider.Key()
	}
	return desc
}

// splitSummary 把摘要拆成下发与回查两行
func splitSummary(summary string) []string {
	applied, verified, ok := strings.Cut(summary, "; 回查: ")
	if !ok {
		return []string{"下发: " + applied}
	}
	return []string{"下发: " + applied, "回查: " + verified}
}

// formatDuration 把耗时格式化成便于阅读的文本
func formatDuration(d time.Duration) string {
	if d < time.Second {
		return fmt.Sprintf("%dms", d.Milliseconds())
	}
	return fmt.Sprintf("%.1fs", d.Seconds())
}
