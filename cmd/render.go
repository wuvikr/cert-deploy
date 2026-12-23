package cmd

import (
	"fmt"
	"strings"

	"github.com/wuvikr-go/cert-deploy/conf"
	"github.com/wuvikr-go/cert-deploy/internal/aliyun"
	"github.com/wuvikr-go/cert-deploy/internal/logger"
)

// group 一组候选目标
//
// OSS 同一个 Bucket 下的多个域名合并成一组,选择时既可以整组选,也可以只挑其中几个域名
type group struct {
	title string
	// items 组内的目标,下标从 1 开始对应 [组号-序号]
	items []aliyun.Match
}

// groupMatches 把待替换的资源分组
func groupMatches(pending []aliyun.Match) []group {
	groups := make([]group, 0, len(pending))
	index := make(map[string]int, len(pending))

	for _, m := range pending {
		key := groupKey(m)
		if key == "" {
			groups = append(groups, group{title: fmt.Sprintf("%s  %s", m.Type, displayName(m)), items: []aliyun.Match{m}})
			continue
		}
		if i, ok := index[key]; ok {
			groups[i].items = append(groups[i].items, m)
			continue
		}
		index[key] = len(groups)
		groups = append(groups, group{
			title: fmt.Sprintf("%s  Bucket=%s", m.Type, m.Target.Bucket),
			items: []aliyun.Match{m},
		})
	}
	return groups
}

// groupKey 分组键,只有 OSS 按 Bucket 合并,其他类型每个目标单独一组
func groupKey(m aliyun.Match) string {
	if m.Type != conf.TypeOSS {
		return ""
	}
	return m.Target.Bucket
}

// displayName 目标的展示名
func displayName(m aliyun.Match) string {
	if m.Domain != "" {
		return m.Domain
	}
	return m.Key
}

// printProductSummary 按产品汇总匹配数量,没有匹配到的产品说明扫描到了什么
func printProductSummary(matches []aliyun.Match, scanned []string, stats map[string]aliyun.ScanStats, jsonFormat bool) {
	counts := make(map[string]int, len(scanned))
	for _, product := range scanned {
		counts[strings.ToLower(product)] = 0
	}
	for _, m := range matches {
		counts[m.Type]++
	}

	if jsonFormat {
		for _, product := range scanned {
			key := strings.ToLower(product)
			logger.L().Info().
				Str("type", key).
				Int("count", counts[key]).
				Int("scanned", stats[key].Resources).
				Str("detail", stats[key].Detail).
				Msg("产品匹配数量")
		}
		return
	}

	fmt.Fprintln(stdout, "\n各产品匹配情况:")
	for _, product := range scanned {
		key := strings.ToLower(product)
		n := counts[key]
		detail := stats[key].Detail

		switch {
		case n > 0:
			fmt.Fprintf(stdout, "  %-4s 匹配 %d 个", key, n)
			if detail != "" {
				fmt.Fprintf(stdout, "  (扫描:%s)", detail)
			}
		case stats[key].Resources > 0:
			fmt.Fprintf(stdout, "  %-4s 匹配 0 个,已扫描 %s", key, detail)
		default:
			fmt.Fprintf(stdout, "  %-4s 匹配 0 个,没有扫描到任何资源", key)
		}
		fmt.Fprintln(stdout)
	}
}

// printMatches 打印匹配结果,区分待替换与已是最新
//
// 控制台格式下按编号分组列出,便于和后面的交互选择对应;
// JSON 格式下仍然走结构化日志,便于采集
func printMatches(matches []aliyun.Match, jsonFormat bool) {
	if len(matches) == 0 {
		logger.L().Info().Msg("没有匹配到任何资源")
		return
	}

	pending, upToDate := splitMatches(matches)
	groups := groupMatches(pending)

	if jsonFormat {
		printMatchesJSON(groups, upToDate)
		return
	}

	fmt.Fprintf(stdout, "\n待替换的资源(共 %d 组):\n", len(groups))
	for i, g := range groups {
		fmt.Fprintf(stdout, "\n  [%d] %s", i+1, g.title)
		if len(g.items) > 1 {
			fmt.Fprintf(stdout, "  (共 %d 个域名)", len(g.items))
		}
		fmt.Fprintln(stdout)

		for j, m := range g.items {
			if len(g.items) == 1 {
				fmt.Fprintf(stdout, "      目标    : %s\n", m.Key)
				if m.Detail != "" {
					fmt.Fprintf(stdout, "      资源    : %s\n", m.Detail)
				}
				fmt.Fprintf(stdout, "      当前证书: %s\n", m.CurrentCert)
				continue
			}
			fmt.Fprintf(stdout, "      [%d-%d] %s\n", i+1, j+1, displayName(m))
			fmt.Fprintf(stdout, "            当前证书: %s\n", m.CurrentCert)
		}
	}

	if len(upToDate) > 0 {
		fmt.Fprintf(stdout, "\n已是最新,无需替换(共 %d 个):\n", len(upToDate))
		for _, m := range upToDate {
			fmt.Fprintf(stdout, "  - %s  %s\n", m.Type, m.Key)
		}
	}
	fmt.Fprintln(stdout)
}

// printMatchesJSON 用结构化日志输出匹配结果
func printMatchesJSON(groups []group, upToDate []aliyun.Match) {
	for i, g := range groups {
		for j, m := range g.items {
			logger.L().Info().
				Str("no", fmt.Sprintf("%d-%d", i+1, j+1)).
				Str("type", m.Type).
				Str("target", m.Key).
				Str("domain", m.Domain).
				Str("matched_by", m.MatchedBy).
				Str("current_cert", m.CurrentCert).
				Str("detail", m.Detail).
				Msg("待替换")
		}
	}
	for _, m := range upToDate {
		logger.L().Info().
			Str("type", m.Type).
			Str("target", m.Key).
			Str("domain", m.Domain).
			Msg("已是最新,无需替换")
	}
}

// splitMatches 拆分成待替换与已是最新两组
func splitMatches(matches []aliyun.Match) (pending, upToDate []aliyun.Match) {
	for _, m := range matches {
		if m.UpToDate {
			upToDate = append(upToDate, m)
			continue
		}
		pending = append(pending, m)
	}
	return pending, upToDate
}
