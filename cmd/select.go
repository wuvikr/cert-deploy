package cmd

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/wuvikr-go/cert-deploy/internal/aliyun"
)

// stdin 交互输入,测试里会替换
var stdin io.Reader = os.Stdin

// isTerminal 判断输入是否来自终端,非终端时不能交互
var isTerminal = func() bool {
	info, err := os.Stdin.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}

// selectMatches 让用户从待替换的候选里挑选目标
//
// 支持三种写法:
//   - 组号:1        选中该组下所有域名
//   - 组号-序号:1-2  只选中该组下的第 2 个域名
//   - 逗号分隔多个:1,2-3
//
// 直接回车表示全部选中,q 表示取消
func selectMatches(groups []group) ([]aliyun.Match, error) {
	if len(groups) == 0 {
		return nil, fmt.Errorf("没有匹配到等待替换证书的资源")
	}
	if !isTerminal() {
		return nil, fmt.Errorf("当前不是交互式终端,请用 --targets 明确指定要替换的目标")
	}

	fmt.Fprint(stdout, "\n请选择要替换证书的资源,输入编号(逗号分隔,回车=全部,q=取消): ")
	line, err := bufio.NewReader(stdin).ReadString('\n')
	if err != nil && line == "" {
		return nil, fmt.Errorf("读取输入失败: %w", err)
	}

	switch answer := strings.ToLower(strings.TrimSpace(line)); answer {
	case "":
		return allMatches(groups), nil
	case "q", "quit", "exit":
		return nil, fmt.Errorf("已取消")
	}

	var chosen []aliyun.Match
	seen := make(map[string]struct{})
	for part := range strings.SplitSeq(strings.TrimSpace(line), ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}

		groupNo, itemNo, err := parseSelector(part, len(groups))
		if err != nil {
			return nil, err
		}

		items := groups[groupNo-1].items
		if itemNo == 0 {
			chosen = appendUnseen(chosen, seen, items...)
			continue
		}
		if itemNo > len(items) {
			return nil, fmt.Errorf("编号 %s 无效: 第 %d 组只有 %d 个域名", part, groupNo, len(items))
		}
		chosen = appendUnseen(chosen, seen, items[itemNo-1])
	}

	if len(chosen) == 0 {
		return nil, fmt.Errorf("没有选择任何目标")
	}
	return chosen, nil
}

// appendUnseen 追加尚未选中的目标,避免同一目标被重复选中
func appendUnseen(chosen []aliyun.Match, seen map[string]struct{}, matches ...aliyun.Match) []aliyun.Match {
	for _, m := range matches {
		if _, ok := seen[m.Key]; ok {
			continue
		}
		seen[m.Key] = struct{}{}
		chosen = append(chosen, m)
	}
	return chosen
}

// parseSelector 解析选择器,返回组号与组内序号(0 表示整组)
func parseSelector(selector string, groupCount int) (int, int, error) {
	group, item, hasItem := strings.Cut(selector, "-")

	groupNo, err := strconv.Atoi(strings.TrimSpace(group))
	if err != nil || groupNo < 1 || groupNo > groupCount {
		return 0, 0, fmt.Errorf("无效的编号: %s", selector)
	}
	if !hasItem {
		return groupNo, 0, nil
	}

	itemNo, err := strconv.Atoi(strings.TrimSpace(item))
	if err != nil || itemNo < 1 {
		return 0, 0, fmt.Errorf("无效的编号: %s", selector)
	}
	return groupNo, itemNo, nil
}

// allMatches 展开所有组里的目标
func allMatches(groups []group) []aliyun.Match {
	all := make([]aliyun.Match, 0)
	for _, g := range groups {
		all = append(all, g.items...)
	}
	return all
}
