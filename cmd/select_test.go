package cmd

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"github.com/wuvikr-go/cert-deploy/conf"
	"github.com/wuvikr-go/cert-deploy/internal/aliyun"
	"github.com/wuvikr-go/cert-deploy/internal/cert"
	"github.com/wuvikr-go/cert-deploy/internal/logger"
)

// stubMatches 构造候选资源
func stubMatches() []aliyun.Match {
	return []aliyun.Match{
		{
			Type:        "cdn",
			Key:         "cdn:www.smartee.cn",
			Domain:      "www.smartee.cn",
			CurrentCert: "old-cert",
			MatchedBy:   "*.smartee.cn",
		},
		{
			Type:        "waf",
			Key:         "waf:waf-1:api.smartee.cn",
			Domain:      "api.smartee.cn",
			CurrentCert: "old-cert2",
			MatchedBy:   "*.smartee.cn",
		},
		{
			Type:        "oss",
			Key:         "oss:my-bucket:static.smartee.cn",
			Domain:      "static.smartee.cn",
			CurrentCert: "未绑定证书",
			MatchedBy:   "*.smartee.cn",
			Target:      conf.Target{Type: conf.TypeOSS, Bucket: "my-bucket", Domain: "static.smartee.cn"},
		},
	}
}

// stubOSSMatches 构造同一个 Bucket 下多个域名的候选
func stubOSSMatches() []aliyun.Match {
	return []aliyun.Match{
		{
			Type:        "oss",
			Key:         "oss:syncxjpchina:syncxjpchina-accelerate.smartee.cn",
			Domain:      "syncxjpchina-accelerate.smartee.cn",
			CurrentCert: "old",
			Target:      conf.Target{Type: conf.TypeOSS, Bucket: "syncxjpchina", Domain: "syncxjpchina-accelerate.smartee.cn"},
		},
		{
			Type:        "oss",
			Key:         "oss:syncxjpchina:syncxjpchina-internal.smartee.cn",
			Domain:      "syncxjpchina-internal.smartee.cn",
			CurrentCert: "old",
			Target:      conf.Target{Type: conf.TypeOSS, Bucket: "syncxjpchina", Domain: "syncxjpchina-internal.smartee.cn"},
		},
		{
			Type:        "oss",
			Key:         "oss:syncxjpchina:syncxjpchina.smartee.cn",
			Domain:      "syncxjpchina.smartee.cn",
			CurrentCert: "old",
			Target:      conf.Target{Type: conf.TypeOSS, Bucket: "syncxjpchina", Domain: "syncxjpchina.smartee.cn"},
		},
	}
}

// stubStdin 替换交互输入
func stubStdin(t *testing.T, input string, terminal bool) {
	t.Helper()

	originReader := stdin
	originTerminal := isTerminal
	stdin = strings.NewReader(input)
	isTerminal = func() bool { return terminal }
	t.Cleanup(func() {
		stdin = originReader
		isTerminal = originTerminal
	})
}

// stubMatchAll 替换资源匹配函数
func stubMatchAll(t *testing.T, matches []aliyun.Match, err error) {
	t.Helper()

	origin := matchAll
	matchAll = func(aliyun.Options, *cert.Bundle, []string, aliyun.Hints) ([]aliyun.Match, map[string]aliyun.ScanStats, error) {
		return matches, nil, err
	}
	t.Cleanup(func() { matchAll = origin })
}

// captureStdout 捕获片段输出
func captureStdout(t *testing.T) *bytes.Buffer {
	t.Helper()

	var buf bytes.Buffer
	origin := stdout
	stdout = &buf
	t.Cleanup(func() { stdout = origin })
	return &buf
}

// TestGroupMatches OSS 同 Bucket 的域名应合并成一组,其他类型各自成组
func TestGroupMatches(t *testing.T) {
	pending := append(stubMatches(), stubOSSMatches()...)
	groups := groupMatches(pending)

	// cdn、waf、oss(my-bucket)、oss(syncxjpchina 三个域名合并)
	if len(groups) != 4 {
		t.Fatalf("分组数量不正确: %d", len(groups))
	}
	if len(groups[3].items) != 3 {
		t.Errorf("同 Bucket 的域名应合并成一组: %d", len(groups[3].items))
	}
	if !strings.Contains(groups[3].title, "Bucket=syncxjpchina") {
		t.Errorf("组标题应包含 Bucket: %s", groups[3].title)
	}
	if len(groups[0].items) != 1 {
		t.Errorf("非 OSS 类型应各自成组: %d", len(groups[0].items))
	}
}

// TestSelectMatchesAll 回车表示全部选择
func TestSelectMatchesAll(t *testing.T) {
	stubStdin(t, "\n", true)
	captureStdout(t)

	chosen, err := selectMatches(groupMatches(stubMatches()))
	if err != nil {
		t.Fatalf("选择失败: %v", err)
	}
	if len(chosen) != 3 {
		t.Errorf("应选中全部 3 个,实际 %d 个", len(chosen))
	}
}

// TestSelectMatchesByGroup 只写组号时选中该组全部
func TestSelectMatchesByGroup(t *testing.T) {
	stubStdin(t, "2\n", true)
	captureStdout(t)

	chosen, err := selectMatches(groupMatches(stubMatches()))
	if err != nil {
		t.Fatalf("选择失败: %v", err)
	}
	if len(chosen) != 1 {
		t.Fatalf("应选中 1 个,实际 %d 个", len(chosen))
	}
	if chosen[0].Key != "waf:waf-1:api.smartee.cn" {
		t.Errorf("选中的目标不正确: %s", chosen[0].Key)
	}
}

// TestSelectMatchesByItem 组号-序号只选中其中一个域名
func TestSelectMatchesByItem(t *testing.T) {
	stubStdin(t, "1-2\n", true)
	captureStdout(t)

	chosen, err := selectMatches(groupMatches(stubOSSMatches()))
	if err != nil {
		t.Fatalf("选择失败: %v", err)
	}
	if len(chosen) != 1 {
		t.Fatalf("应选中 1 个,实际 %d 个", len(chosen))
	}
	if chosen[0].Domain != "syncxjpchina-internal.smartee.cn" {
		t.Errorf("选中的域名不正确: %s", chosen[0].Domain)
	}
}

// TestSelectMatchesMixed 组号与组号-序号可以混用,且不重复
func TestSelectMatchesMixed(t *testing.T) {
	stubStdin(t, "1,2-1,1-1\n", true)
	captureStdout(t)

	chosen, err := selectMatches(groupMatches(stubMatches()))
	if err != nil {
		t.Fatalf("选择失败: %v", err)
	}
	// 第 1 组整组 + 第 2 组的第 1 个,第 1 组重复的 1-1 应被忽略
	if len(chosen) != 2 {
		t.Fatalf("应选中 2 个,实际 %d 个: %v", len(chosen), chosen)
	}
	if chosen[0].Key != "cdn:www.smartee.cn" || chosen[1].Key != "waf:waf-1:api.smartee.cn" {
		t.Errorf("选中的目标不正确: %v", chosen)
	}
}

// TestSelectMatchesQuit 输入 q 时取消
func TestSelectMatchesQuit(t *testing.T) {
	stubStdin(t, "q\n", true)
	captureStdout(t)

	if _, err := selectMatches(groupMatches(stubMatches())); err == nil {
		t.Fatal("取消时应返回错误")
	}
}

// TestSelectMatchesInvalid 输入非法编号时应返回错误
func TestSelectMatchesInvalid(t *testing.T) {
	cases := []string{"9\n", "0\n", "abc\n", "1-9\n", "1-x\n"}

	for _, input := range cases {
		t.Run(strings.TrimSpace(input), func(t *testing.T) {
			stubStdin(t, input, true)
			captureStdout(t)

			if _, err := selectMatches(groupMatches(stubMatches())); err == nil {
				t.Fatalf("输入 %q 应返回错误", strings.TrimSpace(input))
			}
		})
	}
}

// TestSelectMatchesNotInteractive 非交互终端应返回错误
func TestSelectMatchesNotInteractive(t *testing.T) {
	stubStdin(t, "1\n", false)
	captureStdout(t)

	_, err := selectMatches(groupMatches(stubMatches()))
	if err == nil {
		t.Fatal("非交互终端应返回错误")
	}
	if !strings.Contains(err.Error(), "--targets") {
		t.Errorf("错误信息应提示使用 --targets: %v", err)
	}
}

// TestSelectMatchesEmpty 没有候选时应返回错误
func TestSelectMatchesEmpty(t *testing.T) {
	stubStdin(t, "1\n", true)
	captureStdout(t)

	if _, err := selectMatches(nil); err == nil {
		t.Fatal("没有候选时应返回错误")
	}
}

// TestParseSelector 选择器解析
func TestParseSelector(t *testing.T) {
	groupNo, itemNo, err := parseSelector("2", 3)
	if err != nil || groupNo != 2 || itemNo != 0 {
		t.Errorf("整组选择解析不正确: %d %d %v", groupNo, itemNo, err)
	}

	groupNo, itemNo, err = parseSelector("2-3", 3)
	if err != nil || groupNo != 2 || itemNo != 3 {
		t.Errorf("组内选择解析不正确: %d %d %v", groupNo, itemNo, err)
	}

	if _, _, err := parseSelector("4", 3); err == nil {
		t.Error("组号越界应返回错误")
	}
	if _, _, err := parseSelector("x", 3); err == nil {
		t.Error("非数字应返回错误")
	}
}

// TestPrintMatches 分组展示应带组号与组内编号
func TestPrintMatches(t *testing.T) {
	buf := captureStdout(t)

	printMatches(stubOSSMatches(), false)

	out := buf.String()
	if !strings.Contains(out, "[1]") {
		t.Errorf("应包含组号: %s", out)
	}
	if !strings.Contains(out, "共 1 组") {
		t.Errorf("应包含分组数量: %s", out)
	}
	for _, no := range []string{"[1-1]", "[1-2]", "[1-3]"} {
		if !strings.Contains(out, no) {
			t.Errorf("应包含组内编号 %s: %s", no, out)
		}
	}
	if !strings.Contains(out, "syncxjpchina.smartee.cn") {
		t.Errorf("应包含域名: %s", out)
	}
}

// TestPrintMatchesSingle 单个目标的组不需要组内编号
func TestPrintMatchesSingle(t *testing.T) {
	buf := captureStdout(t)

	printMatches(stubMatches(), false)

	out := buf.String()
	if !strings.Contains(out, "[1] cdn") {
		t.Errorf("应包含组号与类型: %s", out)
	}
	if strings.Contains(out, "[1-1]") {
		t.Errorf("单目标组不应出现组内编号: %s", out)
	}
	if !strings.Contains(out, "目标    : cdn:www.smartee.cn") {
		t.Errorf("应包含目标标识: %s", out)
	}
}

// TestPrintMatchesUpToDate 已是最新的资源应单独列出
func TestPrintMatchesUpToDate(t *testing.T) {
	buf := captureStdout(t)

	matches := []aliyun.Match{
		{Type: "oss", Key: "oss:todo:todo.smartee.cn", Domain: "todo.smartee.cn"},
		{Type: "oss", Key: "oss:done:done.smartee.cn", Domain: "done.smartee.cn", UpToDate: true},
	}
	printMatches(matches, false)

	out := buf.String()
	if !strings.Contains(out, "待替换的资源(共 1 组)") {
		t.Errorf("待替换数量不正确: %s", out)
	}
	if !strings.Contains(out, "已是最新,无需替换(共 1 个)") {
		t.Errorf("应列出已是最新的资源: %s", out)
	}
}

// TestPrintMatchesJSON JSON 模式下走结构化日志
func TestPrintMatchesJSON(t *testing.T) {
	logger.Init(logger.Options{Format: logger.FormatJSON})
	defer logger.Init(logger.Options{})

	var buf bytes.Buffer
	logger.SetOutput(&buf)
	defer logger.SetOutput(os.Stdout)

	printMatches(stubOSSMatches(), true)

	out := buf.String()
	if !strings.Contains(out, `"no":"1-1"`) {
		t.Errorf("JSON 输出应包含组内编号: %s", out)
	}
	if !strings.Contains(out, "syncxjpchina.smartee.cn") {
		t.Errorf("JSON 输出应包含域名: %s", out)
	}
}

// TestSplitMatches 拆分待替换与已是最新
func TestSplitMatches(t *testing.T) {
	matches := []aliyun.Match{
		{Key: "oss:a:a.smartee.cn", UpToDate: false},
		{Key: "oss:b:b.smartee.cn", UpToDate: true},
		{Key: "oss:c:c.smartee.cn", UpToDate: false},
	}

	pending, upToDate := splitMatches(matches)
	if len(pending) != 2 {
		t.Errorf("待替换数量不正确: %d", len(pending))
	}
	if len(upToDate) != 1 {
		t.Errorf("已是最新数量不正确: %d", len(upToDate))
	}
}

// TestFilterMatches 按选择器过滤匹配结果
func TestFilterMatches(t *testing.T) {
	matches := []aliyun.Match{
		{Type: "oss", Key: "oss:syncxjpchina:syncxjpchina.smartee.cn"},
		{Type: "cdn", Key: "cdn:www.smartee.cn"},
		{Type: "waf", Key: "waf:waf-1:api.smartee.cn"},
	}

	cases := []struct {
		name      string
		selectors []string
		want      []string
	}{
		{
			name: "不过滤",
			want: []string{"oss:syncxjpchina:syncxjpchina.smartee.cn", "cdn:www.smartee.cn", "waf:waf-1:api.smartee.cn"},
		},
		{
			name:      "完整标识",
			selectors: []string{"oss:syncxjpchina:syncxjpchina.smartee.cn"},
			want:      []string{"oss:syncxjpchina:syncxjpchina.smartee.cn"},
		},
		{
			name:      "按类型",
			selectors: []string{"cdn"},
			want:      []string{"cdn:www.smartee.cn"},
		},
		{
			name:      "按片段",
			selectors: []string{"syncxjpchina"},
			want:      []string{"oss:syncxjpchina:syncxjpchina.smartee.cn"},
		},
		{
			name:      "无匹配",
			selectors: []string{"not-exist"},
			want:      []string{},
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := filterMatches(matches, c.selectors)
			if len(got) != len(c.want) {
				t.Fatalf("过滤结果数量不正确: %d != %d", len(got), len(c.want))
			}
			for i := range got {
				if got[i].Key != c.want[i] {
					t.Errorf("过滤结果不正确: %s != %s", got[i].Key, c.want[i])
				}
			}
		})
	}
}

// TestOSSBuckets 从完整标识里取出要扫描的 Bucket
func TestOSSBuckets(t *testing.T) {
	cases := []struct {
		name      string
		selectors []string
		want      []string
	}{
		{
			name:      "完整标识",
			selectors: []string{"oss:syncxjpchina:syncxjpchina.smartee.cn"},
			want:      []string{"syncxjpchina"},
		},
		{
			name:      "多个完整标识",
			selectors: []string{"oss:a:a.smartee.cn", "oss:b:b.smartee.cn"},
			want:      []string{"a", "b"},
		},
		{
			name:      "片段写法不缩小范围",
			selectors: []string{"syncxjpchina"},
			want:      []string{},
		},
		{
			name:      "类型写法不缩小范围",
			selectors: []string{"oss"},
			want:      []string{},
		},
		{
			name:      "其他类型不缩小范围",
			selectors: []string{"cdn:www.smartee.cn"},
			want:      []string{},
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := ossBuckets(c.selectors)
			if len(got) != len(c.want) {
				t.Fatalf("Bucket 数量不正确: %v != %v", got, c.want)
			}
			for i := range got {
				if got[i] != c.want[i] {
					t.Errorf("Bucket 不正确: %s != %s", got[i], c.want[i])
				}
			}
		})
	}
}

// TestPrepareCandidates 匹配后按选择构造待执行目标
func TestPrepareCandidates(t *testing.T) {
	configPath := writeCertOnlyConfig(t)

	stubMatchAll(t, []aliyun.Match{
		{
			Type:   "cdn",
			Key:    "cdn:www.example.com",
			Target: conf.Target{Type: conf.TypeCDN, Domain: "www.example.com"},
		},
		{
			Type:   "cdn",
			Key:    "cdn:static.example.com",
			Target: conf.Target{Type: conf.TypeCDN, Domain: "static.example.com"},
		},
	}, nil)
	stubStdin(t, "2\n", true)
	captureStdout(t)

	p, err := prepareCandidates(configPath, nil, nil)
	if err != nil {
		t.Fatalf("准备执行失败: %v", err)
	}
	if len(p.providers) != 1 {
		t.Fatalf("选中的目标数量不正确: %d", len(p.providers))
	}
	if p.providers[0].Key() != "cdn:static.example.com" {
		t.Errorf("选中的目标不正确: %s", p.providers[0].Key())
	}
}

// TestPrepareCandidatesRequiresTerminal 非交互终端必须报错,不允许直接下发
func TestPrepareCandidatesRequiresTerminal(t *testing.T) {
	configPath := writeCertOnlyConfig(t)

	stubMatchAll(t, []aliyun.Match{
		{Type: "cdn", Key: "cdn:a", Target: conf.Target{Type: conf.TypeCDN, Domain: "a"}},
	}, nil)
	stubStdin(t, "1\n", false)
	captureStdout(t)

	if _, err := prepareCandidates(configPath, nil, nil); err == nil {
		t.Fatal("非交互终端应返回错误")
	}
}

// TestPrepareCandidatesNoMatch 没有匹配结果时应返回错误
func TestPrepareCandidatesNoMatch(t *testing.T) {
	configPath := writeCertOnlyConfig(t)

	stubMatchAll(t, nil, nil)
	stubStdin(t, "1\n", true)
	captureStdout(t)

	if _, err := prepareCandidates(configPath, nil, nil); err == nil {
		t.Fatal("没有匹配结果时应返回错误")
	}
}

// TestPrepareCandidatesWithSelectors 只替换指定的目标
func TestPrepareCandidatesWithSelectors(t *testing.T) {
	configPath := writeCertOnlyConfig(t)

	stubMatchAll(t, []aliyun.Match{
		{
			Type:   "oss",
			Key:    "oss:syncxjpchina:syncxjpchina.smartee.cn",
			Domain: "syncxjpchina.smartee.cn",
			Target: conf.Target{Type: conf.TypeOSS, Bucket: "syncxjpchina", Domain: "syncxjpchina.smartee.cn"},
		},
		{
			Type:   "cdn",
			Key:    "cdn:www.smartee.cn",
			Domain: "www.smartee.cn",
			Target: conf.Target{Type: conf.TypeCDN, Domain: "www.smartee.cn"},
		},
	}, nil)
	stubStdin(t, "\n", true)
	captureStdout(t)

	p, err := prepareCandidates(configPath, nil, []string{"oss:syncxjpchina:syncxjpchina.smartee.cn"})
	if err != nil {
		t.Fatalf("准备执行失败: %v", err)
	}
	if len(p.providers) != 1 {
		t.Fatalf("应只选中 1 个目标,实际 %d 个", len(p.providers))
	}
	if p.providers[0].Key() != "oss:syncxjpchina:syncxjpchina.smartee.cn" {
		t.Errorf("选中的目标不正确: %s", p.providers[0].Key())
	}
}

// TestPrepareCandidatesSelectorsNoMatch 选择器没有命中时应返回错误
func TestPrepareCandidatesSelectorsNoMatch(t *testing.T) {
	configPath := writeCertOnlyConfig(t)

	stubMatchAll(t, []aliyun.Match{
		{Type: "cdn", Key: "cdn:www.smartee.cn", Target: conf.Target{Type: conf.TypeCDN, Domain: "www.smartee.cn"}},
	}, nil)
	stubStdin(t, "\n", true)
	captureStdout(t)

	if _, err := prepareCandidates(configPath, nil, []string{"oss:not-exist"}); err == nil {
		t.Fatal("选择器没有命中时应返回错误")
	}
}

// TestPrepareCandidatesSkipsUpToDate 已是最新的资源不应进入选择
func TestPrepareCandidatesSkipsUpToDate(t *testing.T) {
	configPath := writeCertOnlyConfig(t)

	stubMatchAll(t, []aliyun.Match{
		{
			Type:     "oss",
			Key:      "oss:done:done.smartee.cn",
			UpToDate: true,
			Target:   conf.Target{Type: conf.TypeOSS, Bucket: "done", Domain: "done.smartee.cn"},
		},
		{
			Type:     "oss",
			Key:      "oss:todo:todo.smartee.cn",
			UpToDate: false,
			Target:   conf.Target{Type: conf.TypeOSS, Bucket: "todo", Domain: "todo.smartee.cn"},
		},
	}, nil)
	stubStdin(t, "\n", true)
	captureStdout(t)

	p, err := prepareCandidates(configPath, nil, nil)
	if err != nil {
		t.Fatalf("准备执行失败: %v", err)
	}
	if len(p.providers) != 1 {
		t.Fatalf("应只选中待替换的 1 个,实际 %d 个", len(p.providers))
	}
	if p.providers[0].Key() != "oss:todo:todo.smartee.cn" {
		t.Errorf("选中的目标不正确: %s", p.providers[0].Key())
	}
}

// TestPrepareCandidatesAllUpToDate 全部已是最新时应返回错误
func TestPrepareCandidatesAllUpToDate(t *testing.T) {
	configPath := writeCertOnlyConfig(t)

	stubMatchAll(t, []aliyun.Match{
		{Type: "oss", Key: "oss:done:done.smartee.cn", UpToDate: true, Target: conf.Target{Type: conf.TypeOSS}},
	}, nil)
	stubStdin(t, "\n", true)
	captureStdout(t)

	_, err := prepareCandidates(configPath, nil, nil)
	if err == nil {
		t.Fatal("全部已是最新时应返回错误")
	}
	if !strings.Contains(err.Error(), "无需替换") {
		t.Errorf("错误信息不符合预期: %v", err)
	}
}

// TestPrintProductSummary 按产品汇总匹配数量,没匹配到的产品也要列出
func TestPrintProductSummary(t *testing.T) {
	buf := captureStdout(t)

	matches := []aliyun.Match{
		{Type: "cdn", Key: "cdn:a"},
		{Type: "oss", Key: "oss:b"},
		{Type: "oss", Key: "oss:c"},
	}
	printProductSummary(matches, []string{"cdn", "waf", "oss", "alb"}, map[string]aliyun.ScanStats{
		"cdn": {Resources: 1, Detail: "域名=1"},
		"oss": {Resources: 2, Detail: "自定义域名=2"},
	}, false)

	out := buf.String()
	if !strings.Contains(out, "cdn") || !strings.Contains(out, "匹配 1 个") {
		t.Errorf("应包含各产品的匹配数量: %s", out)
	}
	if !strings.Contains(out, "oss") || !strings.Contains(out, "匹配 2 个") {
		t.Errorf("应包含各产品的匹配数量: %s", out)
	}
	if !strings.Contains(out, "扫描:域名=1") {
		t.Errorf("匹配到的产品也应说明扫描情况: %s", out)
	}
	if !strings.Contains(out, "waf") || !strings.Contains(out, "alb") {
		t.Errorf("应列出没有匹配到的产品: %s", out)
	}
	if !strings.Contains(out, "没有扫描到任何资源") {
		t.Errorf("没有扫描到资源时应明确说明: %s", out)
	}
}

// TestPrintProductSummaryAllEmpty 全部没匹配到时也要说清楚
func TestPrintProductSummaryAllEmpty(t *testing.T) {
	buf := captureStdout(t)

	printProductSummary(nil, []string{"cdn", "waf"}, map[string]aliyun.ScanStats{
		"cdn": {Resources: 3, Detail: "域名=3"},
	}, false)

	out := buf.String()
	if !strings.Contains(out, "匹配 0 个") {
		t.Errorf("没有匹配结果时应明确说明: %s", out)
	}
	if !strings.Contains(out, "已扫描 域名=3") {
		t.Errorf("扫描到资源但没匹配时应说明扫描情况: %s", out)
	}
	if !strings.Contains(out, "没有扫描到任何资源") {
		t.Errorf("没有扫描到资源时应明确说明: %s", out)
	}
}
