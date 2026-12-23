package logger

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/rs/zerolog"
)

func TestLNotNil(t *testing.T) {
	if L() == nil {
		t.Fatal("全局日志器不应为 nil")
	}
}

func TestInitJSONFormat(t *testing.T) {
	Init(Options{Level: "info", Format: FormatJSON, Service: "cert-deploy"})

	var buf strings.Builder
	l := L().Output(&buf)
	l.Info().Str("key", "value").Msg("hello")

	var record map[string]any
	if err := json.Unmarshal([]byte(buf.String()), &record); err != nil {
		t.Fatalf("日志不是合法 JSON: %v (%s)", err, buf.String())
	}
	if record["service"] != "cert-deploy" {
		t.Errorf("service 字段不正确: %v", record["service"])
	}
	if record["message"] != "hello" {
		t.Errorf("message 字段不正确: %v", record["message"])
	}
	if record["key"] != "value" {
		t.Errorf("自定义字段不正确: %v", record["key"])
	}
}

func TestInitLevelFilter(t *testing.T) {
	Init(Options{Level: "warn", Format: FormatJSON})

	var buf strings.Builder
	l := L().Output(&buf)
	l.Info().Msg("被过滤掉")
	l.Warn().Msg("保留")

	out := buf.String()
	if strings.Contains(out, "被过滤掉") {
		t.Errorf("info 级别应被过滤: %s", out)
	}
	if !strings.Contains(out, "保留") {
		t.Errorf("warn 级别应保留: %s", out)
	}
}

func TestInitInvalidLevel(t *testing.T) {
	Init(Options{Level: "not-a-level", Format: FormatJSON})

	var buf strings.Builder
	l := L().Output(&buf)
	l.Info().Msg("保留")

	if !strings.Contains(buf.String(), "保留") {
		t.Errorf("非法级别应按 info 处理: %s", buf.String())
	}
}

func TestLevelText(t *testing.T) {
	cases := map[string]string{
		zerolog.LevelInfoValue:  "INF",
		zerolog.LevelWarnValue:  "WRN",
		zerolog.LevelErrorValue: "ERR",
		zerolog.LevelDebugValue: "DBG",
	}
	for level, want := range cases {
		if got := levelText(level); got != want {
			t.Errorf("级别 %s 的文本不正确: %s != %s", level, got, want)
		}
	}
}

func TestShortCaller(t *testing.T) {
	if got := shortCaller("a/b/c.go:12"); got != "c.go:12" {
		t.Errorf("调用位置缩短失败: %s", got)
	}
	if got := shortCaller("c.go:12"); got != "c.go:12" {
		t.Errorf("调用位置不应被修改: %s", got)
	}
}

func TestSetOutput(t *testing.T) {
	Init(Options{Level: "info", Format: FormatJSON})

	var buf strings.Builder
	SetOutput(&buf)
	L().Info().Str("key", "value").Msg("hello")

	if !strings.Contains(buf.String(), "hello") {
		t.Errorf("日志应写入新的输出位置: %s", buf.String())
	}

	SetOutput(os.Stdout)
}
