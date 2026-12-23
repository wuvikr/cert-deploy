// Package logger 提供全局日志器,支持控制台可读格式与结构化 JSON 格式
package logger

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/mattn/go-isatty"
	"github.com/rs/zerolog"
)

// 日志输出格式
const (
	// FormatConsole 控制台可读格式,适合本地排查
	FormatConsole = "console"
	// FormatJSON 结构化 JSON 格式,适合采集到日志系统
	FormatJSON = "json"
)

// DefaultService 默认服务名
const DefaultService = "cert-deploy"

var (
	mu     sync.RWMutex
	logger *zerolog.Logger
	// out 日志输出位置,测试里可以替换
	out io.Writer = os.Stdout
	// lastOptions 最近一次初始化参数,SetOutput 时按同样参数重建
	lastOptions Options
)

// Options 日志初始化参数
type Options struct {
	// Level 日志级别:debug | info | warn | error,非法值按 info 处理
	Level string
	// Format 输出格式:console | json,非法值按 console 处理
	Format string
	// Caller 是否输出调用位置(file:line)
	Caller bool
	// Service 服务名,作为固定字段输出在每条日志里
	Service string
}

// Init 初始化全局日志器
func Init(opts Options) {
	mu.Lock()
	defer mu.Unlock()

	level := zerolog.InfoLevel
	if lv, err := zerolog.ParseLevel(strings.ToLower(strings.TrimSpace(opts.Level))); err == nil && lv != zerolog.NoLevel {
		level = lv
	}

	service := opts.Service
	if service == "" {
		service = DefaultService
	}

	jsonFormat := strings.EqualFold(opts.Format, FormatJSON)

	writer := out
	if !jsonFormat {
		writer = newConsoleWriter(out, opts.Caller)
	}

	lastOptions = opts

	ctx := zerolog.New(writer).Level(level).With().Timestamp()
	// service 字段只在 JSON 模式下输出:控制台是给人看的,JSON 是给采集系统看的
	if jsonFormat {
		ctx = ctx.Str("service", service)
	}
	l := ctx.Logger()

	if opts.Caller {
		l = l.With().Caller().Logger()
	}

	logger = &l
}

// SetOutput 设置日志输出位置,主要用于测试
func SetOutput(w io.Writer) {
	mu.Lock()
	out = w
	// 按最近一次的参数重建日志器,保持格式与级别不变
	opts := lastOptions
	mu.Unlock()

	Init(opts)
}

// L 返回全局日志器
func L() *zerolog.Logger {
	mu.RLock()
	l := logger
	mu.RUnlock()

	if l == nil {
		// 理论上 init 已经初始化过,这里兜底避免空指针
		Init(Options{})
		mu.RLock()
		l = logger
		mu.RUnlock()
	}
	return l
}

// newConsoleWriter 构造控制台输出格式
func newConsoleWriter(dest io.Writer, caller bool) zerolog.ConsoleWriter {
	noColor := !isatty.IsTerminal(os.Stdout.Fd())

	w := zerolog.ConsoleWriter{
		Out:        dest,
		TimeFormat: "2006-01-02 15:04:05",
		NoColor:    noColor,
	}

	w.FormatLevel = func(i any) string {
		return colorize(levelText(i), levelColor(i), noColor)
	}
	w.FormatMessage = func(i any) string {
		return colorize(fmt.Sprintf("%s", i), colorBold, noColor)
	}
	w.FormatFieldName = func(i any) string {
		return colorize(fmt.Sprintf("%s=", i), colorCyan, noColor)
	}
	w.FormatCaller = func(i any) string {
		if !caller {
			return ""
		}
		c, ok := i.(string)
		if !ok || c == "" {
			return ""
		}
		return colorize(shortCaller(c), colorYellow, noColor) + colorize(" >", colorCyan, noColor)
	}

	return w
}

// levelText 取日志级别的文本
func levelText(i any) string {
	s, ok := i.(string)
	if !ok {
		return "???"
	}
	switch s {
	case zerolog.LevelTraceValue:
		return "TRC"
	case zerolog.LevelDebugValue:
		return "DBG"
	case zerolog.LevelInfoValue:
		return "INF"
	case zerolog.LevelWarnValue:
		return "WRN"
	case zerolog.LevelErrorValue:
		return "ERR"
	case zerolog.LevelFatalValue:
		return "FTL"
	case zerolog.LevelPanicValue:
		return "PNC"
	default:
		return strings.ToUpper(s)
	}
}

// ANSI 颜色
const (
	colorBold   = 1
	colorRed    = 31
	colorGreen  = 32
	colorYellow = 33
	colorCyan   = 36
	colorGray   = 90
)

// levelColor 按级别取颜色
func levelColor(i any) int {
	s, _ := i.(string)
	switch s {
	case zerolog.LevelTraceValue:
		return colorCyan
	case zerolog.LevelDebugValue:
		return colorGray
	case zerolog.LevelInfoValue:
		return colorGreen
	case zerolog.LevelWarnValue:
		return colorYellow
	case zerolog.LevelErrorValue, zerolog.LevelFatalValue, zerolog.LevelPanicValue:
		return colorRed
	default:
		return colorBold
	}
}

// colorize 给文本加颜色
func colorize(s string, c int, noColor bool) string {
	if noColor {
		return s
	}
	return fmt.Sprintf("\x1b[%dm%s\x1b[0m", c, s)
}

// shortCaller 把 "a/b/c.go:12" 缩短成 "c.go:12"
func shortCaller(c string) string {
	idx := strings.LastIndex(c, string(filepath.Separator))
	if idx < 0 {
		return c
	}
	return c[idx+1:]
}

func init() {
	Init(Options{})
}
