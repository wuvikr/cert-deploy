package aliyun

import (
	"strings"

	"github.com/wuvikr-go/cert-deploy/internal/logger"
)

// 网络不可达相关的错误特征
var networkErrorKeywords = []string{
	"i/o timeout",
	"timeout",
	"no such host",
	"connection refused",
	"connection reset",
	"network is unreachable",
	"tls handshake",
	"context deadline exceeded",
	"dial tcp",
}

// IsNetworkTimeout 判断错误是否是网络不可达或超时
//
// 这类错误说明请求根本没发出去,通常是本机到该地域的网络不通,可以通过代理解决
func IsNetworkTimeout(err error) bool {
	if err == nil {
		return false
	}

	msg := strings.ToLower(err.Error())
	for _, keyword := range networkErrorKeywords {
		if strings.Contains(msg, keyword) {
			return true
		}
	}
	return false
}

// LogProxyHint 提示用户可以开启代理
func LogProxyHint(timeouts int) {
	if timeouts <= 0 {
		return
	}

	logger.L().Warn().
		Int("timeouts", timeouts).
		Msg("检测到访问外网超时,当前网络无法直连这些地域,可以开启代理后重试")
	logger.L().Warn().
		Msg("参考命令: export https_proxy=http://127.0.0.1:7890; export http_proxy=http://127.0.0.1:7890")
}
