package aliyun

import (
	"fmt"
	"strings"

	"github.com/wuvikr-go/cert-deploy/conf"
	"github.com/wuvikr-go/cert-deploy/internal/deploy"
)

// BuildProviders 根据配置构造指定目标集合的部署目标
func BuildProviders(cfg *conf.Config, targets []conf.Target) ([]deploy.Provider, error) {
	providers := make([]deploy.Provider, 0, len(targets))

	for _, t := range targets {
		if !t.IsEnabled() {
			continue
		}

		var (
			p   deploy.Provider
			err error
		)
		switch strings.ToLower(t.Type) {
		case conf.TypeCDN:
			p, err = NewCDN(cfg, t)
		case conf.TypeWAF:
			p, err = NewWAF(cfg, t)
		case conf.TypeOSS:
			p, err = NewOSS(cfg, t)
		case conf.TypeCLB:
			p, err = NewCLB(cfg, t)
		case conf.TypeALB:
			p, err = NewALB(cfg, t)
		case conf.TypeNLB:
			p, err = NewNLB(cfg, t)
		default:
			return nil, fmt.Errorf("不支持的目标类型: %s", t.Type)
		}
		if err != nil {
			return nil, fmt.Errorf("初始化 %s 目标失败: %w", t.Type, err)
		}
		providers = append(providers, p)
	}

	if len(providers) == 0 {
		return nil, fmt.Errorf("没有启用的部署目标")
	}
	return providers, nil
}
