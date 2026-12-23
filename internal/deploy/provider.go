// Package deploy 定义证书部署的抽象与并发执行器
package deploy

import (
	"context"

	"github.com/wuvikr-go/cert-deploy/internal/cert"
)

// Provider 一类证书部署目标
type Provider interface {
	// Type 目标类型
	Type() string
	// Key 目标唯一标识,形如 cdn:www.example.com
	Key() string
	// Describe 目标的可读描述
	Describe() string
	// Apply 下发证书并返回执行摘要
	Apply(ctx context.Context, b *cert.Bundle) (string, error)
	// Verify 回查云端,确认证书确实已经生效
	Verify(ctx context.Context, b *cert.Bundle) (string, error)
}
