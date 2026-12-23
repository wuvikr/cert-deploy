// Package deploy 定义证书部署的抽象与并发执行器。
package deploy

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/wuvikr-go/cert-deploy/internal/cert"
	"github.com/wuvikr-go/cert-deploy/internal/logger"
)

// Result 单个目标的执行结果
type Result struct {
	Provider Provider
	Summary  string
	Err      error
	// Duration 目标执行耗时
	Duration time.Duration
}

// Options 并发执行与回查的参数
type Options struct {
	// JobTimeout 单个目标下发的超时时间
	JobTimeout time.Duration
	// VerifyTimeout 回查确认证书生效的最长等待时间
	VerifyTimeout time.Duration
	// VerifyInterval 回查间隔
	VerifyInterval time.Duration
}

// defaults 补齐未设置的参数
func (o Options) defaults() Options {
	if o.JobTimeout <= 0 {
		o.JobTimeout = 60 * time.Second
	}
	if o.VerifyTimeout <= 0 {
		o.VerifyTimeout = 90 * time.Second
	}
	if o.VerifyInterval <= 0 {
		o.VerifyInterval = 3 * time.Second
	}
	return o
}

// Job 一个待执行的目标及其使用的证书
type Job struct {
	Provider Provider
	// Bundle 该目标使用的证书,同一份证书可以给多个目标共用
	Bundle *cert.Bundle
}

// Run 并发执行所有目标的证书下发,返回每个目标的执行结果
//
// 结果顺序与 jobs 一致;下发成功后必须回查确认,回查不过记为失败
func Run(ctx context.Context, jobs []Job, concurrency int, opts Options) []Result {
	if concurrency <= 0 {
		concurrency = 4
	}
	opts = opts.defaults()

	results := make([]Result, len(jobs))
	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup

	for i, job := range jobs {
		wg.Go(func() {
			sem <- struct{}{}
			defer func() { <-sem }()

			start := time.Now()
			logger.L().Info().
				Str("type", job.Provider.Type()).
				Str("target", job.Provider.Key()).
				Msg("开始下发")

			summary, err := apply(ctx, job, opts)
			results[i] = Result{
				Provider: job.Provider,
				Summary:  summary,
				Err:      err,
				Duration: time.Since(start),
			}
		})
	}

	wg.Wait()
	return results
}

// apply 下发单个目标并回查确认
func apply(ctx context.Context, job Job, opts Options) (string, error) {
	applyCtx, cancel := context.WithTimeout(ctx, opts.JobTimeout)
	defer cancel()

	summary, err := job.Provider.Apply(applyCtx, job.Bundle)
	if err != nil {
		return "", err
	}

	// 接口返回成功不代表证书已生效,必须回查确认
	verified, err := verifyUntil(ctx, job.Provider, job.Bundle, opts)
	if err != nil {
		return "", err
	}
	return summary + "; 回查: " + verified, nil
}

// verifyUntil 在超时时间内轮询回查,直到确认证书生效
//
// 证书下发到真正生效有延迟,跨境资源更慢,固定重试几次容易误判为失败
func verifyUntil(ctx context.Context, provider Provider, b *cert.Bundle, opts Options) (string, error) {
	deadline := time.Now().Add(opts.VerifyTimeout)
	start := time.Now()
	var lastErr error

	for attempt := 1; ; attempt++ {
		summary, err := provider.Verify(ctx, b)
		if err == nil {
			if attempt > 1 {
				logger.L().Info().
					Str("target", provider.Key()).
					Int("attempts", attempt).
					Dur("elapsed", time.Since(start)).
					Msg("重试后确认证书已生效")
			}
			return summary, nil
		}
		lastErr = err

		if time.Until(deadline) <= 0 {
			return "", fmt.Errorf("在 %s 内未确认证书生效,可稍后用 match 复核: %w", opts.VerifyTimeout, lastErr)
		}

		logger.L().Warn().Err(err).
			Str("target", provider.Key()).
			Int("attempt", attempt).
			Dur("elapsed", time.Since(start)).
			Msg("回查未通过,稍后重试")

		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(opts.VerifyInterval):
		}
	}
}
