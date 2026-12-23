package deploy

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wuvikr-go/cert-deploy/internal/cert"
)

// fastOptions 测试用的快速回查参数
func fastOptions() Options {
	return Options{
		JobTimeout:     time.Second,
		VerifyTimeout:  50 * time.Millisecond,
		VerifyInterval: time.Millisecond,
	}
}

// fakeProvider 测试用的部署目标
type fakeProvider struct {
	name      string
	key       string
	err       error
	verifyErr error
	delay     time.Duration
	counter   *int32
}

func (p fakeProvider) Type() string { return p.name }
func (p fakeProvider) Key() string {
	if p.key != "" {
		return p.key
	}
	return p.name
}
func (p fakeProvider) Describe() string { return p.name }
func (p fakeProvider) Apply(ctx context.Context, b *cert.Bundle) (string, error) {
	if p.counter != nil {
		atomic.AddInt32(p.counter, 1)
	}
	if p.delay > 0 {
		time.Sleep(p.delay)
	}
	if p.err != nil {
		return "", p.err
	}
	return p.name + " ok", nil
}

func (p fakeProvider) Verify(ctx context.Context, b *cert.Bundle) (string, error) {
	if p.verifyErr != nil {
		return "", p.verifyErr
	}
	return p.name + " verified", nil
}

func TestRun(t *testing.T) {
	providers := []Provider{
		fakeProvider{name: "cdn"},
		fakeProvider{name: "waf"},
		fakeProvider{name: "oss", err: errors.New("boom")},
	}
	jobs := make([]Job, 0, len(providers))
	for _, p := range providers {
		jobs = append(jobs, Job{Provider: p})
	}

	results := Run(t.Context(), jobs, 2, fastOptions())
	if len(results) != 3 {
		t.Fatalf("结果数量不正确: %d", len(results))
	}

	for i, r := range results {
		if r.Provider.Type() != providers[i].Type() {
			t.Errorf("结果顺序与目标不对应: %s != %s", r.Provider.Type(), providers[i].Type())
		}
	}
	if results[0].Err != nil || results[1].Err != nil {
		t.Errorf("成功的目标不应有错误: %v %v", results[0].Err, results[1].Err)
	}
	if results[2].Err == nil {
		t.Error("失败的目标应返回错误")
	}
	if results[2].Summary != "" {
		t.Errorf("失败的目标不应有摘要: %s", results[2].Summary)
	}
}

func TestRunConcurrent(t *testing.T) {
	var counter int32
	providers := []Provider{
		fakeProvider{name: "a", delay: 50 * time.Millisecond, counter: &counter},
		fakeProvider{name: "b", delay: 50 * time.Millisecond, counter: &counter},
		fakeProvider{name: "c", delay: 50 * time.Millisecond, counter: &counter},
	}
	jobs := make([]Job, 0, len(providers))
	for _, p := range providers {
		jobs = append(jobs, Job{Provider: p})
	}

	start := time.Now()
	Run(t.Context(), jobs, 3, fastOptions())
	elapsed := time.Since(start)

	if atomic.LoadInt32(&counter) != 3 {
		t.Errorf("调用次数不正确: %d", counter)
	}
	if elapsed >= 150*time.Millisecond {
		t.Errorf("并发执行耗时过长: %v", elapsed)
	}
}

// TestRunVerify 下发成功后应回查并把结果拼进摘要
func TestRunVerify(t *testing.T) {
	jobs := []Job{
		{Provider: fakeProvider{name: "cdn"}},
		{Provider: fakeProvider{name: "waf", verifyErr: errors.New("指纹不一致")}},
	}

	results := Run(t.Context(), jobs, 2, fastOptions())
	if results[0].Err != nil {
		t.Fatalf("回查通过时不应报错: %v", results[0].Err)
	}
	if !strings.Contains(results[0].Summary, "回查") || !strings.Contains(results[0].Summary, "verified") {
		t.Errorf("摘要应包含回查结果: %s", results[0].Summary)
	}

	if results[1].Err == nil {
		t.Fatal("回查失败时应返回错误")
	}
	if !strings.Contains(results[1].Err.Error(), "未确认证书生效") {
		t.Errorf("错误信息应说明超时未确认: %v", results[1].Err)
	}
	if results[1].Summary != "" {
		t.Errorf("回查失败时不应保留摘要: %s", results[1].Summary)
	}
}

// TestRunVerifyNotCalledOnApplyError 下发失败时不再回查
func TestRunVerifyNotCalledOnApplyError(t *testing.T) {
	jobs := []Job{
		{Provider: fakeProvider{name: "cdn", err: errors.New("下发失败")}},
	}

	results := Run(t.Context(), jobs, 1, fastOptions())
	if results[0].Err == nil {
		t.Fatal("下发失败应返回错误")
	}
	if results[0].Summary != "" {
		t.Errorf("下发失败不应有摘要: %s", results[0].Summary)
	}
}

// flakyProvider 前几次回查失败、之后成功的目标
type flakyProvider struct {
	fakeProvider
	failures *int32
}

func (p flakyProvider) Verify(ctx context.Context, b *cert.Bundle) (string, error) {
	if atomic.AddInt32(p.failures, -1) >= 0 {
		return "", errors.New("证书尚未生效")
	}
	return "verified", nil
}

// TestRunVerifyRetry 回查失败后应重试
func TestRunVerifyRetry(t *testing.T) {
	failures := int32(1)
	jobs := []Job{
		{Provider: flakyProvider{fakeProvider: fakeProvider{name: "oss"}, failures: &failures}},
	}

	results := Run(t.Context(), jobs, 1, fastOptions())
	if results[0].Err != nil {
		t.Fatalf("重试后应通过: %v", results[0].Err)
	}
	if !strings.Contains(results[0].Summary, "verified") {
		t.Errorf("摘要应包含回查结果: %s", results[0].Summary)
	}
}

// TestRunVerifyRetryExhausted 重试用尽后应返回错误
func TestRunVerifyRetryExhausted(t *testing.T) {
	failures := int32(100)
	jobs := []Job{
		{Provider: flakyProvider{fakeProvider: fakeProvider{name: "oss"}, failures: &failures}},
	}

	results := Run(t.Context(), jobs, 1, Options{VerifyTimeout: 20 * time.Millisecond, VerifyInterval: time.Millisecond})
	if results[0].Err == nil {
		t.Fatal("重试用尽后应返回错误")
	}
}
