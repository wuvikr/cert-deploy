package aliyun

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
)

// recordedRequest 记录下来的接口请求
type recordedRequest struct {
	// Action 接口名,来自请求参数
	Action string
	// Query 请求参数
	Query url.Values
	// Body 请求体
	Body string
}

// mockServer 模拟阿里云 OpenAPI 的测试服务器
type mockServer struct {
	*httptest.Server

	mu       sync.Mutex
	requests []recordedRequest
}

// newMockServer 启动一个按 Action 分发的模拟服务器
//
// handler 返回响应体;返回非 200 状态码时视为服务端错误
func newMockServer(t *testing.T, handler func(action string, r *http.Request) (int, string)) *mockServer {
	t.Helper()
	return newMockServerWithResolver(t, defaultAction, handler)
}

// defaultAction 默认的 Action 解析方式
func defaultAction(r *http.Request, body []byte) string {
	query := r.URL.Query()
	if values, err := url.ParseQuery(string(body)); err == nil {
		for k, v := range values {
			if _, ok := query[k]; !ok {
				query[k] = v
			}
		}
	}

	if action := query.Get("Action"); action != "" {
		return action
	}
	// V3 签名的接口把 Action 放在请求头里
	return r.Header.Get("X-Acs-Action")
}

// newMockServerWithResolver 启动一个由自定义规则解析 Action 的模拟服务器
func newMockServerWithResolver(t *testing.T, resolve func(r *http.Request, body []byte) string, handler func(action string, r *http.Request) (int, string)) *mockServer {
	t.Helper()

	m := &mockServer{}
	m.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		action := resolve(r, body)

		query := r.URL.Query()
		if values, err := url.ParseQuery(string(body)); err == nil {
			for k, v := range values {
				if _, ok := query[k]; !ok {
					query[k] = v
				}
			}
		}

		m.mu.Lock()
		m.requests = append(m.requests, recordedRequest{Action: action, Query: query, Body: string(body)})
		m.mu.Unlock()

		status, respBody := handler(action, r)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		if respBody != "" {
			_, _ = io.WriteString(w, respBody)
		}
	}))
	t.Cleanup(m.Close)
	return m
}

// actions 返回已记录的接口调用序列
func (m *mockServer) actions() []string {
	m.mu.Lock()
	defer m.mu.Unlock()

	out := make([]string, 0, len(m.requests))
	for _, r := range m.requests {
		out = append(out, r.Action)
	}
	return out
}

// last 返回最后一次请求
func (m *mockServer) last(t *testing.T) recordedRequest {
	t.Helper()

	m.mu.Lock()
	defer m.mu.Unlock()

	if len(m.requests) == 0 {
		t.Fatal("没有捕获到任何请求")
	}
	return m.requests[len(m.requests)-1]
}

// find 返回指定 Action 的第一个请求
func (m *mockServer) find(t *testing.T, action string) recordedRequest {
	t.Helper()

	m.mu.Lock()
	defer m.mu.Unlock()

	for _, r := range m.requests {
		if r.Action == action {
			return r
		}
	}
	t.Fatalf("没有捕获到 %s 请求,实际调用: %v", action, m.actions())
	return recordedRequest{}
}

// count 返回指定 Action 的调用次数
func (m *mockServer) count(action string) int {
	m.mu.Lock()
	defer m.mu.Unlock()

	n := 0
	for _, r := range m.requests {
		if r.Action == action {
			n++
		}
	}
	return n
}

// jsonBody 构造 JSON 响应体
func jsonBody(fields map[string]string) string {
	parts := make([]string, 0, len(fields))
	for k, v := range fields {
		parts = append(parts, `"`+k+`":"`+v+`"`)
	}
	return "{" + strings.Join(parts, ",") + "}"
}
