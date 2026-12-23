package aliyun

import (
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aliyun/aliyun-oss-go-sdk/oss"
	"github.com/wuvikr-go/cert-deploy/conf"
	"github.com/wuvikr-go/cert-deploy/internal/cert"
)

// TestMatchCDN 按证书域名匹配 CDN 加速域名
func TestMatchCDN(t *testing.T) {
	m := newMockServer(t, func(action string, r *http.Request) (int, string) {
		switch action {
		case "DescribeUserDomains":
			return 200, `{"RequestId":"req-1","Domains":{"PageData":[{"DomainName":"www.smartee.cn","Cname":"www.smartee.cn.w.kunlun.com"},{"DomainName":"other.org","Cname":"other.org.w.kunlun.com"}]}}`
		case "DescribeCdnSSLCertificateList":
			return 200, `{"RequestId":"req-2","CertificateListModel":{"CertList":{"Cert":[{"CertId":1001,"CertName":"old-cert","Fingerprint":"AA:BB"}]}}}`
		}
		return 400, `{"Code":"InvalidAction.NotFound"}`
	})

	bundle := newTestBundle(t, "*.smartee.cn")
	matches, _, err := matchCDN(mockOptions(m.URL), bundle, Hints{})
	if err != nil {
		t.Fatalf("匹配 CDN 域名失败: %v", err)
	}
	if len(matches) != 1 {
		t.Fatalf("匹配的域名数量不正确: %d", len(matches))
	}
	if matches[0].Key != "cdn:www.smartee.cn" {
		t.Errorf("标识不正确: %s", matches[0].Key)
	}
	if matches[0].CurrentCert != "old-cert 指纹=AA:BB" {
		t.Errorf("当前证书描述不正确: %s", matches[0].CurrentCert)
	}
	if matches[0].Target.Domain != "www.smartee.cn" {
		t.Errorf("目标域名不正确: %s", matches[0].Target.Domain)
	}
}

// TestMatchCDNNoMatch 没有匹配的资源时返回空列表
func TestMatchCDNNoMatch(t *testing.T) {
	m := newMockServer(t, func(action string, r *http.Request) (int, string) {
		if action == "DescribeUserDomains" {
			return 200, `{"RequestId":"req-1","Domains":{"PageData":[{"DomainName":"other.org"}]}}`
		}
		return 200, `{"RequestId":"req-2"}`
	})

	bundle := newTestBundle(t, "*.smartee.cn")
	matches, _, err := matchCDN(mockOptions(m.URL), bundle, Hints{})
	if err != nil {
		t.Fatalf("匹配 CDN 域名失败: %v", err)
	}
	if len(matches) != 0 {
		t.Errorf("没有匹配时应返回空列表: %v", matches)
	}
}

// TestMatchWAF 按证书域名匹配 WAF 域名
func TestMatchWAF(t *testing.T) {
	m := newMockServer(t, func(action string, r *http.Request) (int, string) {
		switch action {
		case "DescribeInstance":
			return 200, `{"RequestId":"req-1","InstanceId":"waf_v2_public_cn-test","RegionId":"cn-hangzhou"}`
		case "DescribeDomains":
			return 200, `{"RequestId":"req-2","Domains":[{"Domain":"www.smartee.cn","Cname":"www.smartee.cn.waf.aliyuncs.com"},{"Domain":"other.org"}]}`
		case "DescribeCerts":
			return 200, `{"RequestId":"req-3","Certs":[{"CertIdentifier":"1639-cn-hangzhou","CertName":"old-cert","AfterDate":1976256736582}]}`
		}
		return 400, `{"Code":"InvalidAction.NotFound"}`
	})

	bundle := newTestBundle(t, "*.smartee.cn")
	matches, _, err := matchWAF(mockOptions(m.URL), bundle, Hints{})
	if err != nil {
		t.Fatalf("匹配 WAF 域名失败: %v", err)
	}
	if len(matches) != 1 {
		t.Fatalf("匹配的域名数量不正确: %d", len(matches))
	}
	if matches[0].Key != "waf:waf_v2_public_cn-test:www.smartee.cn" {
		t.Errorf("标识不正确: %s", matches[0].Key)
	}
	if !strings.Contains(matches[0].CurrentCert, "old-cert") {
		t.Errorf("当前证书描述不正确: %s", matches[0].CurrentCert)
	}
	if matches[0].Target.InstanceID != "waf_v2_public_cn-test" {
		t.Errorf("目标实例不正确: %s", matches[0].Target.InstanceID)
	}
}

// TestMatchOSS 按证书域名匹配 OSS 自定义域名
func TestMatchOSS(t *testing.T) {
	m := newMockServerWithResolver(t, ossActionResolver, func(action string, r *http.Request) (int, string) {
		switch action {
		case "ListBuckets":
			return 200, `<?xml version="1.0" encoding="UTF-8"?>
<ListAllMyBucketsResult>
  <Owner><ID>owner</ID><DisplayName>owner</DisplayName></Owner>
  <Buckets>
    <Bucket><Name>my-bucket</Name><Location>oss-cn-shanghai</Location><Region>cn-shanghai</Region></Bucket>
  </Buckets>
</ListAllMyBucketsResult>`
		case "ListBucketCname":
			return 200, ossCnameXML("static.smartee.cn", "AA:BB:CC")
		}
		return 400, "<Error><Code>AccessDenied</Code></Error>"
	})

	opts := mockOptions(m.URL)
	opts.AccessKeyID = "test-access-key-id"
	opts.AccessKeySecret = "test-access-key-secret"

	bundle := newTestBundle(t, "*.smartee.cn")
	matches, _, err := matchOSS(opts, bundle, Hints{})
	if err != nil {
		t.Fatalf("匹配 OSS 域名失败: %v", err)
	}
	if len(matches) != 1 {
		t.Fatalf("匹配的域名数量不正确: %d", len(matches))
	}
	if matches[0].Key != "oss:my-bucket:static.smartee.cn" {
		t.Errorf("标识不正确: %s", matches[0].Key)
	}
	if !strings.Contains(matches[0].CurrentCert, "AA:BB:CC") {
		t.Errorf("当前证书描述不正确: %s", matches[0].CurrentCert)
	}
	if matches[0].Target.Bucket != "my-bucket" {
		t.Errorf("目标 Bucket 不正确: %s", matches[0].Target.Bucket)
	}
}

// TestMatchALB 按证书域名匹配 ALB 监听
func TestMatchALB(t *testing.T) {
	m := newMockServer(t, func(action string, r *http.Request) (int, string) {
		switch action {
		case "ListLoadBalancers":
			return 200, `{"RequestId":"req-1","LoadBalancers":[{"LoadBalancerId":"alb-xxx"}]}`
		case "ListListeners":
			return 200, `{"RequestId":"req-2","Listeners":[{"ListenerId":"lbl-xxx","LoadBalancerId":"alb-xxx","ListenerPort":443,"ListenerProtocol":"HTTPS"}]}`
		case "ListRules":
			return 200, `{"RequestId":"req-3","Rules":[{"RuleId":"rule-1","RuleConditions":[{"HostConfig":{"Values":["www.smartee.cn"]}}]}]}`
		case "ListListenerCertificates":
			return 200, `{"RequestId":"req-4","Certificates":[{"CertificateId":"493-cn-hangzhou","CertificateType":"ServerCertificate"}]}`
		}
		return 400, `{"Code":"InvalidAction.NotFound"}`
	})

	bundle := newTestBundle(t, "*.smartee.cn")
	matches, _, err := matchALB(mockOptions(m.URL), bundle, Hints{})
	if err != nil {
		t.Fatalf("匹配 ALB 监听失败: %v", err)
	}
	if len(matches) != 1 {
		t.Fatalf("匹配的监听数量不正确: %d", len(matches))
	}
	if matches[0].Key != "alb:lbl-xxx" {
		t.Errorf("标识不正确: %s", matches[0].Key)
	}
	if matches[0].Domain != "www.smartee.cn" {
		t.Errorf("命中域名不正确: %s", matches[0].Domain)
	}
	if !strings.Contains(matches[0].CurrentCert, "493-cn-hangzhou") {
		t.Errorf("当前证书描述不正确: %s", matches[0].CurrentCert)
	}
}

// TestOSSEndpoint 按地域推导 endpoint,统一走 HTTPS
func TestOSSEndpoint(t *testing.T) {
	cases := map[string]string{
		"cn-shanghai":     "https://oss-cn-shanghai.aliyuncs.com",
		"oss-cn-hongkong": "https://oss-cn-hongkong.aliyuncs.com",
		"eu-west-1":       "https://oss-eu-west-1.aliyuncs.com",
		"":                "",
	}
	for region, want := range cases {
		if got := ossEndpoint(region); got != want {
			t.Errorf("地域 %s 的 endpoint 不正确: %s != %s", region, got, want)
		}
	}
}

// TestBucketRegion 兼容 Region 与 Location 两种地域字段
func TestBucketRegion(t *testing.T) {
	if got := bucketRegion(oss.BucketProperties{Region: "cn-shanghai"}); got != "cn-shanghai" {
		t.Errorf("Region 解析不正确: %s", got)
	}
	if got := bucketRegion(oss.BucketProperties{Location: "oss-cn-hongkong"}); got != "cn-hongkong" {
		t.Errorf("Location 解析不正确: %s", got)
	}
}

// TestMatchOSSUpToDate 云端证书与本地一致时应标记为无需替换
func TestMatchOSSUpToDate(t *testing.T) {
	bundle := newTestBundle(t, "*.smartee.cn")
	fingerprint := strings.ToUpper(bundle.SHA1)

	m := newMockServerWithResolver(t, ossActionResolver, func(action string, r *http.Request) (int, string) {
		switch action {
		case "ListBuckets":
			return 200, `<?xml version="1.0" encoding="UTF-8"?>
<ListAllMyBucketsResult>
  <Buckets><Bucket><Name>my-bucket</Name><Region>cn-shanghai</Region></Bucket></Buckets>
</ListAllMyBucketsResult>`
		case "ListBucketCname":
			return 200, ossCnameXML("static.smartee.cn", fingerprint)
		}
		return 400, "<Error><Code>AccessDenied</Code></Error>"
	})

	opts := mockOptions(m.URL)
	opts.AccessKeyID = "test-access-key-id"
	opts.AccessKeySecret = "test-access-key-secret"

	matches, _, err := matchOSS(opts, bundle, Hints{})
	if err != nil {
		t.Fatalf("匹配 OSS 域名失败: %v", err)
	}
	if len(matches) != 1 {
		t.Fatalf("匹配的域名数量不正确: %d", len(matches))
	}
	if !matches[0].UpToDate {
		t.Error("云端证书与本地一致时应标记为无需替换")
	}
}

// TestMatchCDNUpToDate CDN 指纹一致时应标记为无需替换
func TestMatchCDNUpToDate(t *testing.T) {
	bundle := newTestBundle(t, "*.smartee.cn")

	m := newMockServer(t, func(action string, r *http.Request) (int, string) {
		switch action {
		case "DescribeUserDomains":
			return 200, `{"RequestId":"req-1","Domains":{"PageData":[{"DomainName":"www.smartee.cn"}]}}`
		case "DescribeCdnSSLCertificateList":
			return 200, `{"RequestId":"req-2","CertificateListModel":{"CertList":{"Cert":[{"CertName":"new-cert","Fingerprint":"` + strings.ToUpper(bundle.SHA1) + `"}]}}}`
		}
		return 400, `{"Code":"InvalidAction.NotFound"}`
	})

	matches, _, err := matchCDN(mockOptions(m.URL), bundle, Hints{})
	if err != nil {
		t.Fatalf("匹配 CDN 域名失败: %v", err)
	}
	if len(matches) != 1 {
		t.Fatalf("匹配的域名数量不正确: %d", len(matches))
	}
	if !matches[0].UpToDate {
		t.Error("指纹一致时应标记为无需替换")
	}
}

// TestMatchOSSOnlyHintBuckets 只扫描提示里指定的 Bucket
func TestMatchOSSOnlyHintBuckets(t *testing.T) {
	m := newMockServerWithResolver(t, ossActionResolver, func(action string, r *http.Request) (int, string) {
		switch action {
		case "ListBuckets":
			return 200, `<?xml version="1.0" encoding="UTF-8"?>
<ListAllMyBucketsResult>
  <Buckets>
    <Bucket><Name>wanted</Name><Region>cn-shanghai</Region></Bucket>
    <Bucket><Name>other</Name><Region>cn-hongkong</Region></Bucket>
  </Buckets>
</ListAllMyBucketsResult>`
		case "ListBucketCname":
			if strings.Contains(r.URL.Path, "/wanted/") {
				return 200, ossCnameXML("wanted.smartee.cn", "AA:BB")
			}
			return 200, ossCnameXML("other.smartee.cn", "AA:BB")
		}
		return 400, "<Error><Code>AccessDenied</Code></Error>"
	})

	opts := mockOptions(m.URL)
	opts.AccessKeyID = "test-access-key-id"
	opts.AccessKeySecret = "test-access-key-secret"

	matches, _, err := matchOSS(opts, newTestBundle(t, "*.smartee.cn"), Hints{Buckets: []string{"wanted"}})
	if err != nil {
		t.Fatalf("匹配 OSS 域名失败: %v", err)
	}
	if len(matches) != 1 {
		t.Fatalf("应只匹配指定的 Bucket,实际 %d 个: %v", len(matches), matches)
	}
	if matches[0].Key != "oss:wanted:wanted.smartee.cn" {
		t.Errorf("匹配结果不正确: %s", matches[0].Key)
	}
	if n := m.count("ListBucketCname"); n != 1 {
		t.Errorf("应只查询 1 个 Bucket 的自定义域名,实际 %d 次", n)
	}
}

// TestMatchOSSConcurrent 多个 Bucket 应被并发扫描且结果按标识排序
func TestMatchOSSConcurrent(t *testing.T) {
	m := newMockServerWithResolver(t, ossActionResolver, func(action string, r *http.Request) (int, string) {
		switch action {
		case "ListBuckets":
			return 200, `<?xml version="1.0" encoding="UTF-8"?>
<ListAllMyBucketsResult>
  <Buckets>
    <Bucket><Name>b-bucket</Name><Region>cn-shanghai</Region></Bucket>
    <Bucket><Name>a-bucket</Name><Region>cn-shanghai</Region></Bucket>
  </Buckets>
</ListAllMyBucketsResult>`
		case "ListBucketCname":
			domain := strings.Trim(r.URL.Path, "/")
			return 200, ossCnameXML(domain+".smartee.cn", "AA:BB")
		}
		return 400, "<Error><Code>AccessDenied</Code></Error>"
	})

	opts := mockOptions(m.URL)
	opts.AccessKeyID = "test-access-key-id"
	opts.AccessKeySecret = "test-access-key-secret"

	matches, _, err := matchOSS(opts, newTestBundle(t, "*.smartee.cn"), Hints{})
	if err != nil {
		t.Fatalf("匹配 OSS 域名失败: %v", err)
	}
	if len(matches) != 2 {
		t.Fatalf("匹配数量不正确: %d", len(matches))
	}
	if matches[0].Key > matches[1].Key {
		t.Errorf("结果应按标识排序: %s > %s", matches[0].Key, matches[1].Key)
	}
}

// TestOSSClientTimeouts 客户端应带上超时并限制重试次数
func TestOSSClientTimeouts(t *testing.T) {
	client, err := newOSSClient(Options{
		Region:           "cn-shanghai",
		AccessKeyID:      "id",
		AccessKeySecret:  "secret",
		ConnectTimeout:   3 * time.Second,
		ReadWriteTimeout: 8 * time.Second,
	})
	if err != nil {
		t.Fatalf("创建 OSS 客户端失败: %v", err)
	}
	if client.Config.HTTPTimeout.ConnectTimeout != 3*time.Second {
		t.Errorf("连接超时不正确: %v", client.Config.HTTPTimeout.ConnectTimeout)
	}
	if client.Config.HTTPTimeout.ReadWriteTimeout != 8*time.Second {
		t.Errorf("读写超时不正确: %v", client.Config.HTTPTimeout.ReadWriteTimeout)
	}
	if client.Config.RetryTimes != 1 {
		t.Errorf("重试次数应限制为 1: %d", client.Config.RetryTimes)
	}
}

// TestMatchAllUsesConfiguredRegion 匹配时使用配置里的地域
func TestMatchAllUsesConfiguredRegion(t *testing.T) {
	origin := matchFuncs
	defer func() { matchFuncs = origin }()

	seen := make(map[string]string)
	matchFuncs = map[string]MatchFunc{
		conf.TypeCDN: func(opts Options, b *cert.Bundle, _ Hints) ([]Match, ScanStats, error) {
			seen[conf.TypeCDN] = opts.Region
			return nil, ScanStats{}, nil
		},
		conf.TypeWAF: func(opts Options, b *cert.Bundle, _ Hints) ([]Match, ScanStats, error) {
			seen[conf.TypeWAF] = opts.Region
			return nil, ScanStats{}, nil
		},
	}

	opts := Options{Region: "cn-shanghai"}
	if _, _, err := MatchAll(opts, newTestBundle(t), nil, Hints{}); err != nil {
		t.Fatalf("匹配失败: %v", err)
	}

	if seen[conf.TypeCDN] != "cn-shanghai" {
		t.Errorf("未特殊处理的产品应使用配置地域: %s", seen[conf.TypeCDN])
	}
}

// TestMatchALBNoRuleMatch 有实例和规则但主机名不匹配时应返回空
func TestMatchALBNoRuleMatch(t *testing.T) {
	m := newMockServer(t, func(action string, r *http.Request) (int, string) {
		switch action {
		case "ListLoadBalancers":
			return 200, `{"RequestId":"req-1","LoadBalancers":[{"LoadBalancerId":"alb-xxx"}]}`
		case "ListListeners":
			return 200, `{"RequestId":"req-2","Listeners":[{"ListenerId":"lbl-xxx","ListenerPort":443,"ListenerProtocol":"HTTPS"}]}`
		case "ListRules":
			return 200, `{"RequestId":"req-3","Rules":[{"RuleId":"rule-1","RuleConditions":[{"HostConfig":{"Values":["other.example.com"]}}]}]}`
		case "ListListenerCertificates":
			return 200, `{"RequestId":"req-4","Certificates":[{"CertificateId":"493-cn-hangzhou"}]}`
		}
		return 400, `{"Code":"InvalidAction.NotFound"}`
	})

	matches, _, err := matchALB(mockOptions(m.URL), newTestBundle(t, "*.smartee.cn"), Hints{})
	if err != nil {
		t.Fatalf("匹配 ALB 失败: %v", err)
	}
	if len(matches) != 0 {
		t.Errorf("主机名不匹配时应返回空: %v", matches)
	}
}

// TestWAFRegion WAF 地域固定,不跟随配置
func TestWAFRegion(t *testing.T) {
	cases := map[string]string{
		"cn-shanghai":    wafRegionCN,
		"cn-hangzhou":    wafRegionCN,
		"ap-southeast-1": wafRegionIntl,
		"":               wafRegionCN,
	}
	for configured, want := range cases {
		if got := wafRegion(configured); got != want {
			t.Errorf("配置地域 %q 时 WAF 地域应为 %s,实际 %s", configured, want, got)
		}
	}
}

// TestMatchWAFUsesFixedRegion WAF 匹配应使用固定地域,而不是配置地域
func TestMatchWAFUsesFixedRegion(t *testing.T) {
	var seenRegion string
	m := newMockServer(t, func(action string, r *http.Request) (int, string) {
		if action == "DescribeInstance" {
			seenRegion = r.FormValue("RegionId")
			if seenRegion == "" {
				seenRegion = r.URL.Query().Get("RegionId")
			}
			return 200, `{"RequestId":"req-1","InstanceId":"waf_v2_public_cn-test"}`
		}
		if action == "DescribeDomains" {
			return 200, `{"RequestId":"req-2","Domains":[]}`
		}
		return 400, `{"Code":"InvalidAction.NotFound"}`
	})

	opts := mockOptions(m.URL)
	opts.Region = "cn-shanghai"

	if _, _, err := matchWAF(opts, newTestBundle(t, "*.smartee.cn"), Hints{}); err != nil {
		t.Fatalf("匹配 WAF 失败: %v", err)
	}
	if seenRegion != wafRegionCN {
		t.Errorf("WAF 应使用固定地域 %s,实际 %s", wafRegionCN, seenRegion)
	}
}

// TestMatchOSSRetriesFailedBuckets 读取失败的 Bucket 应重试一次
func TestMatchOSSRetriesFailedBuckets(t *testing.T) {
	var attempts int32
	m := newMockServerWithResolver(t, ossActionResolver, func(action string, r *http.Request) (int, string) {
		switch action {
		case "ListBuckets":
			return 200, `<?xml version="1.0" encoding="UTF-8"?>
<ListAllMyBucketsResult>
  <Buckets><Bucket><Name>flaky</Name><Region>cn-shanghai</Region></Bucket></Buckets>
</ListAllMyBucketsResult>`
		case "ListBucketCname":
			// 第一次失败,重试时成功
			if atomic.AddInt32(&attempts, 1) == 1 {
				return 500, "<Error><Code>InternalError</Code></Error>"
			}
			return 200, ossCnameXML("flaky.smartee.cn", "AA:BB")
		}
		return 400, "<Error><Code>AccessDenied</Code></Error>"
	})

	opts := mockOptions(m.URL)
	opts.AccessKeyID = "test-access-key-id"
	opts.AccessKeySecret = "test-access-key-secret"

	matches, stats, err := matchOSS(opts, newTestBundle(t, "*.smartee.cn"), Hints{})
	if err != nil {
		t.Fatalf("匹配 OSS 失败: %v", err)
	}
	if len(matches) != 1 {
		t.Fatalf("重试后应匹配到 1 个,实际 %d 个", len(matches))
	}
	if !strings.Contains(stats.Detail, "失败=0") {
		t.Errorf("重试成功后不应再有失败: %s", stats.Detail)
	}
	if atomic.LoadInt32(&attempts) < 2 {
		t.Errorf("应发生重试,实际请求 %d 次", attempts)
	}
}

// TestMatchOSSReportsFailedBuckets 重试后仍失败的 Bucket 应在统计里体现
func TestMatchOSSReportsFailedBuckets(t *testing.T) {
	m := newMockServerWithResolver(t, ossActionResolver, func(action string, r *http.Request) (int, string) {
		switch action {
		case "ListBuckets":
			return 200, `<?xml version="1.0" encoding="UTF-8"?>
<ListAllMyBucketsResult>
  <Buckets>
    <Bucket><Name>ok-bucket</Name><Region>cn-shanghai</Region></Bucket>
    <Bucket><Name>bad-bucket</Name><Region>us-west-1</Region></Bucket>
  </Buckets>
</ListAllMyBucketsResult>`
		case "ListBucketCname":
			if strings.Contains(r.URL.Path, "/bad-bucket/") {
				return 403, "<Error><Code>AccessDenied</Code></Error>"
			}
			return 200, ossCnameXML("ok.smartee.cn", "AA:BB")
		}
		return 400, "<Error><Code>AccessDenied</Code></Error>"
	})

	opts := mockOptions(m.URL)
	opts.AccessKeyID = "test-access-key-id"
	opts.AccessKeySecret = "test-access-key-secret"

	matches, stats, err := matchOSS(opts, newTestBundle(t, "*.smartee.cn"), Hints{})
	if err != nil {
		t.Fatalf("匹配 OSS 失败: %v", err)
	}
	if len(matches) != 1 {
		t.Fatalf("正常的 Bucket 应正常匹配,实际 %d 个", len(matches))
	}
	if !strings.Contains(stats.Detail, "失败=1") {
		t.Errorf("统计应体现失败的 Bucket: %s", stats.Detail)
	}
	if !strings.Contains(stats.Detail, "cn-shanghai×1") || !strings.Contains(stats.Detail, "us-west-1×1") {
		t.Errorf("统计应包含各地域的 Bucket 数量: %s", stats.Detail)
	}
}

// TestFormatRegionCounts 地域统计按名称排序
func TestFormatRegionCounts(t *testing.T) {
	got := formatRegionCounts(map[string]int{"us-west-1": 2, "cn-shanghai": 5})
	if got != "cn-shanghai×5 us-west-1×2" {
		t.Errorf("地域统计不正确: %s", got)
	}
}

// TestListAllBucketsPagination Bucket 列表应翻页取全
func TestListAllBucketsPagination(t *testing.T) {
	var markers []string
	m := newMockServerWithResolver(t, ossActionResolver, func(action string, r *http.Request) (int, string) {
		if action != "ListBuckets" {
			return 400, "<Error><Code>AccessDenied</Code></Error>"
		}
		marker := r.URL.Query().Get("marker")
		markers = append(markers, marker)

		if marker == "" {
			return 200, `<?xml version="1.0" encoding="UTF-8"?>
<ListAllMyBucketsResult>
  <IsTruncated>true</IsTruncated>
  <NextMarker>b2</NextMarker>
  <Buckets><Bucket><Name>b1</Name><Region>cn-shanghai</Region></Bucket></Buckets>
</ListAllMyBucketsResult>`
		}
		return 200, `<?xml version="1.0" encoding="UTF-8"?>
<ListAllMyBucketsResult>
  <IsTruncated>false</IsTruncated>
  <Buckets><Bucket><Name>b2</Name><Region>us-west-1</Region></Bucket></Buckets>
</ListAllMyBucketsResult>`
	})

	opts := mockOptions(m.URL)
	opts.AccessKeyID = "test-access-key-id"
	opts.AccessKeySecret = "test-access-key-secret"

	client, err := newOSSClient(opts)
	if err != nil {
		t.Fatalf("创建 OSS 客户端失败: %v", err)
	}

	buckets, err := listAllBuckets(client)
	if err != nil {
		t.Fatalf("拉取 Bucket 失败: %v", err)
	}
	if len(buckets) != 2 {
		t.Fatalf("应取到两页共 2 个 Bucket,实际 %d 个", len(buckets))
	}
	if buckets[1].Name != "b2" {
		t.Errorf("第二页的 Bucket 应被取到: %v", buckets)
	}
	if len(markers) != 2 || markers[1] != "b2" {
		t.Errorf("第二次请求应带上 marker=b2,实际: %v", markers)
	}
}

// TestMatchOSSCountsEmptyBuckets 没有自定义域名的 Bucket 应在统计里体现
func TestMatchOSSCountsEmptyBuckets(t *testing.T) {
	m := newMockServerWithResolver(t, ossActionResolver, func(action string, r *http.Request) (int, string) {
		switch action {
		case "ListBuckets":
			return 200, `<?xml version="1.0" encoding="UTF-8"?>
<ListAllMyBucketsResult>
  <Buckets>
    <Bucket><Name>with-cname</Name><Region>cn-shanghai</Region></Bucket>
    <Bucket><Name>no-cname</Name><Region>cn-shanghai</Region></Bucket>
  </Buckets>
</ListAllMyBucketsResult>`
		case "ListBucketCname":
			if strings.Contains(r.URL.Path, "/no-cname/") {
				return 200, `<?xml version="1.0" encoding="UTF-8"?><ListCnameResult><Bucket>no-cname</Bucket><Owner>owner</Owner></ListCnameResult>`
			}
			return 200, ossCnameXML("with.smartee.cn", "AA:BB")
		}
		return 400, "<Error><Code>AccessDenied</Code></Error>"
	})

	opts := mockOptions(m.URL)
	opts.AccessKeyID = "test-access-key-id"
	opts.AccessKeySecret = "test-access-key-secret"

	matches, stats, err := matchOSS(opts, newTestBundle(t, "*.smartee.cn"), Hints{})
	if err != nil {
		t.Fatalf("匹配 OSS 失败: %v", err)
	}
	if len(matches) != 1 {
		t.Fatalf("应匹配到 1 个,实际 %d 个", len(matches))
	}
	if !strings.Contains(stats.Detail, "无自定义域名=1") {
		t.Errorf("统计应体现没有自定义域名的 Bucket: %s", stats.Detail)
	}
}

// TestRelaxedOptions 重试时应放宽超时
func TestRelaxedOptions(t *testing.T) {
	got := relaxedOptions(Options{})
	if got.ConnectTimeout != 10*time.Second {
		t.Errorf("连接超时应翻倍: %v", got.ConnectTimeout)
	}
	if got.ReadWriteTimeout != 30*time.Second {
		t.Errorf("读写超时应翻倍: %v", got.ReadWriteTimeout)
	}

	custom := relaxedOptions(Options{ConnectTimeout: 3 * time.Second, ReadWriteTimeout: 8 * time.Second})
	if custom.ConnectTimeout != 6*time.Second || custom.ReadWriteTimeout != 16*time.Second {
		t.Errorf("自定义超时也应翻倍: %v %v", custom.ConnectTimeout, custom.ReadWriteTimeout)
	}
}

// TestEndpointVariants endpoint 候选应优先 HTTPS 再回退 HTTP
func TestEndpointVariants(t *testing.T) {
	got := endpointVariants("", "eu-west-1")
	if len(got) != 2 || got[0] != "https://oss-eu-west-1.aliyuncs.com" || got[1] != "http://oss-eu-west-1.aliyuncs.com" {
		t.Errorf("按地域推导的候选不正确: %v", got)
	}

	// 显式 endpoint 只替换 scheme,主机名保持不变
	got = endpointVariants("http://127.0.0.1:8080", "cn-shanghai")
	if len(got) != 2 || got[0] != "https://127.0.0.1:8080" || got[1] != "http://127.0.0.1:8080" {
		t.Errorf("显式 endpoint 的候选不正确: %v", got)
	}

	if got := endpointVariants("", ""); len(got) != 0 {
		t.Errorf("没有地域时应返回空: %v", got)
	}
}

// TestMatchOSSFallbackToHTTP HTTPS 不通时应回退到 HTTP
func TestMatchOSSFallbackToHTTP(t *testing.T) {
	var httpsAttempts int32
	m := newMockServerWithResolver(t, ossActionResolver, func(action string, r *http.Request) (int, string) {
		switch action {
		case "ListBuckets":
			return 200, `<?xml version="1.0" encoding="UTF-8"?>
<ListAllMyBucketsResult>
  <Buckets><Bucket><Name>hk-bucket</Name><Region>cn-hongkong</Region></Bucket></Buckets>
</ListAllMyBucketsResult>`
		case "ListBucketCname":
			if r.TLS != nil {
				atomic.AddInt32(&httpsAttempts, 1)
			}
			return 200, ossCnameXML("hk.smartee.cn", "AA:BB")
		}
		return 400, "<Error><Code>AccessDenied</Code></Error>"
	})

	opts := mockOptions(m.URL)
	opts.AccessKeyID = "test-access-key-id"
	opts.AccessKeySecret = "test-access-key-secret"

	matches, _, err := matchOSS(opts, newTestBundle(t, "*.smartee.cn"), Hints{})
	if err != nil {
		t.Fatalf("匹配 OSS 失败: %v", err)
	}
	if len(matches) != 1 {
		t.Fatalf("回退后应匹配到 1 个,实际 %d 个", len(matches))
	}
	if !strings.HasPrefix(matches[0].Target.Endpoint, "http://") {
		t.Errorf("HTTPS 不通时目标应使用 HTTP endpoint: %s", matches[0].Target.Endpoint)
	}
}

// TestMatchCLB 匹配扩展域名与监听默认证书
func TestMatchCLB(t *testing.T) {
	bundle := newTestBundle(t, "*.smartee.cn")
	fingerprint := strings.ToUpper(bundle.SHA1)

	m := newMockServer(t, func(action string, r *http.Request) (int, string) {
		switch action {
		case "DescribeLoadBalancers":
			return 200, `{"RequestId":"req-1","LoadBalancers":{"LoadBalancer":[{"LoadBalancerId":"lb-xxx","Address":"1.2.3.4"}]}}`
		case "DescribeLoadBalancerAttribute":
			return 200, `{"RequestId":"req-2","ListenerPorts":{"ListenerPort":[443]}}`
		case "DescribeLoadBalancerHTTPSListenerAttribute":
			return 200, `{"RequestId":"req-3","ServerCertificateId":"cert-default"}`
		case "DescribeDomainExtensions":
			return 200, `{"RequestId":"req-4","DomainExtensions":{"DomainExtension":[{"Domain":"www.smartee.cn","DomainExtensionId":"de-1","ServerCertificateId":"cert-ext"}]}}`
		case "DescribeServerCertificates":
			return 200, `{"RequestId":"req-5","ServerCertificates":{"ServerCertificate":[
				{"ServerCertificateId":"cert-ext","ServerCertificateName":"ext-cert","Fingerprint":"` + fingerprint + `","ExpireTimeStamp":1790000000000},
				{"ServerCertificateId":"cert-default","ServerCertificateName":"default-cert","Fingerprint":"AA:BB","CommonName":"*.smartee.cn","SubjectAlternativeNames":{"SubjectAlternativeName":["smartee.cn"]}}
			]}}`
		}
		return 400, `{"Code":"InvalidAction.NotFound"}`
	})

	matches, stats, err := matchCLB(mockOptions(m.URL), bundle, Hints{})
	if err != nil {
		t.Fatalf("匹配 CLB 失败: %v", err)
	}
	if len(matches) != 2 {
		t.Fatalf("应匹配到扩展域名和默认证书各 1 个,实际 %d 个: %v", len(matches), matches)
	}

	ext := matches[0]
	if ext.Domain != "www.smartee.cn" || ext.Target.DomainExtensionID != "de-1" {
		t.Errorf("扩展域名匹配不正确: %+v", ext)
	}
	if !ext.UpToDate {
		t.Error("扩展域名指纹一致时应标记为无需替换")
	}

	def := matches[1]
	if def.Target.DomainExtensionID != "" {
		t.Errorf("默认证书不应带扩展域名 ID: %+v", def.Target)
	}
	if !strings.Contains(def.Detail, "默认证书") {
		t.Errorf("默认证书的说明不正确: %s", def.Detail)
	}
	if def.UpToDate {
		t.Error("默认证书指纹不一致时应标记为待替换")
	}

	if !strings.Contains(stats.Detail, "域名=") {
		t.Errorf("统计应包含域名数量: %s", stats.Detail)
	}
}

// TestMatchCLBNoInstance 没有实例时返回空
func TestMatchCLBNoInstance(t *testing.T) {
	m := newMockServer(t, func(action string, r *http.Request) (int, string) {
		if action == "DescribeLoadBalancers" {
			return 200, `{"RequestId":"req-1","LoadBalancers":{"LoadBalancer":[]}}`
		}
		return 400, `{"Code":"InvalidAction.NotFound"}`
	})

	matches, _, err := matchCLB(mockOptions(m.URL), newTestBundle(t, "*.smartee.cn"), Hints{})
	if err != nil {
		t.Fatalf("匹配 CLB 失败: %v", err)
	}
	if len(matches) != 0 {
		t.Errorf("没有实例时应返回空: %v", matches)
	}
}

// TestIsNetworkTimeout 网络超时判定
func TestIsNetworkTimeout(t *testing.T) {
	timeout := []error{
		errors.New(`Get "http://x/?cname": dial tcp 1.2.3.4:80: i/o timeout`),
		errors.New("lookup x.aliyuncs.com: no such host"),
		errors.New("context deadline exceeded"),
		errors.New("connection refused"),
	}
	for _, err := range timeout {
		if !IsNetworkTimeout(err) {
			t.Errorf("应判定为网络超时: %v", err)
		}
	}

	notTimeout := []error{
		nil,
		errors.New("oss: service returned error: StatusCode=403, ErrorCode=AccessDenied"),
	}
	for _, err := range notTimeout {
		if IsNetworkTimeout(err) {
			t.Errorf("不应判定为网络超时: %v", err)
		}
	}
}
