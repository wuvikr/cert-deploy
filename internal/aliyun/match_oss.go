package aliyun

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aliyun/aliyun-oss-go-sdk/oss"
	"github.com/wuvikr-go/cert-deploy/conf"
	"github.com/wuvikr-go/cert-deploy/internal/cert"
	"github.com/wuvikr-go/cert-deploy/internal/logger"
)

// 扫描 Bucket 的并发数与进度打印间隔
const (
	ossScanConcurrency = 8
	ossProgressEvery   = 10
)

// matchOSS 找出与证书域名匹配的 OSS 自定义域名
//
// 扫描覆盖账号下所有地域的 Bucket:ListBuckets 返回的是全地域的 Bucket,
// 之后按每个 Bucket 自己的地域 endpoint 读取自定义域名,否则会被拒绝。
// 跨境访问容易超时,这里并发扫描并控制超时,单个 Bucket 失败不影响其他 Bucket,
// 失败的 Bucket 会在最后放宽超时重试一次。
func matchOSS(opts Options, b *cert.Bundle, hints Hints) ([]Match, ScanStats, error) {
	client, err := newOSSClient(opts)
	if err != nil {
		return nil, ScanStats{}, err
	}

	allBuckets, err := listAllBuckets(client)
	if err != nil {
		return nil, ScanStats{}, fmt.Errorf("查询 OSS Bucket 失败: %w", err)
	}

	targets, regionBuckets := selectBuckets(allBuckets, hints.Buckets)

	scanner := &ossScanner{bundle: b, clients: map[string]*oss.Client{}}
	failed := scanner.scan(targets, opts)
	if len(failed) > 0 {
		logger.L().Warn().
			Int("buckets", len(failed)).
			Strs("names", bucketNames(failed)).
			Msg("部分 Bucket 读取自定义域名失败,放宽超时重试一次")
		failed = scanner.scan(failed, relaxedOptions(opts))
	}
	if len(failed) > 0 {
		logger.L().Warn().
			Int("buckets", len(failed)).
			Strs("names", bucketNames(failed)).
			Msg("重试后仍失败,这些 Bucket 的自定义域名未被扫描到")
	}
	LogProxyHint(int(scanner.timeouts.Load()))

	stats := ScanStats{
		Resources: scanner.cnames,
		Detail: fmt.Sprintf("Bucket=%d 成功=%d 失败=%d 无自定义域名=%d 自定义域名=%d 地域=%s",
			len(targets), len(targets)-len(failed), len(failed), scanner.emptyBuckets, scanner.cnames,
			formatRegionCounts(regionBuckets)),
	}
	return scanner.sortedMatches(), stats, nil
}

// ossScanner 并发扫描 Bucket 自定义域名并收集匹配结果
type ossScanner struct {
	bundle *cert.Bundle

	mu           sync.Mutex
	clients      map[string]*oss.Client
	matches      []Match
	cnames       int
	emptyBuckets int

	// timeouts 因网络超时失败的次数,用于提示开启代理
	timeouts atomic.Int32
}

// scan 并发扫描一批 Bucket,返回读取失败的 Bucket
func (s *ossScanner) scan(batch []oss.BucketProperties, opts Options) []oss.BucketProperties {
	var (
		wg       sync.WaitGroup
		sem      = make(chan struct{}, ossScanConcurrency)
		failures []oss.BucketProperties
		mu       sync.Mutex
		done     atomic.Int32
		failed   atomic.Int32
	)
	start := time.Now()

	logger.L().Info().
		Int("buckets", len(batch)).
		Int("concurrency", ossScanConcurrency).
		Msg("开始扫描 Bucket 自定义域名")

	for _, bucket := range batch {
		wg.Go(func() {
			sem <- struct{}{}
			defer func() { <-sem }()

			if err := s.scanBucket(bucket, opts); err != nil {
				logger.L().Warn().Err(err).
					Str("bucket", bucket.Name).
					Str("region", bucketRegion(bucket)).
					Msg("读取自定义域名失败")

				failed.Add(1)
				if IsNetworkTimeout(err) {
					s.timeouts.Add(1)
				}
				mu.Lock()
				failures = append(failures, bucket)
				mu.Unlock()
			}

			n := done.Add(1)
			if int(n)%ossProgressEvery == 0 || int(n) == len(batch) {
				logger.L().Info().
					Int("done", int(n)).
					Int("total", len(batch)).
					Int("failed", int(failed.Load())).
					Dur("elapsed", time.Since(start)).
					Msg("扫描进度")
			}
		})
	}

	wg.Wait()
	return failures
}

// scanBucket 读取单个 Bucket 的自定义域名,记录匹配结果
func (s *ossScanner) scanBucket(bucket oss.BucketProperties, opts Options) error {
	region := bucketRegion(bucket)

	cnames, endpoint, err := s.readCnames(bucket, opts)
	if err != nil {
		return err
	}
	if !strings.HasPrefix(endpoint, "https://") {
		logger.L().Warn().
			Str("bucket", bucket.Name).
			Str("region", region).
			Str("endpoint", endpoint).
			Msg("HTTPS 不可达,已回退到 HTTP")
	}

	found := make([]Match, 0, len(cnames.Cname))
	for _, cname := range cnames.Cname {
		if cname.Domain == "" || !s.bundle.Covers(cname.Domain) {
			continue
		}
		found = append(found, ossMatch(bucket, region, endpoint, cname, s.bundle))
	}

	logger.L().Debug().
		Str("bucket", bucket.Name).
		Str("region", region).
		Int("cnames", len(cnames.Cname)).
		Int("matched", len(found)).
		Msg("扫描 Bucket")

	s.mu.Lock()
	defer s.mu.Unlock()
	s.cnames += len(cnames.Cname)
	if len(cnames.Cname) == 0 {
		s.emptyBuckets++
	}
	s.matches = append(s.matches, found...)
	return nil
}

// readCnames 依次尝试 HTTPS、HTTP,返回第一个能通的 endpoint
func (s *ossScanner) readCnames(bucket oss.BucketProperties, opts Options) (oss.ListBucketCnameResult, string, error) {
	var lastErr error

	for _, endpoint := range endpointVariants(opts.Endpoint, bucketRegion(bucket)) {
		client, err := s.client(endpoint, opts)
		if err != nil {
			lastErr = err
			continue
		}
		cnames, err := client.ListBucketCname(bucket.Name)
		if err == nil {
			return cnames, endpoint, nil
		}
		lastErr = err
	}
	return oss.ListBucketCnameResult{}, "", lastErr
}

// client 按 endpoint 取(或创建)客户端,同一 endpoint 复用
func (s *ossScanner) client(endpoint string, opts Options) (*oss.Client, error) {
	s.mu.Lock()
	client, ok := s.clients[endpoint]
	s.mu.Unlock()
	if ok {
		return client, nil
	}

	bucketOpts := opts
	bucketOpts.Endpoint = endpoint
	client, err := newOSSClient(bucketOpts)
	if err != nil {
		return nil, err
	}

	s.mu.Lock()
	s.clients[endpoint] = client
	s.mu.Unlock()
	return client, nil
}

// sortedMatches 返回按标识排序的匹配结果,保证多次运行输出稳定
func (s *ossScanner) sortedMatches() []Match {
	matches := slices.Clone(s.matches)
	slices.SortFunc(matches, func(a, b Match) int { return cmp.Compare(a.Key, b.Key) })
	return matches
}

// ossMatch 组装一条 OSS 自定义域名的匹配结果
func ossMatch(bucket oss.BucketProperties, region, endpoint string, cname oss.Cname, b *cert.Bundle) Match {
	current := "未绑定证书"
	upToDate := false
	if cname.Certificate.Fingerprint != "" {
		current = fmt.Sprintf("指纹=%s 有效期=%s",
			cname.Certificate.Fingerprint,
			formatCertDates(cname.Certificate.ValidStartDate, cname.Certificate.ValidEndDate))
		upToDate = cert.NormalizeFingerprint(cname.Certificate.Fingerprint) == cert.NormalizeFingerprint(b.SHA1)
	}

	return Match{
		Type:        conf.TypeOSS,
		Key:         fmt.Sprintf("%s:%s:%s", conf.TypeOSS, bucket.Name, cname.Domain),
		Domain:      cname.Domain,
		Detail:      fmt.Sprintf("Bucket=%s 地域=%s 状态=%s", bucket.Name, region, cname.Status),
		CurrentCert: current,
		UpToDate:    upToDate,
		MatchedBy:   matchedDomain(b, cname.Domain),
		Target: conf.Target{
			Type:   conf.TypeOSS,
			Bucket: bucket.Name,
			Domain: cname.Domain,
			Region: region,
			// 下发时必须用 Bucket 所在地域的 endpoint
			Endpoint: endpoint,
		},
	}
}

// selectBuckets 按提示过滤要扫描的 Bucket,并统计各地域的数量
func selectBuckets(buckets []oss.BucketProperties, only []string) ([]oss.BucketProperties, map[string]int) {
	wanted := make(map[string]struct{}, len(only))
	for _, name := range only {
		wanted[name] = struct{}{}
	}

	targets := make([]oss.BucketProperties, 0, len(buckets))
	regionBuckets := make(map[string]int)
	for _, bucket := range buckets {
		if bucket.Name == "" {
			continue
		}
		if len(wanted) > 0 {
			if _, ok := wanted[bucket.Name]; !ok {
				continue
			}
		}
		targets = append(targets, bucket)
		regionBuckets[bucketRegion(bucket)]++
	}
	return targets, regionBuckets
}

// listAllBuckets 拉取账号下所有地域的 Bucket
//
// ListBuckets 默认每页只返回 100 个,不翻页会漏掉后面的 Bucket
func listAllBuckets(client *oss.Client) ([]oss.BucketProperties, error) {
	const maxKeys = 1000

	all := make([]oss.BucketProperties, 0, maxKeys)
	marker := ""

	for {
		options := []oss.Option{oss.MaxKeys(maxKeys)}
		if marker != "" {
			options = append(options, oss.Marker(marker))
		}

		res, err := client.ListBuckets(options...)
		if err != nil {
			return nil, err
		}
		all = append(all, res.Buckets...)

		if !res.IsTruncated || res.NextMarker == "" {
			break
		}
		marker = res.NextMarker
	}
	return all, nil
}

// relaxedOptions 放宽超时,用于重试跨境访问
func relaxedOptions(opts Options) Options {
	if opts.ConnectTimeout <= 0 {
		opts.ConnectTimeout = 5 * time.Second
	}
	if opts.ReadWriteTimeout <= 0 {
		opts.ReadWriteTimeout = 15 * time.Second
	}
	opts.ConnectTimeout *= 2
	opts.ReadWriteTimeout *= 2
	return opts
}

// bucketNames 取排序后的 Bucket 名列表
func bucketNames(buckets []oss.BucketProperties) []string {
	names := make([]string, 0, len(buckets))
	for _, b := range buckets {
		names = append(names, b.Name)
	}
	slices.Sort(names)
	return names
}

// formatRegionCounts 把各地域的 Bucket 数量拼成便于阅读的文本
func formatRegionCounts(counts map[string]int) string {
	parts := make([]string, 0, len(counts))
	for _, region := range slices.Sorted(maps.Keys(counts)) {
		parts = append(parts, fmt.Sprintf("%s×%d", region, counts[region]))
	}
	return strings.Join(parts, " ")
}

// bucketRegion 取 Bucket 所在地域
func bucketRegion(bucket oss.BucketProperties) string {
	if bucket.Region != "" {
		return bucket.Region
	}
	return strings.TrimPrefix(bucket.Location, "oss-")
}

// ossEndpoint 按地域推导 OSS endpoint,默认走 HTTPS
func ossEndpoint(region string) string {
	host := ossEndpointHost(region)
	if host == "" {
		return ""
	}
	return "https://" + host
}

// ossEndpointHost 按地域推导 OSS 的主机名
func ossEndpointHost(region string) string {
	if region == "" {
		return ""
	}
	host := region
	if !strings.HasPrefix(region, "oss-") {
		host = "oss-" + region
	}
	return host + ".aliyuncs.com"
}

// endpointVariants 返回该 Bucket 可以尝试的 endpoint,优先 HTTPS
//
// 跨境访问时 443 和 80 哪个通因网络而异,先试 HTTPS,不通再回退 HTTP,
// 扫描阶段只读,不涉及证书内容,回退是安全的;真正下发时沿用扫描阶段打通的 endpoint
func endpointVariants(endpoint, region string) []string {
	host := endpoint
	if host == "" {
		host = ossEndpointHost(region)
	} else {
		host = strings.TrimPrefix(strings.TrimPrefix(host, "https://"), "http://")
	}
	if host == "" {
		return nil
	}
	return []string{"https://" + host, "http://" + host}
}
