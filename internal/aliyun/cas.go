package aliyun

import (
	"context"
	"fmt"
	"strconv"

	cas "github.com/alibabacloud-go/cas-20200407/v4/client"
	"github.com/alibabacloud-go/tea/dara"
	"github.com/wuvikr-go/cert-deploy/conf"
	"github.com/wuvikr-go/cert-deploy/internal/cert"
	"github.com/wuvikr-go/cert-deploy/internal/logger"
)

// CertCenter 封装数字证书管理服务(证书中心),ALB/NLB 只引用这里的证书
type CertCenter struct {
	client *cas.Client
	region string
}

// NewCertCenter 创建证书中心客户端
func NewCertCenter(cfg *conf.Config, region string) (*CertCenter, error) {
	return newCertCenter(cfg, region, Options{
		Region:          region,
		AccessKeyID:     cfg.Aliyun.AccessKeyID,
		AccessKeySecret: cfg.Aliyun.AccessKeySecret,
		SecurityToken:   cfg.Aliyun.SecurityToken,
	})
}

// newCertCenter 创建证书中心客户端,可指定客户端参数
func newCertCenter(cfg *conf.Config, region string, opts Options) (*CertCenter, error) {
	client, err := cas.NewClient(newOpenAPIConfig(opts))
	if err != nil {
		return nil, fmt.Errorf("创建证书中心客户端失败: %w", err)
	}
	return &CertCenter{client: client, region: region}, nil
}

// CertID 返回证书中心中与本地证书一致的证书 ID,不存在则先上传
func (c *CertCenter) CertID(ctx context.Context, b *cert.Bundle, name string) (string, error) {
	certs, err := c.list()
	if err != nil {
		return "", err
	}

	// 指纹一致即视为同一张证书,可能存在多张重复的
	matched := make([]string, 0, 1)
	for _, item := range certs {
		if fingerprintMatched(dara.StringValue(item.FingerPrint), b) {
			matched = append(matched, dara.StringValue(item.CertificateId))
		}
	}

	if len(matched) > 0 {
		if len(matched) > 1 {
			logger.L().Warn().
				Int("duplicates", len(matched)).
				Strs("cert_ids", matched).
				Msg("证书中心存在多张相同证书,复用第一张,建议在控制台清理重复证书")
		}
		logger.L().Info().
			Str("cert_id", matched[0]).
			Int("scanned", len(certs)).
			Msg("数字证书管理服务已存在相同证书,直接复用")
		return matched[0], nil
	}

	logger.L().Info().Int("scanned", len(certs)).Msg("证书中心没有相同证书,准备上传")

	uploadReq := &cas.UploadUserCertificateRequest{
		Name: dara.String(certCenterName(name, b)),
		Cert: dara.String(b.CertPEM),
		Key:  dara.String(b.KeyPEM),
	}
	resp, err := c.client.UploadUserCertificate(uploadReq)
	if err != nil {
		return "", fmt.Errorf("上传证书到数字证书管理服务失败: %w", err)
	}
	if resp.Body == nil {
		return "", fmt.Errorf("上传证书到数字证书管理服务失败: 接口未返回证书 ID")
	}

	certID := dara.StringValue(resp.Body.ResourceId)
	if certID == "" && resp.Body.CertId != nil {
		certID = strconv.FormatInt(dara.Int64Value(resp.Body.CertId), 10)
	}
	if certID == "" {
		return "", fmt.Errorf("上传证书到数字证书管理服务失败: 接口未返回证书 ID")
	}

	logger.L().Info().
		Str("cert_id", certID).
		Str("cert_name", certCenterName(name, b)).
		Str("fingerprint", b.SHA1).
		Msg("证书已上传到数字证书管理服务")
	return certID, nil
}

// 证书列表分页参数
const (
	certListPageSize = 100
	certListMaxPages = 50
)

// list 拉取证书中心的全部证书
//
// 必须翻完所有分页:证书数量多时,只在第一页里找会漏掉已存在的证书,
// 导致每次下发都重复上传
func (c *CertCenter) list() ([]*cas.ListCertificatesResponseBodyCertificateList, error) {
	all := make([]*cas.ListCertificatesResponseBodyCertificateList, 0, certListPageSize)
	firstPageSize := 0

	for page := int32(1); page <= certListMaxPages; page++ {
		req := &cas.ListCertificatesRequest{
			CurrentPage: dara.Int32(page),
			ShowSize:    dara.Int32(certListPageSize),
		}
		resp, err := c.client.ListCertificates(req)
		if err != nil {
			return nil, fmt.Errorf("查询数字证书管理服务证书列表失败: %w", err)
		}
		if resp.Body == nil || len(resp.Body.CertificateList) == 0 {
			break
		}

		items := resp.Body.CertificateList
		if page == 1 {
			firstPageSize = len(items)
		}
		all = append(all, items...)

		// 已取够总数,或本页比首页短(服务端可能把每页限制得比请求的小),说明没有下一页
		if total := dara.Int64Value(resp.Body.TotalCount); total > 0 && int64(len(all)) >= total {
			break
		}
		if len(items) < firstPageSize {
			break
		}
	}
	return all, nil
}

// fingerprintMatched 判断证书中心的指纹是否就是本地这张证书
//
// 指纹可能是 SHA1 也可能是 SHA256,格式也可能是带冒号或不带,统一归一化后比较
func fingerprintMatched(remote string, b *cert.Bundle) bool {
	remote = cert.NormalizeFingerprint(remote)
	if remote == "" {
		return false
	}
	return remote == cert.NormalizeFingerprint(b.SHA1) ||
		remote == cert.NormalizeFingerprint(b.SHA256)
}

// certCenterName 生成证书中心里的证书名称
//
// 证书中心要求同一账号下证书名称唯一,这里附加证书指纹,保证续期时生成新名称且可重复执行
func certCenterName(name string, b *cert.Bundle) string {
	fp := b.SHA256
	if len(fp) > 8 {
		fp = fp[:8]
	}
	return fmt.Sprintf("%s-%s", name, fp)
}
