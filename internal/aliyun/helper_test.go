package aliyun

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/wuvikr-go/cert-deploy/conf"
	"github.com/wuvikr-go/cert-deploy/internal/cert"
)

// newTestBundle 生成一份自签名证书,用于各 provider 的单元测试
func newTestBundle(t *testing.T, hosts ...string) *cert.Bundle {
	t.Helper()

	if len(hosts) == 0 {
		hosts = []string{"www.example.com"}
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("生成私钥失败: %v", err)
	}

	template := &x509.Certificate{
		SerialNumber: big.NewInt(20260101),
		Subject:      pkix.Name{CommonName: hosts[0]},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(30 * 24 * time.Hour),
		DNSNames:     hosts,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("签发证书失败: %v", err)
	}

	dir := t.TempDir()
	certFile := filepath.Join(dir, "cert.pem")
	keyFile := filepath.Join(dir, "cert.key")

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(certFile, certPEM, 0o600); err != nil {
		t.Fatalf("写入证书失败: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("序列化私钥失败: %v", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(keyFile, keyPEM, 0o600); err != nil {
		t.Fatalf("写入私钥失败: %v", err)
	}

	bundle, err := cert.Load(conf.Cert{CertFile: certFile, KeyFile: keyFile})
	if err != nil {
		t.Fatalf("加载测试证书失败: %v", err)
	}
	return bundle
}

// testConfig 构造只包含必要字段的测试配置
func testConfig() *conf.Config {
	return &conf.Config{
		Aliyun: conf.Aliyun{
			Region:          "cn-hangzhou",
			AccessKeyID:     "test-access-key-id",
			AccessKeySecret: "test-access-key-secret",
		},
	}
}

// mockOptions 指向本地模拟服务器
//
// SDK 会自行拼接协议,因此 endpoint 只保留 host:port
func mockOptions(endpoint string) Options {
	return Options{
		Region:          "cn-hangzhou",
		AccessKeyID:     "test-access-key-id",
		AccessKeySecret: "test-access-key-secret",
		Endpoint:        strings.TrimPrefix(endpoint, "http://"),
		Protocol:        "HTTP",
	}
}
