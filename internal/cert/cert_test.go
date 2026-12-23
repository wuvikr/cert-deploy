package cert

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
	"testing"
	"time"

	"github.com/wuvikr-go/cert-deploy/conf"
)

func writePair(t *testing.T, dir string, hosts []string) (certFile, keyFile string, notAfter time.Time) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("生成私钥失败: %v", err)
	}

	notAfter = time.Now().Add(30 * 24 * time.Hour)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(20260101),
		Subject:      pkix.Name{CommonName: hosts[0]},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     notAfter,
		DNSNames:     hosts,
	}

	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("签发证书失败: %v", err)
	}

	certFile = filepath.Join(dir, "cert.pem")
	keyFile = filepath.Join(dir, "cert.key")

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

	return certFile, keyFile, notAfter
}

func TestLoad(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile, notAfter := writePair(t, dir, []string{"www.example.com"})

	bundle, err := Load(conf.Cert{CertFile: certFile, KeyFile: keyFile})
	if err != nil {
		t.Fatalf("加载证书失败: %v", err)
	}

	if !bundle.Covers("www.example.com") {
		t.Error("证书应覆盖 www.example.com")
	}
	if bundle.Covers("other.example.com") {
		t.Error("证书不应覆盖其他域名")
	}
	if !bundle.NotAfter.Equal(notAfter.Truncate(time.Second)) {
		t.Errorf("到期时间不一致: %v != %v", bundle.NotAfter, notAfter)
	}
	if len(bundle.SHA1) != 40 {
		t.Errorf("SHA1 指纹长度异常: %s", bundle.SHA1)
	}
}

func TestLoadKeyMismatch(t *testing.T) {
	dir := t.TempDir()
	certFile, _, _ := writePair(t, dir, []string{"www.example.com"})

	otherDir := t.TempDir()
	_, otherKey, _ := writePair(t, otherDir, []string{"www.example.com"})

	if _, err := Load(conf.Cert{CertFile: certFile, KeyFile: otherKey}); err == nil {
		t.Fatal("证书与私钥不匹配时应返回错误")
	}
}

func TestLoadMissingFile(t *testing.T) {
	if _, err := Load(conf.Cert{CertFile: "/nonexistent/cert.pem", KeyFile: "/nonexistent/cert.key"}); err == nil {
		t.Fatal("文件缺失时应返回错误")
	}
}

func TestNormalizeFingerprint(t *testing.T) {
	if NormalizeFingerprint("3A:49:BC:12") != "3a49bc12" {
		t.Errorf("指纹归一化结果异常: %s", NormalizeFingerprint("3A:49:BC:12"))
	}
}

func TestDomains(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile, _ := writePair(t, dir, []string{"www.example.com", "*.example.com"})

	bundle, err := Load(conf.Cert{CertFile: certFile, KeyFile: keyFile})
	if err != nil {
		t.Fatalf("加载证书失败: %v", err)
	}

	domains := bundle.Domains()
	if len(domains) != 2 {
		t.Fatalf("域名数量不正确: %v", domains)
	}
	if domains[0] != "www.example.com" {
		t.Errorf("主体域名不正确: %s", domains[0])
	}
	if domains[1] != "*.example.com" {
		t.Errorf("扩展域名不正确: %s", domains[1])
	}
}

func TestCoversWildcard(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile, _ := writePair(t, dir, []string{"*.example.com"})

	bundle, err := Load(conf.Cert{CertFile: certFile, KeyFile: keyFile})
	if err != nil {
		t.Fatalf("加载证书失败: %v", err)
	}

	if !bundle.Covers("www.example.com") {
		t.Error("通配符应覆盖一级子域名")
	}
	if bundle.Covers("a.b.example.com") {
		t.Error("通配符不应覆盖多级子域名")
	}
	if bundle.Covers("example.org") {
		t.Error("不应覆盖其他域名")
	}
}
