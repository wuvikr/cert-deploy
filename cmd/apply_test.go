package cmd

import (
	"bytes"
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
)

// writeSelfSigned 生成一份指定域名的自签名证书
func writeSelfSigned(t *testing.T, dir, host string) (certFile, keyFile string) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("生成私钥失败: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(20260101),
		Subject:      pkix.Name{CommonName: host},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(30 * 24 * time.Hour),
		DNSNames:     []string{host},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("签发证书失败: %v", err)
	}

	certFile = filepath.Join(dir, host+".pem")
	keyFile = filepath.Join(dir, host+".key")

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
	return certFile, keyFile
}

// writeCertOnlyConfig 生成一份只有证书、没有 targets 的配置
func writeCertOnlyConfig(t *testing.T) string {
	t.Helper()

	dir := t.TempDir()
	certFile, keyFile := writeSelfSigned(t, dir, "www.example.com")

	configPath := filepath.Join(dir, "cert.yaml")
	config := `aliyun:
  region: cn-hangzhou
certificate:
  name: www.example.com
  cert_file: ` + certFile + `
  key_file: ` + keyFile + `
`
	if err := os.WriteFile(configPath, []byte(config), 0o600); err != nil {
		t.Fatalf("写入配置失败: %v", err)
	}
	return configPath
}

// writeTestFiles 生成一份自签名证书与配置文件
func writeTestFiles(t *testing.T) (configPath, certFile, keyFile string) {
	t.Helper()

	dir := t.TempDir()
	certFile, keyFile = writeSelfSigned(t, dir, "www.example.com")

	configPath = filepath.Join(dir, "cert.yaml")
	config := `aliyun:
  region: cn-hangzhou
certificate:
  name: www.example.com
  cert_file: ` + certFile + `
  key_file: ` + keyFile + `
targets:
  - type: cdn
    domain: www.example.com
`
	if err := os.WriteFile(configPath, []byte(config), 0o600); err != nil {
		t.Fatalf("写入配置失败: %v", err)
	}
	return configPath, certFile, keyFile
}

// TestApplyDryRun dry-run 只打印计划,不做任何变更
func TestApplyDryRun(t *testing.T) {
	configPath, _, _ := writeTestFiles(t)

	cmd := newApplyCommand()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs([]string{"-c", configPath, "--dry-run"})

	if err := cmd.Execute(); err != nil {
		t.Fatalf("dry-run 执行失败: %v", err)
	}
}

// TestApplyMissingConfig 配置不存在时应返回错误
func TestApplyMissingConfig(t *testing.T) {
	cmd := newApplyCommand()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs([]string{"-c", filepath.Join(t.TempDir(), "missing.yaml")})

	if err := cmd.Execute(); err == nil {
		t.Fatal("配置文件不存在时应返回错误")
	}
}

// TestApplyMismatchedKey 证书与私钥不匹配时应返回错误
func TestApplyMismatchedKey(t *testing.T) {
	configPath, _, keyFile := writeTestFiles(t)

	otherKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("生成私钥失败: %v", err)
	}
	otherDER, err := x509.MarshalECPrivateKey(otherKey)
	if err != nil {
		t.Fatalf("序列化私钥失败: %v", err)
	}
	otherPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: otherDER})
	if err := os.WriteFile(keyFile, otherPEM, 0o600); err != nil {
		t.Fatalf("写入私钥失败: %v", err)
	}

	cmd := newApplyCommand()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs([]string{"-c", configPath, "--dry-run"})

	if err := cmd.Execute(); err == nil {
		t.Fatal("证书与私钥不匹配时应返回错误")
	}
}
