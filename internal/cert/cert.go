// Package cert 负责加载并校验本地证书与私钥
package cert

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/wuvikr-go/cert-deploy/conf"
)

// Bundle 一次部署使用的证书与私钥
type Bundle struct {
	// CertPEM 叶子证书,已拼接中间证书链
	CertPEM string
	// KeyPEM 私钥内容
	KeyPEM string
	// Leaf 叶子证书对象
	Leaf *x509.Certificate
	// SHA1 叶子证书 SHA1 指纹(十六进制),用于与云端指纹比对
	SHA1 string
	// SHA256 叶子证书 SHA256 指纹(十六进制)
	SHA256 string
	// NotAfter 证书到期时间
	NotAfter time.Time
}

// Load 读取证书与私钥文件,并校验二者是否匹配
func Load(c conf.Cert) (*Bundle, error) {
	certPEM, err := os.ReadFile(c.CertFile)
	if err != nil {
		return nil, fmt.Errorf("读取证书文件 %s 失败: %w", c.CertFile, err)
	}
	keyPEM, err := os.ReadFile(c.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("读取私钥文件 %s 失败: %w", c.KeyFile, err)
	}

	if c.ChainFile != "" {
		chain, err := os.ReadFile(c.ChainFile)
		if err != nil {
			return nil, fmt.Errorf("读取证书链文件 %s 失败: %w", c.ChainFile, err)
		}
		certPEM = append(certPEM, chain...)
	}

	leaf, err := parseLeaf(certPEM)
	if err != nil {
		return nil, err
	}

	key, err := parseKey(keyPEM)
	if err != nil {
		return nil, err
	}
	if err := matchPublicKey(leaf, key); err != nil {
		return nil, err
	}

	sha1Sum := sha1.Sum(leaf.Raw)
	sha256Sum := sha256.Sum256(leaf.Raw)

	return &Bundle{
		CertPEM:  string(certPEM),
		KeyPEM:   string(keyPEM),
		Leaf:     leaf,
		SHA1:     hex.EncodeToString(sha1Sum[:]),
		SHA256:   hex.EncodeToString(sha256Sum[:]),
		NotAfter: leaf.NotAfter,
	}, nil
}

// Covers 判断证书是否覆盖指定域名
func (b *Bundle) Covers(host string) bool {
	return b.Leaf.VerifyHostname(host) == nil
}

// Domains 返回证书覆盖的所有域名(主体 + 扩展),已去重
func (b *Bundle) Domains() []string {
	seen := make(map[string]struct{})
	domains := make([]string, 0, len(b.Leaf.DNSNames)+1)

	add := func(d string) {
		if d == "" {
			return
		}
		if _, ok := seen[d]; ok {
			return
		}
		seen[d] = struct{}{}
		domains = append(domains, d)
	}

	add(b.Leaf.Subject.CommonName)
	for _, d := range b.Leaf.DNSNames {
		add(d)
	}
	return domains
}

// Summary 证书摘要信息
func (b *Bundle) Summary() string {
	return fmt.Sprintf("CN=%s 序列号=%s 到期=%s SHA1=%s",
		b.Leaf.Subject.CommonName, b.Leaf.SerialNumber, b.NotAfter.Format(time.RFC3339), b.SHA1)
}

func parseLeaf(certPEM []byte) (*x509.Certificate, error) {
	for rest := certPEM; len(rest) > 0; {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("解析证书失败: %w", err)
		}
		return cert, nil
	}
	return nil, errors.New("证书文件中没有找到 CERTIFICATE 段落")
}

func parseKey(keyPEM []byte) (crypto.PrivateKey, error) {
	for rest := keyPEM; len(rest) > 0; {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}

		switch {
		case strings.Contains(block.Type, "PRIVATE KEY") && !strings.Contains(block.Type, "ENCRYPTED"):
			if key, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
				return key, nil
			}
			if key, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
				return key, nil
			}
			if key, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
				return key, nil
			}
			return nil, fmt.Errorf("无法解析私钥 %s", block.Type)
		}
	}
	return nil, errors.New("私钥文件中没有找到可用的私钥段落(私钥不能是加密的)")
}

func matchPublicKey(leaf *x509.Certificate, key crypto.PrivateKey) error {
	certPub, err := x509.MarshalPKIXPublicKey(leaf.PublicKey)
	if err != nil {
		return fmt.Errorf("序列化证书公钥失败: %w", err)
	}

	var keyPub crypto.PublicKey
	switch k := key.(type) {
	case *rsa.PrivateKey:
		keyPub = &k.PublicKey
	case *ecdsa.PrivateKey:
		keyPub = &k.PublicKey
	case ed25519.PrivateKey:
		keyPub = k.Public()
	default:
		return fmt.Errorf("不支持的私钥类型: %T", key)
	}

	privPub, err := x509.MarshalPKIXPublicKey(keyPub)
	if err != nil {
		return fmt.Errorf("序列化私钥公钥失败: %w", err)
	}
	if string(certPub) != string(privPub) {
		return errors.New("证书与私钥不匹配")
	}
	return nil
}

// NormalizeFingerprint 统一指纹格式,便于与云端返回值比较
func NormalizeFingerprint(s string) string {
	s = strings.ReplaceAll(s, ":", "")
	s = strings.ReplaceAll(s, " ", "")
	return strings.ToLower(s)
}
