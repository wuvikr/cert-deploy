package aliyun

import (
	"net/http"
	"strconv"
	"strings"
	"testing"
)

// TestCertCenterReuseExistingCertificate 指纹一致时直接复用证书中心里的证书
func TestCertCenterReuseExistingCertificate(t *testing.T) {
	bundle := newTestBundle(t)
	fingerprint := strings.ToUpper(bundle.SHA1)

	m := newMockServer(t, func(action string, r *http.Request) (int, string) {
		switch action {
		case "ListCertificates":
			return 200, `{"RequestId":"req-1","TotalCount":1,"CertificateList":[{"CertificateId":"4930000000000000-cn-hangzhou","CertificateName":"www.example.com","FingerPrint":"` + fingerprint + `","CertificateStatus":"ISSUED"}]}`
		case "UploadUserCertificate":
			return 200, `{"RequestId":"req-2","CertId":1,"ResourceId":"unexpected"}`
		}
		return 400, `{"Code":"InvalidAction.NotFound"}`
	})

	center, err := newCertCenter(testConfig(), "cn-hangzhou", mockOptions(m.URL))
	if err != nil {
		t.Fatalf("创建证书中心客户端失败: %v", err)
	}

	certID, err := center.CertID(t.Context(), bundle, "www.example.com")
	if err != nil {
		t.Fatalf("获取证书 ID 失败: %v", err)
	}
	if certID != "4930000000000000-cn-hangzhou" {
		t.Errorf("应复用已有证书,实际: %s", certID)
	}
	if n := m.count("UploadUserCertificate"); n != 0 {
		t.Errorf("指纹一致时不应上传证书,实际调用 %d 次", n)
	}
}

// TestCertCenterUploadCertificate 没有匹配的证书时应上传
func TestCertCenterUploadCertificate(t *testing.T) {
	m := newMockServer(t, func(action string, r *http.Request) (int, string) {
		switch action {
		case "ListCertificates":
			return 200, `{"RequestId":"req-1","TotalCount":0,"CertificateList":[]}`
		case "UploadUserCertificate":
			return 200, `{"RequestId":"req-2","CertId":1,"ResourceId":"4930000000000000-cn-hangzhou"}`
		}
		return 400, `{"Code":"InvalidAction.NotFound"}`
	})

	center, err := newCertCenter(testConfig(), "cn-hangzhou", mockOptions(m.URL))
	if err != nil {
		t.Fatalf("创建证书中心客户端失败: %v", err)
	}

	bundle := newTestBundle(t)
	certID, err := center.CertID(t.Context(), bundle, "www.example.com")
	if err != nil {
		t.Fatalf("获取证书 ID 失败: %v", err)
	}
	if certID != "4930000000000000-cn-hangzhou" {
		t.Errorf("证书 ID 不正确: %s", certID)
	}

	upload := m.find(t, "UploadUserCertificate")
	if got := upload.Query.Get("Cert"); !strings.Contains(got, "BEGIN CERTIFICATE") {
		t.Errorf("Cert 应包含证书内容: %s", got)
	}
	if got := upload.Query.Get("Key"); !strings.Contains(got, "PRIVATE KEY") {
		t.Errorf("Key 应包含私钥内容: %s", got)
	}
	if got := upload.Query.Get("Name"); !strings.HasPrefix(got, "www.example.com-") {
		t.Errorf("证书名称应以证书名开头并带指纹后缀: %s", got)
	}
	if got := upload.Query.Get("Name"); !strings.HasSuffix(got, bundle.SHA256[:8]) {
		t.Errorf("证书名称应以指纹结尾: %s", got)
	}
}

// TestCertCenterUploadError 上传失败时应返回错误
func TestCertCenterUploadError(t *testing.T) {
	m := newMockServer(t, func(action string, r *http.Request) (int, string) {
		if action == "ListCertificates" {
			return 200, `{"RequestId":"req-1","CertificateList":[]}`
		}
		return 400, `{"Code":"InvalidParameter","Message":"cert invalid"}`
	})

	center, err := newCertCenter(testConfig(), "cn-hangzhou", mockOptions(m.URL))
	if err != nil {
		t.Fatalf("创建证书中心客户端失败: %v", err)
	}

	if _, err := center.CertID(t.Context(), newTestBundle(t), "www.example.com"); err == nil {
		t.Fatal("上传失败时应返回错误")
	}
}

// TestCertCenterName 证书中心要求名称唯一,续期时名称应随指纹变化
func TestCertCenterName(t *testing.T) {
	bundle := newTestBundle(t)
	name := certCenterName("www.example.com", bundle)
	if !strings.HasPrefix(name, "www.example.com-") {
		t.Errorf("证书名称应以证书名开头: %s", name)
	}
	if !strings.HasSuffix(name, bundle.SHA256[:8]) {
		t.Errorf("证书名称应以指纹结尾: %s", name)
	}
}

// TestCertCenterReuseAcrossPages 证书在第二页时也应被复用
func TestCertCenterReuseAcrossPages(t *testing.T) {
	bundle := newTestBundle(t)
	fingerprint := strings.ToUpper(bundle.SHA1)

	// 第一页返回满页且不含目标证书,第二页才出现
	filler := make([]string, 0, certListPageSize)
	for i := 0; i < certListPageSize; i++ {
		filler = append(filler, `{"CertificateId":"other-`+strconv.Itoa(i)+`","FingerPrint":"AA:BB"}`)
	}

	m := newMockServer(t, func(action string, r *http.Request) (int, string) {
		switch action {
		case "ListCertificates":
			page := r.URL.Query().Get("CurrentPage")
			if page == "" {
				page = r.FormValue("CurrentPage")
			}
			if page == "2" {
				return 200, `{"RequestId":"req-2","TotalCount":` + strconv.Itoa(certListPageSize+1) + `,"CertificateList":[{"CertificateId":"4930000000000000-cn-hangzhou","FingerPrint":"` + fingerprint + `"}]}`
			}
			return 200, `{"RequestId":"req-1","TotalCount":` + strconv.Itoa(certListPageSize+1) + `,"CertificateList":[` + strings.Join(filler, ",") + `]}`
		case "UploadUserCertificate":
			return 200, `{"RequestId":"req-3","ResourceId":"unexpected"}`
		}
		return 400, `{"Code":"InvalidAction.NotFound"}`
	})

	center, err := newCertCenter(testConfig(), "cn-hangzhou", mockOptions(m.URL))
	if err != nil {
		t.Fatalf("创建证书中心客户端失败: %v", err)
	}

	certID, err := center.CertID(t.Context(), bundle, "www.example.com")
	if err != nil {
		t.Fatalf("获取证书 ID 失败: %v", err)
	}
	if certID != "4930000000000000-cn-hangzhou" {
		t.Errorf("应复用第二页的证书,实际: %s", certID)
	}
	if n := m.count("UploadUserCertificate"); n != 0 {
		t.Errorf("已存在相同证书时不应上传,实际调用 %d 次", n)
	}
	if n := m.count("ListCertificates"); n != 2 {
		t.Errorf("应翻两页,实际查询 %d 次", n)
	}
}

// TestCertCenterReuseSHA256 指纹是 SHA256 时也应被复用
func TestCertCenterReuseSHA256(t *testing.T) {
	bundle := newTestBundle(t)

	m := newMockServer(t, func(action string, r *http.Request) (int, string) {
		switch action {
		case "ListCertificates":
			return 200, `{"RequestId":"req-1","TotalCount":1,"CertificateList":[{"CertificateId":"4930000000000000-cn-hangzhou","FingerPrint":"` + strings.ToUpper(bundle.SHA256) + `"}]}`
		case "UploadUserCertificate":
			return 200, `{"RequestId":"req-2","ResourceId":"unexpected"}`
		}
		return 400, `{"Code":"InvalidAction.NotFound"}`
	})

	center, err := newCertCenter(testConfig(), "cn-hangzhou", mockOptions(m.URL))
	if err != nil {
		t.Fatalf("创建证书中心客户端失败: %v", err)
	}

	certID, err := center.CertID(t.Context(), bundle, "www.example.com")
	if err != nil {
		t.Fatalf("获取证书 ID 失败: %v", err)
	}
	if certID != "4930000000000000-cn-hangzhou" {
		t.Errorf("应复用已有证书,实际: %s", certID)
	}
	if n := m.count("UploadUserCertificate"); n != 0 {
		t.Errorf("已存在相同证书时不应上传,实际调用 %d 次", n)
	}
}

// TestCertCenterDuplicateCertificates 存在多张相同证书时复用第一张且不上传
func TestCertCenterDuplicateCertificates(t *testing.T) {
	bundle := newTestBundle(t)
	fingerprint := strings.ToUpper(bundle.SHA1)

	m := newMockServer(t, func(action string, r *http.Request) (int, string) {
		switch action {
		case "ListCertificates":
			return 200, `{"RequestId":"req-1","TotalCount":2,"CertificateList":[{"CertificateId":"first","FingerPrint":"` + fingerprint + `"},{"CertificateId":"second","FingerPrint":"` + fingerprint + `"}]}`
		case "UploadUserCertificate":
			return 200, `{"RequestId":"req-2","ResourceId":"unexpected"}`
		}
		return 400, `{"Code":"InvalidAction.NotFound"}`
	})

	center, err := newCertCenter(testConfig(), "cn-hangzhou", mockOptions(m.URL))
	if err != nil {
		t.Fatalf("创建证书中心客户端失败: %v", err)
	}

	certID, err := center.CertID(t.Context(), bundle, "www.example.com")
	if err != nil {
		t.Fatalf("获取证书 ID 失败: %v", err)
	}
	if certID != "first" {
		t.Errorf("应复用第一张,实际: %s", certID)
	}
	if n := m.count("UploadUserCertificate"); n != 0 {
		t.Errorf("已存在相同证书时不应上传,实际调用 %d 次", n)
	}
}

// TestCertCenterListStopsWhenEmpty 后续分页为空时应停止翻页
func TestCertCenterListStopsWhenEmpty(t *testing.T) {
	m := newMockServer(t, func(action string, r *http.Request) (int, string) {
		if action == "ListCertificates" {
			return 200, `{"RequestId":"req-1","CertificateList":[]}`
		}
		return 400, `{"Code":"InvalidAction.NotFound"}`
	})

	center, err := newCertCenter(testConfig(), "cn-hangzhou", mockOptions(m.URL))
	if err != nil {
		t.Fatalf("创建证书中心客户端失败: %v", err)
	}

	certs, err := center.list()
	if err != nil {
		t.Fatalf("查询证书列表失败: %v", err)
	}
	if len(certs) != 0 {
		t.Errorf("应返回空列表: %d", len(certs))
	}
	if n := m.count("ListCertificates"); n != 1 {
		t.Errorf("空列表时只应查询一次,实际 %d 次", n)
	}
}
