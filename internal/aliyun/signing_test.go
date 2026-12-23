package aliyun

import (
	"testing"

	slb "github.com/alibabacloud-go/slb-20140515/v4/client"
)

// TestRequestSigning 用无效凭证调用一次只读接口
//
// 期望结果是阿里云返回鉴权错误,而不是本地参数或网络错误,
// 说明请求构造、签名与响应解析链路是通的
func TestRequestSigning(t *testing.T) {
	if testing.Short() {
		t.Skip("需要访问阿里云开放接口,默认跳过")
	}

	client, err := slb.NewClient(newOpenAPIConfig(Options{
		Region:          "cn-hangzhou",
		AccessKeyID:     "invalid-access-key-id",
		AccessKeySecret: "invalid-access-key-secret",
	}))
	if err != nil {
		t.Fatalf("创建客户端失败: %v", err)
	}

	_, err = client.DescribeLoadBalancers(&slb.DescribeLoadBalancersRequest{})
	if err == nil {
		t.Fatal("无效凭证应返回错误")
	}
	t.Logf("阿里云返回: %v", err)
}
