// Package cmd 定义命令行入口
package cmd

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"
)

// Execute 执行根命令
func Execute() {
	rootCmd := &cobra.Command{
		Use:           "cert-deploy",
		Short:         "阿里云证书批量部署工具",
		Long:          "读取本地证书与私钥,批量下发到 CDN、WAF、OSS、CLB、ALB、NLB。",
		SilenceUsage:  true,
		SilenceErrors: true,
	}

	rootCmd.AddCommand(newApplyCommand())
	rootCmd.AddCommand(newMatchCommand())

	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
