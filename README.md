# cert-deploy

把一张本地证书（certcloud 下载的 `.crt`/`.key`）批量下发到阿里云的 CDN、WAF、OSS、CLB、ALB、NLB。

- 一个 YAML 配置描述全部目标，一次命令并发下发
- 下发前校验证书与私钥是否匹配、证书有效期、域名覆盖
- CDN / OSS 会对比云端指纹，证书没变就不重复写
- 每次都是「按证书域名反查 → 列出候选 → 手动选择 → 下发」，没有直接下发的入口
- 支持 `--dry-run` 预演、`--type`/`--targets` 缩小候选范围

## 快速开始

```bash
cp etc/cert.yaml.example etc/cert.yaml   # 按注释填写
go build -o cert-deploy .

./cert-deploy match -c etc/cert.yaml      # 只读:按证书域名反查等待替换的资源
./cert-deploy apply -c etc/cert.yaml      # 匹配 → 手动选择 → 下发
```

### match：按证书域名反查资源，不用手写域名

`match` 读取本地证书的主体与扩展域名，在阿里云资源里反查哪些地方正在用这张证书覆盖范围的域名，并列出**等待替换**的资源：

```bash
./cert-deploy match -c etc/cert.yaml
```

```
INF 证书域名 certificate=*.smartee.cn domains=["*.smartee.cn" "smartee.cn"] not_after=2027-06-28
INF 待替换 current_cert="old-cert 指纹=AA:BB:CC" domain=www.smartee.cn matched_by=*.smartee.cn target=cdn:www.smartee.cn type=cdn
INF 待替换 current_cert="old-cert 到期=2026-08-01" domain=api.smartee.cn matched_by=*.smartee.cn target=waf:waf_v2_public_cn-xxx:api.smartee.cn type=waf
```

`apply` 永远是「先匹配、列出候选、手动选择、再下发」，没有直接下发的入口（非交互终端会直接报错）：

```bash
./cert-deploy apply -c etc/cert.yaml

待替换的资源(共 2 组):

  [1] oss  Bucket=syncxjpchina  (共 3 个域名)
      [1-1] syncxjpchina-accelerate.smartee.cn
            当前证书: 指纹=83:93:4B:2A:... 有效期=2025-12-11 ~ 2027-01-08
      [1-2] syncxjpchina-internal.smartee.cn
            当前证书: 指纹=83:93:4B:2A:... 有效期=2025-12-11 ~ 2027-01-08
      [1-3] syncxjpchina.smartee.cn
            当前证书: 指纹=83:93:4B:2A:... 有效期=2025-12-11 ~ 2027-01-08

  [2] cdn  www.smartee.cn
      目标    : cdn:www.smartee.cn
      资源    : www.smartee.cn.w.kunlun.com
      当前证书: old-cert 指纹=AA:BB

请选择要替换证书的资源,输入编号(逗号分隔,回车=全部,q=取消): 1-3,2
```

OSS 同一个 Bucket 下的多个域名会合并成一组，选择时支持三种写法：

| 输入 | 含义 |
| --- | --- |
| `1` | 第 1 组下的全部域名 |
| `1-3` | 第 1 组里的第 3 个域名 |
| `1,2-2` | 第 1 组全部 + 第 2 组的第 2 个域名 |
| 直接回车 | 全部 |
| `q` | 取消 |

匹配过程中每个产品都会打印开始与结果（含所用地域），汇总里会区分「匹配到几个」「扫描到但没匹配」「根本没扫描到资源」，WAF 和 ALB 还会打印扫描到的实例、域名、监听、规则数量，方便判断卡在哪一步：

```
INF 开始匹配 region=cn-shanghai type=cdn
INF 匹配完成 count=4 type=cdn
INF 开始匹配 region=cn-hangzhou type=waf
INF WAF 扫描完成 domains=12 instance_id=waf_v2_public_cn-xxx matched=3
INF 匹配完成 count=3 type=waf
INF 开始匹配 region=cn-shanghai type=oss
INF 匹配完成 count=111 type=oss
INF 开始匹配 region=cn-shanghai type=alb
INF ALB 扫描完成 instances=2 listeners=3 matched=0 rules=5 region=cn-shanghai
INF 匹配完成 count=0 type=alb

各产品匹配情况:
  cdn  匹配 4 个  (扫描:域名=4)
  waf  匹配 3 个  (扫描:实例=waf_v2_public_cn-xxx 域名=12)
  oss  匹配 111 个  (扫描:Bucket=96 自定义域名=180)
  alb  匹配 0 个,已扫描 实例=1 监听=2 规则=1 规则主机名=[a.smartee.cn]
```

日志格式为 `json` 时不打印这张表，改用带 `no` 字段（形如 `1-3`）的结构化日志。

`--types` 有一个简写 `--type`，作用完全相同：

```bash
./cert-deploy apply -c etc/cert.yaml --type=oss
./cert-deploy match -c etc/cert.yaml --type=oss
```

候选里除了反查到的资源，还包含配置里显式指定的目标（比如无法按域名反查的 NLB）。

想先只替换其中一个时，用 `--targets` 指定完整标识。工具会**直接定位到那个 Bucket**，不再扫描账号下所有 Bucket（跨境 Bucket 也就不会拖慢速度）：

```bash
# 只替换 syncxjpchina 这个 Bucket 上的 syncxjpchina.smartee.cn
./cert-deploy apply -c etc/cert.yaml --targets oss:syncxjpchina:syncxjpchina.smartee.cn

# match 同样支持,先只读确认这一个
./cert-deploy match -c etc/cert.yaml --targets oss:syncxjpchina:syncxjpchina.smartee.cn
```

`--targets` 用类型或片段写法（`oss`、`syncxjpchina`）时仍然全量扫描再过滤，因为无法提前确定涉及哪些 Bucket。

支持按域名反查的产品：

| 类型 | 反查依据 | 说明 |
| --- | --- | --- |
| cdn | 加速域名 | 直接匹配 |
| waf | 已接入的域名 | 直接匹配 |
| oss | 自定义域名(CNAME) | 直接匹配 |
| alb | 转发规则的主机名条件 | 直接匹配 |
| clb | 扩展域名 + 监听默认证书 | 默认证书的域名取自证书自身的 CN 与 SAN;两类都会匹配,下发时按 `domain_extension_id` 区分改哪一张 |
| nlb | — | 四层负载均衡,监听和证书都不带域名字段,域名只在 DNS 解析里,无法反查,需在配置里显式指定 |

匹配用的是证书的域名覆盖规则：通配符 `*.smartee.cn` 覆盖一级子域名（`www.smartee.cn`），不覆盖 `a.b.smartee.cn`。

匹配结果会分成两类：

- **待替换**：云端证书与本地证书不一致，参与交互选择
- **已是最新**：云端证书指纹（或到期时间）与本地证书一致，自动跳过

OSS 扫描覆盖账号下**所有地域**的 Bucket：`ListBuckets` 会翻页取全（默认每页只有 100 个，不翻页会漏掉后面的 Bucket），之后按每个 Bucket 自己的地域 endpoint 读取自定义域名，下发时同样使用该地域的 endpoint。扫描是并发的（8 路），单个 Bucket 超时或无权限只告警跳过、并在最后统一重试一次；统计里会写明各地域的 Bucket 数量和失败数量，方便确认覆盖是否完整：

```
INF 匹配完成 count=111 scanned="Bucket=96 成功=85 失败=11 自定义域名=180 地域=cn-shanghai×40 cn-hongkong×12 us-west-1×8 ..." type=oss
WRN 重试后仍失败,这些 Bucket 的自定义域名未被扫描到 buckets=3 names=[alimailuk smartonline3us syncfus]
```

每个 Bucket 先试 HTTPS，不通自动回退 HTTP（跨境网络 443 和 80 哪个通因环境而异），下发时沿用扫描阶段打通的 endpoint。

**超时提示**：检测到访问外网超时（`i/o timeout`、`no such host` 等）时，日志会提示可以开启代理并给出参考命令：

```
WRN 检测到访问外网超时,当前网络无法直连这些地域,可以开启代理后重试 timeouts=9
WRN 参考命令: export https_proxy=http://127.0.0.1:7890; export http_proxy=http://127.0.0.1:7890
```

**代理**：OSS 和其他云产品的 SDK 默认都不读代理环境变量，工具会显式读取并传给 SDK。HTTPS 请求优先用 `HTTPS_PROXY`，没有则回退 `HTTP_PROXY`（很多本地代理只设了这一个），最后是 `ALL_PROXY`；`NO_PROXY` 命中的主机不走代理：

```bash
export http_proxy=http://127.0.0.1:7890
export https_proxy=http://127.0.0.1:7890
go run main.go match -c etc/cert.yaml --type=oss
```

把 `log.level` 调成 `debug` 可以看到实际用的代理：`DBG OSS 请求走代理 endpoint=... proxy=...`。超时默认连接 5 秒、读写 15 秒；失败的 Bucket 会在最后放宽一倍超时再重试一次。

扫描过程会持续打印进度，不会长时间没有任何输出：

```
INF 开始扫描 Bucket 自定义域名 buckets=91 concurrency=8
INF 扫描进度 done=10 total=91 failed=1 elapsed=3.2s
INF 扫描进度 done=20 total=91 failed=3 elapsed=6.1s
...
```

想逐个核对扫描范围，把日志级别调成 `debug`（`log.level: debug`），每个 Bucket 都会打印一行：

```
DBG 扫描 Bucket bucket=syncfus cnames=3 matched=2 region=us-west-1
```

## 配置

```yaml
aliyun:
  region: cn-shanghai          # 必须写完整地域 ID,不做补全
  access_key_id: ""            # 留空则读环境变量 ALIBABA_CLOUD_ACCESS_KEY_ID / ALIBABA_CLOUD_ACCESS_KEY_SECRET,
  access_key_secret: ""        # 再回退到 ECS 实例 RAM 角色
  security_token: ""           # 使用 STS 临时凭证时填写

certificate:
  name: www.example.com        # 云端证书展示名
  cert_file: ./certs/www.example.com.pem   # 相对路径以配置文件所在目录为基准
  key_file: ./certs/www.example.com.key
  chain_file: ""               # 中间证书链,可留空

timeout_seconds: 60            # 单次请求超时

log:
  level: info                  # debug | info | warn | error
  format: console              # console | json
  caller: false                # 是否输出调用位置

targets:
  - type: cdn
    domain: www.example.com
  - type: waf
    instance_id: waf_v2_public_cn-xxx
    domain: www.example.com
    region: cn-hangzhou
  - type: oss
    bucket: my-bucket
    domain: static.example.com
  - type: clb
    load_balancer_id: lb-xxx
    listener_port: 443
    region: cn-shanghai
  - type: alb
    listener_id: lbl-xxx
  - type: nlb
    listener_id: lbl-xxx
```

`enabled: false` 可以临时跳过某个目标；`region` 不填时使用 `aliyun.region`。

地域必须写完整的地域 ID（`cn-shanghai`、`ap-southeast-1`），工具不做补全，写 `shanghai` 会直接报错。WAF 是例外：它的实例不跟其他产品在同一个地域，代码里固定按「中国内地 `cn-hangzhou`、非中国内地 `ap-southeast-1`」处理，不受配置影响。

## 只更新其中一部分

两种粒度可以组合使用：

```bash
# 只处理指定类型
./cert-deploy apply --types cdn,waf

# 只处理指定目标(完整标识)
./cert-deploy apply --targets cdn:www.example.com

# 只处理指定目标(域名片段)
./cert-deploy apply --targets static.example.com

# 组合:类型和标识取交集
./cert-deploy apply --types cdn --targets www.example.com
```

每个目标都有唯一标识，`match` 与 `--dry-run` 的输出里会直接打印出来，方便复制：

| 类型 | 标识格式 | 示例 |
| --- | --- | --- |
| cdn | `cdn:<域名>` | `cdn:www.example.com` |
| waf | `waf:<实例ID>:<域名>` | `waf:waf_v2_public_cn-xxx:www.example.com` |
| oss | `oss:<Bucket>:<域名>` | `oss:my-bucket:static.example.com` |
| clb | `clb:<实例ID>:<端口>` | `clb:lb-xxx:443` |
| alb | `alb:<监听ID>` | `alb:lbl-xxx` |
| nlb | `nlb:<监听ID>` | `nlb:lbl-xxx` |

如果不同域名用的是不同证书，可以在目标里单独写 `certificate` 覆盖全局配置；全局 `certificate` 留空时则要求每个目标都单独配置：

```yaml
certificate:
  name: www.example.com
  cert_file: ./certs/www.example.com.pem
  key_file: ./certs/www.example.com.key

targets:
  - type: cdn
    domain: www.example.com
  - type: cdn
    domain: api.example.com
    certificate:                       # 这个域名用另一张证书
      cert_file: ./certs/api.example.com.pem
      key_file: ./certs/api.example.com.key
```

## 下发后的回查

接口返回成功不代表证书已经生效。每次下发成功后，工具会再查一遍云端，确认证书确实换上了才记为成功：

| 类型 | 回查方式 |
|---|---|
| cdn / oss | 比对云端证书指纹与本地证书 SHA1 |
| waf | 确认实例里存在到期时间与本地证书一致的证书 |
| clb | 确认监听绑定的 ServerCertificateId 就是本次上传的那张 |
| alb / nlb | 确认监听绑定的证书 ID 包含本次下发的那张 |

ALB / NLB 用的证书必须先在数字证书管理服务里存在。工具会先翻完证书中心的**全部**证书，按指纹（SHA1 或 SHA256）找有没有同一张证书，有就直接复用、不再上传；只有确实没有时才上传。发现多张重复证书时会告警并复用第一张，建议在控制台清理。

回查会在超时时间内按间隔轮询（默认最长 90 秒、每 3 秒一次），因为证书下发到真正生效有延迟，跨境资源更慢：

```yaml
timeout_seconds: 60           # 单个目标下发的超时
verify_timeout_seconds: 90    # 回查确认的最长等待时间
verify_interval_seconds: 3    # 回查间隔
```

超时仍未确认才记为失败，并提示稍后用 `match` 复核（已是最新会列在「无需替换」里）：

执行结果按目标逐条列出，下发与回查分开显示：

```
执行结果(共 2 个):

  [成功] oss  OSS Bucket syncxjpchina 域名 syncxjpchina.smartee.cn
         标识: oss:syncxjpchina:syncxjpchina.smartee.cn
         下发: 已更新 OSS 域名证书 syncxjpchina.smartee.cn
         回查: 指纹=56:30:3F:80:7A:64:35:88:CF:E1:62:F5:B9:B9:57:00:E4:9D:AF:42 有效期=2026-12-11 ~ 2027-06-28
         耗时: 3.4s

  [失败] cdn  CDN 域名 www.smartee.cn
         标识: cdn:www.smartee.cn
         原因: 回查失败: 域名 www.smartee.cn 的证书指纹仍是 AA:BB,期望 56303f80
         耗时: 800ms
```

日志格式为 `json` 时改用结构化日志输出同样的信息。

## 日志

日志默认输出到 stdout，控制台可读格式；接日志系统时切到 JSON：

```yaml
log:
  level: info
  format: json
  caller: true
```

关键节点都有日志：配置加载、目标筛选、证书校验与到期提醒、每个目标的开始与结束、云端指纹比对结果（因此能看出为什么跳过）、证书上传与绑定、旧证书清理、最终的成功/失败统计。JSON 格式的每条日志都带 `service` 字段，便于按服务名过滤。

```bash
./cert-deploy apply -c etc/cert.yaml --dry-run
```

```
2026-12-15 17:32:15 INF 配置加载完成 config=etc/cert.yaml region=cn-hangzhou targets=6
2026-12-15 17:32:15 INF 筛选目标 count=2 targets=["cdn:www.example.com" "waf:waf_v2_public_cn-xxx:www.example.com"]
2026-12-15 17:32:15 INF 证书校验通过 certificate=www.example.com file=./certs/www.example.com.pem fingerprint=cedce8... not_after=2027-01-14T09:32:15Z
2026-12-15 17:32:16 INF 开始下发 target=cdn:www.example.com type=cdn
2026-12-15 17:32:16 INF CDN 证书已更新 cert_name=www.example.com domain=www.example.com fingerprint=cedce8...
2026-12-15 17:32:16 INF 完成 duration_ms=412 result="已更新 CDN 域名证书 www.example.com" target=cdn:www.example.com type=cdn
```


## 各产品的实现方式

| 类型 | 使用的接口 | 说明 |
| --- | --- | --- |
| `cdn` | `SetCdnDomainSSLCertificate` | 直接上传证书并开启 HTTPS；`cdn_cert_id` 配置后改为引用 CDN 已有证书。下发前用 `DescribeCdnSSLCertificateList` 比对指纹 |
| `waf` | `CreateCerts` + `ModifyDomainCert` | 上传证书拿到 `CertIdentifier`，再绑定到域名。`ModifyDomainCert` 当前 SDK 尚未生成，代码里按 RPC 风格直接调用 |
| `oss` | `PutBucketCname` | 写入域名证书并强制 HTTPS。证书要包含完整链，否则浏览器会报链不全 |
| `clb` | `UploadServerCertificate` + `SetLoadBalancerHTTPSListenerAttribute` | 上传服务器证书后更新 HTTPS 监听；`cleanup_old: true` 会删除被替换的旧证书 |
| `alb` | `UploadUserCertificate` + `UpdateListenerAttribute` | ALB 不保存证书，只引用数字证书管理服务里的证书 |
| `nlb` | `UploadUserCertificate` + `UpdateListenerAttribute` | 同上，证书挂在监听上 |

几个容易踩的点：

- **ALB / NLB 需要证书中心**。这两个产品不存证书文件，必须先把证书上传到「数字证书管理服务」，再用证书 ID 绑定监听。工具默认自动上传（证书名带指纹后缀，保证唯一且可重复执行）；也可以在配置里写 `cert_id` 直接引用已有证书。
- **CLB 每次执行都会新上传一张证书**，因为 CLB 的证书列表接口不返回证书内容，没法靠名字判断是否重复。开启 `cleanup_old: true` 可在切换成功后删除旧证书；若同一张证书被多个监听共用，请不要开启该选项。
- **WAF 同名证书会复用**：若实例内已有同名且到期时间一致的证书，直接复用其 `CertIdentifier`，不会重复上传。
- **CDN 的 `cert_region`** 取的是目标地域，传给 CDN 用于关联证书。

## 需要的 RAM 权限

用 RAM 子账号运行的话，至少需要这些接口权限（按实际启用的产品勾选）：

- CDN：`cdn:SetCdnDomainSSLCertificate`、`cdn:DescribeCdnSSLCertificateList`
- WAF：WAF 3.0 的证书上传与域名证书修改权限（`waf:*` 或按控制台 API 鉴权列表勾选）
- OSS：`oss:PutCname`、`oss:ListBucketCname`
- CLB：`slb:UploadServerCertificate`、`slb:SetLoadBalancerHTTPSListenerAttribute`、`slb:DescribeLoadBalancerHTTPSListenerAttribute`、可选的 `slb:DeleteServerCertificate`
- ALB：`alb:UpdateListenerAttribute`、`alb:ListListenerCertificates`
- NLB：`nlb:UpdateListenerAttribute`、`nlb:ListListenerCertificates`
- 证书中心：`cas:UploadUserCertificate`、`cas:ListCertificates`

## 定时执行

certcloud 的证书续期后把新证书放到固定路径，交给 crontab 或 CI 触发：

```bash
# 每天 03:10 检查并下发(证书没变会自动跳过)
10 3 * * * cd /opt/cert-deploy && ./cert-deploy apply -c etc/cert.yaml >> /var/log/cert-deploy.log 2>&1
```

建议再配一个到期监控，在证书剩余天数不足 30 天时告警——工具本身也会在日志里给出提示。

## 目录结构

```
cert-deploy/
├── cmd/                  # 命令行入口
│   ├── apply.go          #   apply:匹配 → 手动选择 → 下发
│   ├── match.go          #   match:只读列出候选
│   ├── render.go         #   候选列表与汇总的输出
│   └── select.go         #   交互选择
├── conf/                 # 配置结构与校验
├── etc/                  # 配置示例
└── internal/
    ├── aliyun/           # 各云产品
    │   ├── client.go     #   凭据、endpoint、代理
    │   ├── cdn.go … nlb.go  # 各产品的证书下发与回查
    │   ├── match*.go     #   按证书域名反查资源,一个产品一个文件
    │   ├── cas.go        #   数字证书管理服务(ALB/NLB 引用)
    │   └── network.go    #   网络超时判定与代理提示
    ├── cert/             # 证书与私钥的加载、校验
    ├── deploy/           # 部署抽象、并发执行与回查轮询
    └── logger/           # 全局日志器
```

每个云产品拆成两个文件:`<产品>.go` 负责下发与回查,`match_<产品>.go` 负责按域名反查资源。

## 测试

每个云产品的接口都有独立用例，用本地 mock 服务模拟阿里云 OpenAPI，校验请求参数、调用顺序与错误处理，不需要真实账号。

```bash
go test ./...          # 全部用例(含 mock 服务)
go test ./... -short   # 跳过需要访问阿里云真实接口的用例
go test ./... -v       # 查看每个用例
```

用例覆盖：

| 文件 | 覆盖内容 |
| --- | --- |
| `internal/aliyun/match_test.go` | 按证书域名反查:CDN、WAF、OSS、CLB、ALB,含跨地域 endpoint、指纹比对、并发扫描、失败重试、超时判定 |
| `internal/aliyun/cdn_test.go` 等 | 各产品的下发、跳过、回查、错误处理 |
| `internal/aliyun/cas_test.go` | 证书中心复用(含翻页、SHA256 指纹、重复证书)与上传 |
| `internal/aliyun/factory_test.go` | 目标构造、禁用跳过、非法类型 |
| `internal/aliyun/oss_test.go` | OSS 下发、指纹跳过、代理环境变量、endpoint 推导 |
| `internal/deploy/deploy_test.go` | 并发执行、回查轮询与重试、错误隔离 |
| `internal/cert/cert_test.go` | 证书加载、域名覆盖、公私钥匹配 |
| `internal/logger/logger_test.go` | 日志级别过滤、JSON 格式、输出重定向 |
| `conf/config_test.go` | 配置解析、默认值、地域校验、非法配置 |
| `cmd/select_test.go` | 交互选择的编号/取消/非法输入/非交互终端、候选构造、--targets 过滤 |
| `cmd/target_test.go` | dry-run、配置缺失、公私钥不匹配、--type 别名 |
| `cmd/apply_test.go` | 命令层的基础校验 |

对接真实账号时用集成测试（必须显式设置 `CERT_DEPLOY_APPLY=1` 才会下发，避免误触生产资源）：

```bash
CERT_DEPLOY_CONFIG=etc/cert.yaml CERT_DEPLOY_APPLY=1 go test ./internal/aliyun/ -run TestIntegration -v
```
