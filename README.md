# TernSeal 燕鸥封签

[Apache-2.0](LICENSE)　[协议草案](docs/Tern-1-draft-01.md)　[路线图](docs/ROADMAP.md)　[自动切换](docs/CLUSTER.md)　[公网试用](docs/PUBLIC.md)　[局域网配对](docs/LAN.md)　[实时通信](docs/LIVE.md)　[文件传输](docs/FILES.md)　[性能报告](docs/PERFORMANCE.md)

TernSeal 是用 Go 实现的可靠通信协议，支持内网部署和显式启用的公网试用模式。写入后突然断网，客户端可以用 `CHECK` 查回原始回执。如果决定放弃，`SEAL` 会返回已提交的结果，或阻止尚未执行的请求在稍后生效。

它实现 [Tern/1 Draft 01](docs/Tern-1-draft-01.md) 的六个方法，使用 QUIC v1 和 TLS 1.3 双向证书验证。TernSeal 是项目名，协议标识保留 `tern/1-d01`。两端各自维护持久状态，服务端使用 bbolt 将资源与回执写入同一事务。

## 发展方向

1.0 聚焦可靠请求、事务回执、断线恢复和性能优化，以配置变更和任务登记为首批用例。1.1 的双向通信与消息订阅、2.0 的视频流转发已有独立试验模式。各阶段的验收条件见[路线图](docs/ROADMAP.md)。当前仍是协议草案。

## 三节点自动切换

[集群试用指南](docs/CLUSTER.md)提供从零初始化、Go 接入和强制停主演练。普通请求现在可以由三个固定节点共同保存。一个节点离线时，剩余两个节点可以继续确认请求。失去多数时停止对外读写。客户端自动找主，写入结果未知时按原操作号查回执。

集群需使用全新的独立目录。现有单机服务、同步镜像、文件传输和实时流保持原有行为。跨地区私网的新集群可在初始化时增加 `-cluster-wan`，见[三台主机切换演练](docs/CLUSTER.md#三台主机的受控切换)。以下单机性能数据不适用于集群。

## 性能实测

[32 并发混合读写](docs/PERFORMANCE.md#持续混合读写)在 Windows 回环环境持续 30 分钟，完成 143 万次条件写入和 429 万次查询、重放及读取，双端重启后对账通过。另用 [1 GiB 快照恢复](docs/PERFORMANCE.md#大库恢复)核对了全部资源与回执。

[公网 IPv6 跨机对照](docs/PERFORMANCE.md#公网-ipv6-跨机对照)采用 1 KiB PUT、8 并发、双端日志落盘和服务端组提交。三轮中位吞吐为 TernSeal 104.4、HTTP/2 111.4、gRPC 129.3 次/秒。各场只有 96 笔计时写入，三轮吞吐范围重叠。另有 [Windows 与 Linux 双端持久化回环数据](docs/PERFORMANCE.md#三协议双端持久化对照)。

### Linux 服务器对照

同一台服务器上复用一条双向 TLS 1.3 连接，1 KiB 正文、8 并发、三轮中位数，单位为次/秒。三种传输共用业务逻辑、版本和回执，PUT 均在服务端同步落盘。此表不计客户端日志。

| 传输 | READ | PUT 逐笔提交 | PUT 组提交 |
|---|---:|---:|---:|
| TernSeal / QUIC | 3,394.7 | 91.9 | 305.7 |
| HTTP/2 | 2,258.9 | 89.1 | 289.0 |
| gRPC | 3,132.7 | 74.5 | 288.8 |

服务端默认逐笔提交。并发写入时可用 `ternseal -group-commit serve` 或在现有 `store.Options` 中启用 `GroupCommit`。串行读写在这台机器上以 gRPC 的默认结果最快。详见[性能报告](docs/PERFORMANCE.md)、[三协议逐轮数据](docs/transport-performance.csv)和[复测命令](benchmarks/compare/README.md)。

**需要客户端崩溃恢复时，请参考双端持久化结果。** 在同一台 Linux 服务器上，8 并发 PUT 的吞吐从默认配置的每秒 31.4 次提高到 73.5 次。优化配置同时启用服务端组提交和 12 ms 的客户端合并等待，P95 从 277.7 ms 降至 153.7 ms。客户端仍默认等待 1 ms，建议按实际磁盘和负载复测。见[双端逐轮数据](docs/journal-performance.csv)。

两台异地 Linux 主机已完成通信和恢复验证。另在隔离环境验证丢包、双向断网、进程崩溃、虚拟机突然断电、磁盘满和同步失败。逐笔提交和组提交分别通过 25 小时和 24.5 小时的回环长测。详见[服务器试用记录](docs/TRIAL.md)。

已用现有业务项目的任务模块做隔离接入。提交后丢失响应，重开日志并重试两次，只登记一次任务。参见[业务试点与安全复核](docs/ACCEPTANCE.md)、[备份恢复步骤](docs/RECOVERY.md)和[Python 与 Go 双向互通](interop/README.md)。

### Windows 回环历史结果

Windows 本机回环、QUIC 双向 TLS、1 KiB 正文，三轮中位值如下。读取沿用首轮数据，写入和任务登记采用日志优化后的复测。双端持久化包含客户端先保存意图、服务端提交变更和回执、客户端再保存结果。

| 场景 | 并发 | 成功请求/秒 | P95 延迟 |
|---|---:|---:|---:|
| READ 复用连接 | 1 | 5,330 | 0.275 ms |
| READ 复用连接 | 8 | 17,985 | 1.022 ms |
| READ 每次重新握手 | 1 | 392 | 3.354 ms |
| PUT 双端持久化 | 1 | 195 | 6.217 ms |
| PUT 双端持久化 | 8 | 497 | 20.064 ms |
| 登记新任务 | 1 | 183 | 6.713 ms |
| 登记新任务 | 8 | 442 | 21.609 ms |

这些结果只反映当前机器上的短时负载。见[测试环境和复测方法](docs/PERFORMANCE.md)、[优化前后逐轮 CSV](docs/agent-performance.csv)和[首轮 CSV](docs/performance.csv)。

## 两台机器通信

请从 [局域网配对指南](docs/LAN.md) 开始。服务端执行 `init-server`，客户端执行 `init-client`，双方只交换公开证书、核对指纹并执行 `pair`。默认单机目录仍仅限回环。局域网模式默认只信任主客户端，可显式添加最多 15 个只读或读写成员。组内共享资源，各成员只能查自己的回执。更改配对后需要重启服务。

## 公网和浏览器接入

配对完成后，服务端和客户端均可用 `-public` 试用公网连接。支持域名拨号、IPv4、IPv6、指定源地址、来源网段限制、配额、动态授权与证书轮换。Windows 客户端与 Linux 服务端已完成[公网 IPv6 直连短测](docs/TRIAL.md#公网-ipv6-直连)，覆盖请求、订阅、视频和文件续传。默认仍限制在本机或私网。部署前请阅读[公网试用指南](docs/PUBLIC.md)，核对 UDP 可达性及证书指纹。

- [断线重连](docs/RECONNECT.md)支持订阅、聊天和观看。订阅可保存消费进度，使用 `-reconnect -checkpoint desk subscribe notices`。
- [浏览器网关](docs/GATEWAY.md)提供聊天和视频页面。浏览器通过 HTTP(S) 访问网关，共享一个后端身份。非回环监听要求 HTTPS。
- [自适应直播](docs/ADAPTIVE.md)提供两档码率，观看客户端按实测分段传输速度切换。推流依赖 FFmpeg。

## 双向聊天、消息订阅和视频直播

在新的私有目录里，打开三个 PowerShell 窗口。第一个窗口只需初始化一次，然后启动实时服务。

```powershell
.\ternseal.exe -dir .live-demo init
.\ternseal.exe -dir .live-demo -addr 127.0.0.1:7444 serve-live
```

另外两个窗口分别执行同一条命令。等两边都出现 `READY` 后，在任意一边输入一行文字并回车，两个窗口都能收到这条消息及其游标。

```powershell
.\ternseal.exe -dir .live-demo -addr 127.0.0.1:7444 chat room
```

`publish` 和 `subscribe` 可用于发布消息和从游标续读。`stream` 和 `watch` 可配合 FFmpeg 边推边播，直播内容只在内存里转发。实时模式使用独立的 `tern-live/1-d01` 和 UDP 端口，普通写入不会自动发布消息。详见[实时模式指南](docs/LIVE.md)。

## 传送视频和其他文件

在已经配对的两端，服务端运行 `ternseal -addr 192.168.1.20:7443 serve-files`。把示例地址换成服务端的局域网地址，客户端按顺序执行以下命令。

```sh
./ternseal -addr 192.168.1.20:7443 upload clip.mp4
./ternseal -addr 192.168.1.20:7443 download MANIFEST_ID received.mp4
```

将 `MANIFEST_ID` 换成上传结果的 `id`。文件模式每块最多 1 MiB，单文件上限 4 GiB。中断后重跑相同命令即可续传。更新已有文件时可在 `download` 前加 `-reuse-file old.mp4`，只下载内容不同的分块。支持用 `-download-window 3` 在同一连接上预读。下载校验完整内容且拒绝覆盖已有文件。仅用于可信组内的文件传输。`files-maintain` 支持设置文件正文配额和停服后分两次回收孤立分块。详见[本机试用和传输限制](docs/FILES.md)。

## 从源码构建

最低版本为 Go 1.27.2，仓库建议使用 Go 1.27.5 或兼容的更新补丁版本。运行下列命令构建 Windows 程序。Linux 与 macOS 把输出文件名改为 `ternseal`。

```powershell
go build -trimpath -o ternseal.exe ./cmd/tern
.\ternseal.exe demo
```

## 运行演示

多平台运行包的 `windows-amd64` 目录已经包含 `ternseal.exe`。解压后在目录中打开 PowerShell，无须安装 Go，执行下面的命令。也可以双击 `demo.cmd`。

```powershell
.\ternseal.exe demo
```

它在临时目录生成独立证书，用系统分配的 UDP 端口启动服务。客户端创建、读取并按版本删除资源，然后提交任务，断开重连查回执，最后封存另一笔任务并模拟迟到请求。输出结尾应为以下内容，退出时程序清理本次临时状态。

```text
CHECK after reconnect    RESULT {"job":1}
CHECK pending            UNSEEN
SEAL pending             SEALED
late CALL                SEALED
READ /jobs/2             MISSING
PASS
```

## 在同一台机器上分别运行两端

首次在第一个 PowerShell 窗口执行 `init`。它在当前目录的 `.tern` 中创建仅供本地试验的证书、私钥和服务端数据库，不向操作系统安装信任根。初始化不会覆盖已有身份或数据库。以后只需 `serve`，使用 Ctrl+C 退出。

```powershell
.\ternseal.exe init
.\ternseal.exe serve
```

在同一目录的第二个窗口执行以下命令。两端默认使用 `127.0.0.1:7443`。如有端口冲突，给两端每条命令都加相同的 `-addr 127.0.0.1:17443`，放在子命令前面。可用 `-dir` 指定私有数据目录。

### 区分原写入回执和当前配置

示例用一个独立路径保存工作线程数。先把配置从 4 改为 8，再改为 12。重新查询第一次修改的回执，并检查当前值。

```powershell
$path = "/config/workers-" + [guid]::NewGuid().ToString('N')
$v1 = .\ternseal.exe -match new put $path 4 | ConvertFrom-Json
$v2 = .\ternseal.exe -match $v1.version put $path 8 | ConvertFrom-Json
$v3 = .\ternseal.exe -match $v2.version put $path 12 | ConvertFrom-Json
.\ternseal.exe check $v2.ticket
.\ternseal.exe -match $v1.version put $path 16
.\ternseal.exe read $path
```

`check` 返回 `STORED` 和 `$v2.version`。使用旧版本 v1 的写入返回 `STALE`。最后的 `read` 返回 `VALUE`、`$v3.version` 和当前值 `12`。这些回执只能确认服务端保存了配置，实际进程是否应用还需另行确认。

`PUT` 不带 `-match` 时允许整体覆盖。普通服务存放小文件可使用 `-format bytes -file .\photo.bin put /photo`，读取二进制时 CLI 输出 Base64。单条正文最大 1 MiB。

### 任务登记与恢复

```powershell
.\ternseal.exe invoke demo-42/register /jobs '{}'
.\ternseal.exe invoke demo-42/register /jobs '{}'
```

在同一份客户端日志中，同一步骤键和相同请求会返回原票号和任务号，换参数会报冲突。独立的客户端数据库不共享步骤键。`check TICKET` 只查回执，`resume TICKET` 会按已保存的意图继续，可能重发原请求。详见[可靠调用与断线恢复](docs/RECOVERY.md)。

### 查询与封存

例子使用 `{}` 作为最小任务，避免不同 PowerShell 版本转义 JSON 引号时产生歧义。也可用 `-file .\job.json call /jobs` 提交无 BOM 的 UTF-8 JSON 文件。

```powershell
$job = .\ternseal.exe call /jobs '{}' | ConvertFrom-Json
.\ternseal.exe check $job.ticket
.\ternseal.exe read "/jobs/$($job.json.job)"
$pending = .\ternseal.exe prepare /jobs '{}' | ConvertFrom-Json
.\ternseal.exe check $pending.ticket
.\ternseal.exe seal $pending.ticket
.\ternseal.exe list
.\ternseal.exe result $job.ticket
```

- `CALL /jobs` 原子登记任务，返回整数任务号。`READ /jobs/{id}` 返回登记的原始 JSON 对象。这个样例服务只登记任务，未连接外部执行器。`/jobs` 子树保留给服务端。
- `prepare` 会连接服务来绑定身份，只在本地保存意图。直接 `call` 或 `put` 每次都会创建新意图。命令选项须写在子命令前。
- `check` 查询服务端原回执。`UNSEEN` 仅表示当前未查到。若仍想执行，在首次受理窗口内用 `send TICKET` 发送同一份请求。禁止将重新执行 `call` 当成重试。
- `seal` 会先把停止重发的决定写入客户端日志，随后才连接服务端。若掉线，重连后继续 `seal`。收到 `SEALED` 才能确认该写入未执行且不再执行。若原操作已提交，会返回原结果。
- `list` 可离线查看本地票号与状态。`result TICKET` 只读已经落盘的本地结果，不代表当前资源或权限状态。客户端日志不会自动删除。
- `PENDING` 表示未决，`STOPPING` 表示已停止本地重发，`DONE/...` 表示已保存终态，`REVIEW` 表示需人工对账。首次受理窗口从操作号创建前 30 秒至创建后 5 分钟，回执窗口到创建后 24 小时结束。查询已过期或出现操作号冲突时不要自动换号。
- CLI 正常收到确定的业务结果时输出 JSON，包含 `code`，包括 `STALE`、`MISSING` 和 `REJECTED`。命令错误、传输错误和 `03xx` 尝试错误退出码非零。脚本须核对结果码。进程中断后可从 `list` 找到已准备的票号。

## Go 接入

使用 Go 1.27.5 构建验证。在已有的 Go 工程中执行以下命令引入 [TernSeal](https://github.com/Xiaoxusheng/ternseal)。模块路径为 `github.com/Xiaoxusheng/ternseal`，根包名为 `tern`。

```shell
go get github.com/Xiaoxusheng/ternseal@master
```

| 入口 | 责任 |
|---|---|
| `wire.Encode`、`wire.Decode` | 编解码完整消息，校验二进制头、严格升序 TLV、路径、格式与 I-JSON 子集 |
| `wire.ReceiveRequest`、`wire.ReceiveResponse` | 分段读取，正常 FIN 才视为完成，区分复位与报文错误 |
| `tern.Listen`、`Server.Serve` | 配置 QUIC 和双向验证，接纳流并调用处理器，取消上下文后等待处理器退出 |
| `store.Open`、`Store.Handle` | 业务写入与原始回执同事务提交。未提供授权回调时拒绝访问 |
| `tern.Dial`、`Client.Read` | 一条连接多流并发。TLS 配置须给出 DNS 服务名、可信根和单一客户端身份 |
| `live.Listen`、`live.Dial` | [实时模式](docs/LIVE.md)下复用连接发布和订阅消息、推流和观看。使用独立的消息历史库 |
| `tern.NewWrite`、`Journal.Prepare`、`Journal.Send` | 为新意图生成 Op，保存原始请求，再发送 |
| `tern.OpenJournalWithOptions` | 用 `JournalOptions.MaxBatchDelay` 调整并发日志合并的等待时间，默认 1 ms |
| `Journal.Invoke`、`Journal.PrepareOnce`、`Journal.Resume` | 按稳定的工作流步骤键去重，原子保存绑定，按原票号恢复 |
| `Journal.Check`、`Journal.Stop`、`Journal.Seal` | 断线后查询、离线停止本地重发、在线封存 |
| `Client.RoundTrip`、`tern.Reference` | 低层接口，调用方自己负责请求持久化、原始条件核验和恢复策略 |

以下函数可放在引入本地模块的客户端中。`ctx` 来自调用方，`cfg` 含实际的客户端证书、信任根和预配置的 `ServerName`。传输失败时仍返回本地票号。

```go
package example

import (
    "context"
    "crypto/tls"

    tern "github.com/Xiaoxusheng/ternseal"
    "github.com/Xiaoxusheng/ternseal/wire"
)

func submit(ctx context.Context, cfg *tls.Config, journal *tern.Journal) (string, wire.Message, error) {
    c, err := tern.Dial(ctx, "127.0.0.1:7443", cfg)
    if err != nil { return "", wire.Message{}, err }
    defer c.Close()
    req, err := tern.NewWrite(wire.Call, "/jobs", 3, []byte("{}"), nil)
    if err != nil { return "", wire.Message{}, err }
    ticket, err := journal.Prepare(c, req)
    if err != nil { return "", wire.Message{}, err }
    reply, err := journal.Send(ctx, c, ticket)
    return ticket, reply, err
}
```

完整两端示例见 [服务端入口](cmd/tern/main.go) 和 [端到端演示](cmd/tern/demo.go)。业务接入时由服务端从验证过的证书映射稳定租户与主体。每次重放和封存都需重新鉴权，`store.Options.Authorize` 必须能同时检查原始操作、结果读取权与封存权。自定义业务必须与回执共享事务，外部动作应通过持久任务和独立对账完成。

## 构建与回归

```powershell
go build -trimpath -o ternseal.exe ./cmd/tern
go test -count=1 -cover ./...
go vet ./...
go test -race -count=1 ./...
go test -run '^$' -fuzz '^FuzzDecode$' -fuzztime 10s ./wire
```

源码使用 `go.mod` 和 `go.sum` 固定依赖，首次构建需要能获取 Go 模块。可运行 `go mod vendor` 准备离线构建。普通构建不依赖 C 编译器。Windows 竞态检测需要 CGO 和支持的 C 工具链。本次以 LLVM-MinGW 验证。

| 关键验证 | 对应用例 |
|---|---|
| 双端独立生成身份、核对指纹、拒绝错误证书和地址 | `TestPairedCLI`、`TestLANAddressScope`、`TestPairedHandshake` |
| [32 个字节向量](testdata/tern-vectors.json)、分片、FIN、边界和非法格式 | `wire.TestVectors`、`TestReceiveFinAndReset`、`TestExactLimits`、`TestIJSON` |
| 服务端已提交但客户端未收到响应，关闭两端后重开数据库和同一端口 | `TestLostResponseAndRestart` |
| 同一步骤并发、静默掉线、丢回执、丢票号及停止与查询竞争 | `TestConcurrentAgentStep`、`TestInvokeLostReply`、`TestResumeStopDuringCheck` |
| 回执写入失败时任务回滚、并发封存后重开数据库 | `TestAgentReceiptWriteFailureRollsBackJob`、`TestAgentReceiptRaceAndReopen` |
| 两连接共 100 份相同 CALL，业务计数只增加一次 | `TestConcurrentConnections` |
| 两个服务名并发登记，接管后查询与重试仍只有一个任务 | [`TestAliasTakeover`](benchmarks/takeover/takeover_test.go) |
| 旧副本、回拨、同步中断和受损镜像 | [`TestMirror*`](store/mirror_test.go) |
| 1 MiB 跨流控窗口传输、条件变更与旧版本回放 | `TestLargeBodyConditionalAndReplay` |
| 部分上传时提前拒绝，非法流隔离，错误身份与 ALPN 拒绝 | `TestStreamBoundaries`、`TestRejectInvalidHandshake` |
| 离线停止、封存后迟到、同号异参、权限撤销与租户隔离 | `TestSealAndClientRecovery`、`TestOfflineStopAndReview`、`store.TestAuthorizationAndScopes` |
| 强退子进程、窗口端点、回拨与缺失历史 | `store.TestProcessExit`、`TestAdmissionAndRetention`、`TestMissingReceiptBucket` |

## 使用边界

### 与 HTTP 和 WebSocket 的互通

Tern/1 采用客户端发起的请求与响应模型。客户端可在同一连接上并行打开多条 QUIC 双向流，每条流各承载一个请求和一个响应。实时模式在客户端打开的订阅流或观看流上持续推送数据。两种模式均由客户端发起连接和开流。

| 场景 | 当前可行的做法 |
|---|---|
| 两端都能改造的内网 API | 资源读写可映射到 `READ`、`PUT`、`DELETE`，提交任务可使用 `CALL`。每个方向的正文上限为 1 MiB。 |
| 浏览器、现有 HTTP 客户端、反向代理 | 保留 HTTP 接口，用应用网关调用 TernSeal。Tern/1 使用 `tern/1-d01`，与 [HTTP/3 的协议协商](https://www.rfc-editor.org/rfc/rfc9114.html#section-3.2)和报文格式不兼容。 |
| 仅用 WebSocket 做请求应答 | 若能同时改造两端，可改用 TernSeal 的长连接与多流并发。 |
| 聊天、告警、实时状态订阅 | 可改造两端时可试用 [实时模式](docs/LIVE.md)。浏览器可使用内置的 [HTTP(S) 网关](docs/GATEWAY.md)收发消息。`CHECK` 只查询原操作回执，最新资源状态须另发 `READ`。 |

### 存储与部署

- 普通请求默认使用单个 bbolt 文件和单写入域。小库可启用[同步镜像与人工接管](docs/RECOVERY.md#小库同步镜像与人工接管)，还可按主体设置[回执与封存配额](docs/PUBLIC.md#回执配额和恢复余量)。多个独立数据库不能共用回执。数据库和本地日志含明文业务数据，使用操作系统访问控制与加密磁盘保护。备份和恢复须保持资源与回执一致。
- 使用持久时间水位拒绝已观察到的时间倒退。提交期限在交给 bbolt 前最后采样，不能限定之后的磁盘同步延迟，也无法检测整个数据库被替换成旧备份。历史完整性未知时应停止写入并对账。
- 单机演示证书有效期 30 天，局域网配对证书有效期 365 天，CA 私钥不落盘，密钥不随交付包分发。本地恢复严格绑定 UDP 地址、服务名、客户端证书和服务端信任根。迁移或换证后需独立核查身份，程序会拒绝自动跨身份重放。
- Tern/1 服务的传输限制为 64 条已接纳连接、每连接 32 条双向流、全局 128 个活跃处理器。实时服务每连接最多 12 条双向流。[公网模式](docs/PUBLIC.md)另有按来源和身份的限流。当前仍缺少集群配额、自动证书签发及外部任务调度。Python 测试端限单身份互通验证，不提供生产 SDK。

## 许可证

TernSeal 的原创源码、协议文档、示例和测试向量采用 [Apache License 2.0](LICENSE)（SPDX 标识 `Apache-2.0`）。第三方依赖和引用的外部标准保留各自的许可条款。
