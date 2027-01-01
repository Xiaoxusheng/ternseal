# 三节点自动切换

适用于新建的普通请求服务。三个固定节点共同维护资源、任务和回执。当主节点退出，另外两个能相互通信的节点会选出新主。客户端使用同一份日志和同一组地址，无需手工改地址。**至少要有两个节点互通并能持久化，且客户端能到达当选的主节点。** 只剩一个节点时，集群停止对外读写。

这是独立试用模式。已有 `serve`、[同步镜像](RECOVERY.md)、文件、订阅、聊天和视频流均保持原有行为。请在新目录中用合成数据试验，勿将现有服务数据库复制进来。

## 本机启动

以下命令假设 `ternseal` 已在 PATH 中。源码用户可在仓库根目录执行 `go build -o ternseal ./cmd/tern`，然后把示例中的 `ternseal` 换成 `./ternseal`。Windows 下可使用 `.\ternseal.exe`。

1. 选择尚不存在的目录 `group`。初始化只执行一次。六个参数按节点顺序交替填写应用 UDP 地址和节点间 TCP 地址。

```sh
ternseal -dir group cluster-init 127.0.0.1:17401 127.0.0.1:18401 127.0.0.1:17402 127.0.0.1:18402 127.0.0.1:17403 127.0.0.1:18403
```

2. 在同一工作目录打开三个终端，各运行一行。看到 `STARTED` 表示本节点已启动。`LEADER` 表示本机观察到自己当选，服务能力仍以成功请求为准。

```sh
ternseal -dir group/n1 cluster-serve
ternseal -dir group/n2 cluster-serve
ternseal -dir group/n3 cluster-serve
```

3. 在第四个终端登记任务，记下输出中的 20 位 `ticket`。空对象示例也可在 PowerShell 中使用。

```sh
ternseal -dir group/client invoke trial-1 /jobs '{}'
ternseal -dir group/client read /jobs/1
```

4. 在显示 `LEADER` 的终端按 Ctrl+C。将下面的 `TICKET` 替换为刚才的票号。客户端会自动寻找新主。

```sh
ternseal -dir group/client check TICKET
ternseal -dir group/client invoke trial-1 /jobs '{}'
ternseal -dir group/client read /jobs/2
```

第一次 `check` 应返回原来的 `RESULT`。相同业务键、相同请求和同一本地日志会得到同一票号，最后一条应返回 `MISSING`。重新执行刚才停止的那条 `cluster-serve` 命令即可让节点追赶日志。若要继续试验，请先让它恢复，再停止另一个节点。

## Go 接入

使用 `github.com/Xiaoxusheng/ternseal/cluster` 的 `Dial` 打开初始化时生成的客户端目录。下例沿用命令行的客户端日志，两个程序应错开使用同一文件。长驻服务应复用连接和日志。

```go
package main

import (
    "context"
    "fmt"
    "log"
    "path/filepath"
    "time"

    tern "github.com/Xiaoxusheng/ternseal"
    "github.com/Xiaoxusheng/ternseal/cluster"
    "github.com/Xiaoxusheng/ternseal/wire"
)

func main() {
    if err := submit(); err != nil {
        log.Fatal(err)
    }
}

func submit() error {
    ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
    defer cancel()
    const dir = "group/client"
    c, err := cluster.Dial(ctx, dir, false)
    if err != nil {
        return err
    }
    defer c.Close()
    j, err := tern.OpenJournal(filepath.Join(dir, "client.db"))
    if err != nil {
        return err
    }
    defer j.Close()
    req, err := tern.NewWrite(wire.Call, "/jobs", 3, []byte(`{"kind":"trial"}`), nil)
    if err != nil {
        return err
    }
    ticket, res, err := j.Invoke(ctx, c, "trial-2", req)
    if err != nil {
        return fmt.Errorf("ticket %s: %w", ticket, err)
    }
    if res.Code != wire.Result {
        return fmt.Errorf("ticket %s: %s", ticket, res.Code)
    }
    fmt.Println(ticket, string(res.Body))
    return nil
}
```

Go 服务端可用 `cluster.Init` 离线初始化，分别在三个进程中调用 `cluster.Start`，退出时调用各自的 `Node.Close`。接入已有证书管理系统时，低层接口 `tern.DialCluster` 接受三个不同的固定 IP 端点和专用 TLS 配置，调用方须确保这些端点属于同一集群。三个独立的单机实例不能这样组合。

## 切换时如何处理请求

- 节点通过 [HashiCorp Raft](https://pkg.go.dev/github.com/hashicorp/raft@v1.8.0) 选主。写入、`CHECK` 和 `SEAL` 进入同一条复制日志，等待多数确认和本机应用。资源、任务号与回执由同一笔业务事务落盘。每次读取都需通过多数派日志屏障，因此探主和读请求也有写盘开销。
- 客户端只在预设地址内探测，使用带双向认证的 `READ /` 验证节点可以完成读取。默认每个地址探测至多 1 秒，一轮找主至多 8 秒，单次业务交换至多 3 秒。调用方的更短超时优先。没有可用主节点时可能返回 `tern.ErrNoLeader`。选举、握手、追赶或磁盘较慢时，调用方需稍后继续恢复。
- 超时、断线或 `UNAVAILABLE` 后，未决写仍可能提交。客户端切换后先按原操作号 `CHECK`，只有查到 `UNSEEN` 且本地仍允许重发时，才重发相同字节。若调用最终报错，请保留原业务键、日志与票号，用 `check TICKET` 查询或用 `resume TICKET` 继续。避免换号再发。要放弃时用 `seal TICKET`，仅看到本地 `STOPPING` 不能证明服务端已封存。
- 多数派通过同一日志顺序重放主节点采样的裁决时间。时间早于已保存水位的操作返回 `UNAVAILABLE`。保持各节点时钟同步。若复制长时间停顿，日志时间可能早于最终提交的墙上时钟时间。跨越到期边界时尚未证明符合[协议草案](Tern-1-draft-01.md)的严格提交时限，勿用于要求精确截止时间的操作。`CALL /jobs` 只登记任务，外部执行器和其他系统的副作用需另做幂等控制。

## 在三台机器上试用

| 项目 | 部署要求 |
|---|---|
| 地址 | 初始化时使用每台机器实际可绑定的固定 IP 和非零端口，IPv6 地址用方括号。应用地址应能从客户端直达。节点间只允许私有地址或回环地址，跨机请走私网或 VPN。不要在中间改写节点源 IP |
| 网络 | 客户端可访问三个 UDP 入口。每个 TCP 复制入口只向另外两个节点开放，三者须可双向发起连接。不要把复制端口暴露到公网 |
| 身份 | 在受控环境初始化一次，安全地将 `n1`、`n2`、`n3` 分别放到对应主机。仅客户端持有 `client`。每个目录只有一个使用者。配置、私钥、数据库、快照和日志都保密，不要随程序分发 |
| 公网 | 公网应用地址要求初始化、服务端和客户端均显式添加 `-public`。服务端可用 `-allow-cidr` 限制客户端来源，客户端可用 `-bind-ip` 选择本地源地址。集群不接受 `-addr` 覆盖。先确认每个应用端点可达 |
| 数据 | 三份独立的本地持久卷。为 Raft 日志、派生业务库、快照和安装时的临时副本留足空间。不能共享打开同一数据库，不能将旧目录复制成第二个同身份节点 |

应用和复制通道各用独立的证书信任根。试用版固定一个读写客户端，证书有效期一年，初始化后不保留签发私钥。暂不支持在线成员变更、证书续签或从单机原地迁移。请在到期前结束试验。不要沿用普通服务的配对、同步镜像、组提交或配额参数。

### 高延迟链路

跨地区的私网或 VPN 可能在一次探测内来不及完成握手和多数确认。新建集群时可在 `cluster-init` 前加入 `-cluster-wan`，如 `ternseal -dir group -cluster-wan cluster-init APP1 PEER1 APP2 PEER2 APP3 PEER3`。地址要求和原命令相同。Go 可调用 `cluster.InitWithOptions(root, members, cluster.InitOptions{WideArea: true})`。配置由三个节点和客户端共同读取。已经初始化的目录不能直接修改这一项。

| 时限 | 默认 | 高延迟 |
|---|---:|---:|
| Raft 心跳与选举超时基准 | 1 秒 | 3 秒 |
| 主节点租约 | 0.5 秒 | 2 秒 |
| 节点间传输基础超时 | 3 秒 | 6 秒 |
| 客户端每地址探测 | 1 秒 | 首轮 1 秒，后续 4 秒 |
| 一轮找主总预算 | 8 秒 | 24 秒 |
| 单次业务交换 | 3 秒 | 6 秒 |

`cluster.Dial` 自动选择对应预算。自行管理 TLS 的客户端可用 `tern.DialClusterWithOptions` 配合 `tern.ClusterDialOptions{WideArea: true}`。延长等待可以减少链路抖动引起的换主，也会延长故障发现时间。调用方截止时间仍优先。两个配置都需要多数确认，均不会自动开放公网。

## 节点恢复

- 暂时离线的节点用原目录重启，自动追赶日志。日志已经裁剪时从其他节点接收快照。正常启动会重建派生业务库，强退可能留下含业务数据的 `.tern-fsm-*` 临时目录。仅在该节点已停机且已确认目录归属后清理残留。
- 启动会核对节点身份、投票信息、快照位置、后续日志连续性与命令摘要。检测到缺失的 `raft.db`、错误身份或损坏的历史时应保持该节点离线。不要重新执行 `cluster-init` 来补单个成员。
- 失去多数时先恢复原有节点的连通性和持久卷，禁止强制把孤立节点提升为主。快照和日志一起回滚、永久损毁多数卷或同时运行同一身份的旧克隆，都超出当前恢复保证。副本不能代替独立备份。

## 故障演练

仓库根目录运行以下命令需要 Go 和 Python 3.11 或更高版本。脚本创建独立临时集群，只强制结束自己启动的进程。

```sh
go test -count=1 ./cluster
go build -o ternseal ./cmd/tern
python3 -B benchmarks/cluster_failover.py --bin ./ternseal
```

2027-01-01 使用同一份源码，在每台测试机上分别运行三个独立进程。每组强退主节点两次，然后停止两个跟随者，恢复多数，最后强退并重启整组。时间为一次演练的观测值，包含客户端启动、探主和读回执，不代表性能承诺。

| 环境 | 第一次强退至查回回执 | 第二次强退至查回回执 | 整组重启至查回回执 | 核对结果 |
|---|---:|---:|---:|---|
| Windows x64 回环 | 2.609 秒 | 3.625 秒 | 1.390 秒 | 4 个任务，7 次查询，10 次读取，0 重复 |
| Linux x64 回环 | 2.285 秒 | 2.546 秒 | 1.921 秒 | 4 个任务，7 次查询，10 次读取，0 重复 |

另外在一台 Linux 主机上给三个节点分配独立网络命名空间，将应用和复制流量放在不同虚拟网桥上。保留应用入口，仅断开旧主的复制链路。旧主退为跟随者，客户端在 2.415 秒内查到原回执并完成下一笔登记。恢复旧主链路后再隔离新主，第二次耗时 2.381 秒。三者无法形成多数时，读写分别失败。修复后逐一核对 3 个任务，无重复。Go 集成测试还直接连接被隔离的旧主，确认读写均返回 `UNAVAILABLE`。

### 三台主机的受控切换

2027-01-01，在一台 Windows 主机、一台 Linux 物理服务器和一台 Linux 虚拟机上各运行一个独立投票节点，分别使用本地持久卷。经 SSH 隧道传送 Raft 连接，远端应用入口通过隧道转发 QUIC 数据报。应用和复制层仍使用各自的双向证书。客户端及隧道汇聚点在 Windows 主机上，故障注入只终止节点进程，保留主机、隧道及存储。

默认配置在此链路上强退主节点后，客户端曾在 8 秒内找不到可确认读取的新主。远端控制通道的往返时间一度为 187～469 毫秒。重新初始化并启用 `-cluster-wan` 后，在相同三台主机上完成以下一轮演练。

| 操作 | 结果 |
|---|---|
| 强退 Windows 主节点 | Linux 物理服务器接管，13.983 秒查到原回执 |
| 恢复原节点，再强退当前主节点 | Linux 虚拟机接管，14.031 秒查到原回执 |
| 停止两个跟随者 | 剩余节点退位，读取和新登记都因没有可用主节点而失败 |
| 恢复多数，登记第四条任务，整组强退并重开 | 4 份回执及 4 条正文逐项相符，第 5 条任务不存在 |

以上计时包含终止进程、控制通道、客户端启动、选主和回执查询。不能据此估算原生 UDP 的延迟。尚未验证三台独立物理机整机失联、共享隧道汇聚点失效或真实硬件断电。
