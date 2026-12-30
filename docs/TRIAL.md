# 服务器试用与故障恢复

2026-12-30，两个 Linux 端点完成了跨机短测。另在 Linux 上用独立进程、临时数据库和回环网络注入故障。两组超过 24 小时的稳定性验证仍在运行。这里的通过项只适用于表中的操作和故障范围。

## 跨机通信

一台物理服务器运行客户端，另一台异地 Linux 实例运行服务端，两端分别生成身份，只交换公开证书并核对指纹。测试使用两端限定对端的 IPv6 UDP 转发器承载 QUIC 密文，由 TernSeal 端到端完成双向 TLS 验证。转发器已退出，试用证书与数据已清理。普通局域网用户可按[配对指南](LAN.md)直连。此次跨机试验未放开 CLI 的局域网地址限制。

- 写入 65,536 字节，重新读取并逐字节核对，内容一致。
- 每次重新启动客户端命令，用原票号查回已登记的任务。重复登记仍返回任务 1，任务 2 不存在。
- 更新资源后分别核对历史回执和当前版本。对未提交的操作先查到 `UNSEEN`，封存并重连后得到 `SEALED`。
- 两端转发计数互相对应，两个方向分别为 189 和 214 个数据报，转发器记录的 I/O 错误均为 0。这是功能验证，吞吐和延迟见独立的[同机测试](PERFORMANCE.md)。

## 故障注入

| 场景 | 如何注入 | Linux 复测结果 |
|---|---|---|
| 丢包 | QUIC 握手后，回环 UDP 转发器每个方向每 10 包丢 1 包 | 上行丢 15/155，下行丢 14/142。包含 128 KiB 数据的任务读回一致，回执正确，未创建第二个任务 |
| 双向断网 | 服务端提交后、回包前切断两个方向 | 上行 7/7、下行 10/10 全丢。客户端仍记为 `PENDING`，恢复通信后 `Resume` 查回任务 1，原 CALL 仅处理一次 |
| 客户端崩溃 | 服务端已提交、客户端尚未保存终态时强制终止客户端子进程 | 重开客户端日志，原票号从 `PENDING` 恢复出任务 1 |
| 存储进程退出 | 业务写入后提交前退出，或同步提交后退出 | 重开数据库，分别验证未提交的变更已回滚、已提交的结果可重放 |
| 内核拒绝写入 | 仅在 Linux 子进程内限制 `RLIMIT_FSIZE`，用探针确认 `EFBIG` | 返回 `UNAVAILABLE`，重开库查到 `UNSEEN`，重试原操作只生成任务 1 |
| 组内存储错误 | 在第二个请求的回执位置制造写入错误 | 未提交的结果没有返回成功，第一笔任务与计数也回滚。后续撤权的请求得到 `DENIED` |
| 时钟回拨 | 注入测试时钟，在观察到较高时间后回拨，重开数据库两次 | 逐笔、组提交都保持 `UNAVAILABLE`，时间恢复后旧请求未重新获得执行资格 |

故障只影响临时测试实例，没有关闭主机网络、填满磁盘或更改系统时钟。仍需单独验证整机掉电、磁盘耗尽、同步写失败和备份回滚。若回拨时连补写时间水位也失败，当前进程会拒绝过早请求。重启前应核实可信时间和持久历史，不能依赖尚未落盘的水位。

在 Linux 仓库根目录复测。Windows 会跳过只在 Linux 编译的磁盘测试。

```sh
go test -count=1 -v -timeout=3m -run '^(TestQUIC(PacketLoss|Blackout)|TestClientCrashAfterCommit)$' .
go test -count=1 -v -timeout=3m -run '^(TestDiskWriteFailure|TestProcessExit|TestGroupCommit.*|TestClockRollbackAcrossReopen|TestExpiryAtCommit)$' ./store
```

## 连续运行验证

两个试验均使用独立的数据目录、回环 QUIC、双向证书和同步落盘。应选择有足够剩余空间的持久磁盘，保持主机运行并保存完整输出。心跳仅表示当前进度。必须核对实际时长、连续样本、错误、数据库增长、回执到期验证和最终退出状态。

### 25 小时逐笔提交

使用启用组提交功能之前的基线程序，每 10 秒启动独立 CLI 进程执行 1 KiB 写入、读回当前值和版本、查询上一笔回执。定期离线读取首笔结果，满 24 小时再等至少一分钟，检查服务端返回 `EXPIRED` 且客户端仍保存原结果。

Linux 使用 Python 3.6 或更新版本。下面的命令从仓库根目录构建程序，在新目录启动专用服务，退出时停止该服务。示例端口需空闲。报告与试验身份会留在该目录供本地复核，勿提交到仓库。

```sh
set -eu
umask 077
run=$(mktemp -d)
go build -trimpath -o "$run/ternseal" ./cmd/tern
"$run/ternseal" -dir "$run/data" init
"$run/ternseal" -dir "$run/data" -addr 127.0.0.1:17443 serve >"$run/server.log" 2>&1 &
pid=$!
trap 'kill -INT "$pid" 2>/dev/null || true; wait "$pid" || true' EXIT
sleep 1
kill -0 "$pid"
echo "$run"
python3 benchmarks/soak.py --bin "$run/ternseal" --dir "$run/data" \
  --report "$run/report.jsonl" --port 17443 --seconds 90000 --interval 10
```

默认计入起点和终点，正常应完成 9,001 轮。查看 JSONL 的 `started`、`running`、`retention_verified` 和末条 `passed`。要求 `elapsed_s >= 90000`、`errors=0`、`expiration=verified`，且写入、读回、回执查询数都等于总轮数。脚本在空间不足 512 MiB 或累计 30 次异常时中止。短测可用新的报告文件和 `--seconds 4 --interval 1`，不覆盖到期检查。

### 24 小时 30 分钟组提交

[并发长测](../group_soak_test.go)使用新实现。客户端和服务端在同一进程内，复用一条连接。每分钟同时向 8 个路径写入不同轮次的 1 KiB 数据，每条路径验证当前值、版本和上一轮回执。客户端先持久化意图，再发送并持久化终态。每次操作都等待实际提交。每轮输出计数和两端数据库大小，测试结束后自动清理临时目录。

```sh
go test -count=1 -timeout=25h -v -run '^TestGroupSoak$' . -args -tern-group-soak=24h30m
```

正常应连续完成 1,471 轮，写入、读回和回执查询各 11,768 次。要求实际耗时至少 88,200 秒，首笔到期后 `expiration=verified` 且最终为 `PASS`。短测改成 `-tern-group-soak=4s`。低频并发验证不代表全天饱和压测。
