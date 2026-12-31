# Tern/1 Draft 01 双向互通试验

这个目录提供一套独立的 Python 测试端，按[草案](../docs/Tern-1-draft-01.md)实现消息编解码、引用计算和单身份任务登记，用 aioquic 和 SQLite 连接实际 Go CLI。两端通过回环 UDP 传送 QUIC v1 报文，使用 `tern/1-d01`、TLS 1.3 和双向证书验证。测试不依赖已运行的服务，也不读取用户的现有身份、日志或数据库。

## 复测

从仓库根目录运行。需要 Python 3.11 或更新版本、Go 1.27.2 和可用的回环 UDP。第一次安装需要访问 Python 包索引，首次构建需要能获取 Go 模块。

Windows PowerShell 可在临时目录建立单独的 Python 环境。

```powershell
$venv = Join-Path ([System.IO.Path]::GetTempPath()) ("tern-interop-" + [guid]::NewGuid())
python -m venv "$venv"
$python = Join-Path "$venv" 'Scripts/python.exe'
& $python -m pip install -r interop/requirements.txt
go test -count=1 -run '^TestVectors$' ./wire
& $python -B interop/run.py
```

Linux 或 macOS 可使用以下命令。

```sh
set -eu
venv=$(mktemp -d)
python3 -m venv "$venv"
"$venv/bin/python" -m pip install -r interop/requirements.txt
go test -count=1 -run '^TestVectors$' ./wire
"$venv/bin/python" -B interop/run.py
```

默认自动构建当前仓库的 Go CLI，使用 `--bin` 也可以指定本机已有的可信二进制。程序在临时目录运行 `init`，仅监听自动分配的回环端口，结束时删除本轮证书、私钥和状态。上面创建的 Python 虚拟环境可保留用于复测。

预期日志中有六条 `PASS`，进程退出码为 0。反向试验会主动验证三个拒绝场景，aioquic 在标准错误输出记录 `unpaired client`、`unexpected SNI`、`no common ALPN protocol`。脚本逐个核对服务端拒绝原因、成功握手数和处理请求数，单纯超时不能通过这些检查。

## 已验证的范围

2026-12-30 在 Windows amd64、Go 1.27.2、Python 3.11.15 和 aioquic 1.10.0 上连续复测三轮。2026-12-31 在 Go 1.27.5 重建 CLI，扩展后的双向测试通过。每轮新建临时状态，六个方法在两个方向均有真实请求与响应。

| 检查 | 实测结果 |
|---|---|
| [共用向量](../testdata/tern-vectors.json) | Python 按 32 个案例分别检查合法报文的编码往返、引用、错误分类或无 FIN 状态 |
| 固定头错误优先级 | 额外构造 5 个错误头，4 个请求向量同步发送给 Go 服务核对结果。已知码方向不符时优先返回 `MALFORMED`，未知码超长返回 `TOO_LARGE`，仅未知码返回 `UNSUPPORTED` |
| SQLite 时间边界 | 注入测试时钟，核对提前 30 秒、首次受理 5 分钟和保留 24 小时的边界及其前 1 ms。CALL 和 SEAL 提交采样恰好到期时撤销变更并返回 `EXPIRED`，提前 1 ms 可封存。回拨或水位写入失败时返回 `UNAVAILABLE`。通过独立连接复核已落盘的时间、计数、资源和回执 |
| Python 独立回环 | 仅固定 SQLite 受理时钟，逐字节写入 V03，FIN 前查询为 `UNSEEN`，之后只提交一次。另测任务创建后条件已匹配，新 Op 返回 `REJECTED`，旧 Op 重发和查询仍为 `STALE` |
| Python → Go | 逐字节写入后暂不发送 FIN，查询仍为 `UNSEEN`。完整提交后取得版本，在 64 KiB 初始流窗口下条件更新并完整读回 1 MiB。只发送超限请求头也能收到完整 `TOO_LARGE` 和响应 FIN。重连查询、重放旧 PUT 都返回原回执，当前值保持最新版本 |
| 同号并发与封存 | 两条连接并发发起 100 份相同 CALL。允许暂时的 `BUSY`，成功回执都等于任务 1，随后确认任务 2 不存在。改路径、正文或只改 JSON 空白均返回 `CONFLICT`。CALL 先提交时封存返回原回执，SEAL 先提交时迟到 CALL 得到 `SEALED` |
| 条件优先级 | 受保护的任务路径上，版本不匹配优先返回 `STALE`。创建任务后原请求重发及查询仍为 `STALE`，无条件写入被拒绝，任务正文不变 |
| 版本与流隔离 | 同一版本竞争写入，恰好一笔成功。删除再建后拒绝旧版本。并发的非法路径请求返回 `MALFORMED`，正常流仍能读到正确内容 |
| Go → Python | 独立 CLI 进程经 17 次握手执行条件写入、读回、历史查询、同号重发、封存与删除。通过 `CHECK` 查回原 PUT 和 CALL 回执。另在首次发送前复制已关闭的测试日志，两个同身份进程分别执行 `send`，Python 实际收到两次原 CALL，SQLite 中仅登记任务 1 |
| 身份与协议检查 | Python 测试服务依次拒绝无客户端证书、错误 SNI 和错误 ALPN，未交付应用请求 |

## 限制

- [Python 服务](tern_peer.py)仅支持本轮生成的一对证书，固定一个服务、租户和主体。服务端在握手时请求客户端证书，检查临时 CA、身份名和指定叶证书，签名与 Finished 由 aioquic 验证。为此用到了 aioquic 的内部测试接口，依赖版本固定，不能作为对外部署模板。
- [Python 客户端](run.py)只为这些流程保存原请求，供同一次运行中重连重放。未实现长期意图日志、崩溃恢复、历史回执回收、证书轮换或多实例一致性。
- 逐字节调用不保证网络逐字节分包。本轮没有覆盖真实跨机的异构部署、受控断电、两端完整故障组合或全部[系统验收条件](../docs/ACCEPTANCE.md#草案第-10-节逐项核对)。独立实现互通和独立安全评审应分开验收。
