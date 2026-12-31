# TernSeal、HTTP/2 与 gRPC 对照

这个独立 Go 模块的默认回环程序只监听 `127.0.0.1` 的临时端口。客户端和服务端在同一进程运行，每场独立创建数据库，结束后清理。本模块依赖 gRPC 和 protobuf，主项目的构建依赖保持不变。另有单独编译的 [IPv6 跨机对照](#ipv6-跨机对照)入口。

## 在 Linux 复测

从仓库根目录进入子模块。工作目录应位于本地持久磁盘，避免使用内存文件系统。下列命令创建一个独立目录保存程序和两份 CSV。

```sh
set -eu
cd benchmarks/compare
go test ./...
go vet ./...
run_dir=$(mktemp -d "$PWD/run.XXXXXXXX")
go build -trimpath -o "$run_dir/compare" .
cd "$run_dir"
export GOMAXPROCS=2 TMPDIR="$PWD"
./compare -rounds 1 -reads 100 -writes 40
./compare -rounds 3 -reads 3000 -writes 300 > single.csv
./compare -group -rounds 3 -reads 3000 -writes 300 > group.csv
```

`-rounds` 默认为 3，推荐取 3 的倍数，让三种传输轮流排在第一、第二和第三位。每个场景的计时次数可用 `-reads` 和 `-writes` 指定，默认分别为 5000、400，最少均为 8。程序把 Go 版本、系统架构和 GOMAXPROCS 写到标准错误，把 CSV 写到标准输出。比较前请核对两次运行都成功退出，并记录 CPU、存储和机器负载。三轮应各产生 36 条数据行和一行表头。

## 三种传输同时开启客户端日志

从仓库根目录进入 `benchmarks/compare`。额外的 `terncompare` 构建标签只在基准中启用[日志适配器](../../compare_journal.go)。不带标签的常规构建保留原来的 API 和对照模式。指定正数时长的 `-journal` 后只测 PUT，三条路径使用相同的 [Journal](../../journal.go) 持久化逻辑。使用持久磁盘上的临时目录存放程序和状态。

```sh
set -eu
cd benchmarks/compare
export GOMAXPROCS=2 GOMEMLIMIT=110MiB
go test -p 1 -tags terncompare ./...
run_dir=$(mktemp -d "$PWD/run.XXXXXXXX")
go build -p 1 -tags terncompare -trimpath -ldflags='-s -w' -o "$run_dir/compare" .
cd "$run_dir"
export TMPDIR="$PWD"
./compare -journal 1ms -rounds 3 -writes 400 > journal.csv
./compare -group -journal 1ms -rounds 3 -writes 400 > journal-group.csv
```

Windows PowerShell 下可在独立终端执行以下命令。

```powershell
Set-Location benchmarks/compare
$env:GOMAXPROCS='2'
$env:GOMEMLIMIT='110MiB'
$run = New-Item -ItemType Directory -Name ("run." + [guid]::NewGuid())
go build -p 1 -tags terncompare -trimpath -ldflags='-s -w' -o "$run/compare.exe" .
if ($LASTEXITCODE) { throw 'build failed' }
Set-Location $run
$env:TEMP=$PWD.Path
$env:TMP=$PWD.Path
.\compare.exe -journal 1ms -rounds 3 -writes 400 | Set-Content -Encoding ascii journal.csv
if ($LASTEXITCODE) { throw 'single commit benchmark failed' }
.\compare.exe -group -journal 1ms -rounds 3 -writes 400 | Set-Content -Encoding ascii journal-group.csv
if ($LASTEXITCODE) { throw 'group commit benchmark failed' }
```

每个文件应有 18 条数据行和一行表头。新增的 `journal_delay_ns` 是客户端并发写入的最大合并等待时间，单位为纳秒。单笔写入直接同步提交。每场使用独立的客户端与服务端 bbolt 文件，日志绑定到测试传输与两端临时证书。预置资源后，每一笔预热与正式 PUT 均先保存原请求，再通过对应传输发出，持久化终态后才算成功。停表后关闭日志，重新打开并按票号逐一核验版本。基准适配器仅提供上述写入流程，不对外提供 HTTP 或 gRPC 客户端恢复接口。

## 共同条件

- 每场复用一条连接，使用同一组临时证书、双向 TLS 1.3 和同一套租户与主体授权。禁用会话恢复。握手次数必须恰好为 1。
- 三条路径都传输相同格式的 Tern 二进制信封。`tern` 使用原生 QUIC，`http2` 使用 Go 标准库 HTTPS POST 并强制 HTTP/2，`grpc` 使用 grpc-go 一元 RPC，以标准 protobuf `BytesValue` 包装信封。各自承担当次协议的正常封装、流控和解码成本。
- 三种服务端都调用同一个 `store.Handle` 实现。PUT 把业务变更、版本与回执同步提交到 bbolt。默认逐次提交，`-group` 在三种通道同时开启服务端组提交。默认关闭客户端日志，开启时应按相同的 `-journal` 参数分别对照。
- READ 读取同一份 1 KiB 热资源，逐次核对正文、版本和格式。PUT 生成新操作号，用 1 KiB 正文覆盖同一路径，核对每个响应并在计时结束后验证版本唯一、首个计时样本的原始回执和最终资源内容。
- 计时前完成初始写入和握手，再预热该场计时次数的十分之一，向下取整且不超过 64 次。固定 1 或 8 个工作协程，每个协程等前一笔响应后再发下一笔。每次请求的延迟包含请求构造与结果校验，不包含预热和计时后的复查。

## 解读 CSV

`rps` 为成功次数除以该场墙钟耗时。`p50_ms`、`p95_ms` 和 `p99_ms` 按最近秩计算，以毫秒为单位。可以按协议、组提交开关、操作、正文大小和并发分组，各项指标分别取多轮中位数。请求错误、结果不一致、重连或处理次数异常都会使基准退出，不能只取中断前的数据行作为有效结果。

这组测量回答的是同一持久化业务使用三种 Go 传输时的回环开销。它不覆盖公网延迟、首次握手、其他应用编码、HTTP/1.1、HTTP/3 或跨机器吞吐。

## IPv6 跨机对照

[跨机测试入口](paired_test.go)用单独的测试程序运行。每场只允许一种传输，固定 8 并发、1 KiB PUT、客户端日志合并等待上限 1 ms、服务端组提交。各端在自己的专用目录中新建临时数据库，结束后删除本场数据库。客户端与回环复用计时、重开日志核对每笔终态、查询首笔回执与读取最终值的代码。服务端单独核对总处理次数。

**只在受控环境试验。** 该程序只做基准，未启用公网服务的接入配额。服务端须使用专用临时端口、低权限身份和限时网络规则，来源限定为这一台测试客户端。只放行实际使用的协议，TernSeal 用 UDP，HTTP/2 与 gRPC 用 TCP。确认两台机器时钟同步，使用持久磁盘上的私有工作目录。

1. 在两台主机上分别从本子模块编译。将二进制输出到仓库外的专用目录，Windows 上改用 `pair.exe`。在各自的工作目录下运行初始化命令。`state` 必须尚不存在。

   ```sh
   go test -c -tags terncompare -trimpath -buildvcs=false -o "$RUN_DIR/pair" .
   cd "$RUN_DIR"
   ./pair -test.run='^TestPairedBenchmark$' -test.v -role init -dir state
   ```

2. 双方通过已验证身份的通道，仅交换各自的 `state/ca.crt` 公共证书，将对端的文件保存为本机 `state/peer.crt`。不得复制任何私钥或整个状态目录。不要复用业务证书或测试以外的 CA。

3. 两端设置相同的 `SERVER_ADDR`，格式为 `[服务器的 IPv6 地址]:端口`，客户端另设 `CLIENT_IP` 为不含方括号的本机 IPv6 地址。只支持具体的 IPv6 单播地址或本机回环。先运行服务端，看到 `READY` 后启动客户端。

   ```sh
   ./pair -test.run='^TestPairedBenchmark$' -test.v -role server -dir state -protocol tern -addr "$SERVER_ADDR" -writes 80
   ```

   ```sh
   ./pair -test.run='^TestPairedBenchmark$' -test.v -role client -dir state -protocol tern -addr "$SERVER_ADDR" -bind-ip "$CLIENT_IP" -writes 80
   ```

4. 两端必须都成功退出。客户端输出 `RESULT` JSON，记录计时、延迟分位数和握手数。服务端应输出 `VERIFIED 91 requests`，其中有 1 次预置、8 次预热、80 次计时写入、1 次 CHECK 和 1 次 READ。可调节两端一致的 `-writes`，范围 80 至 10,000。每场允许 180 秒，超时、重连或核对失败均应丢弃整场。双方依次将 `-protocol` 换为 `http2`、`grpc` 复测，可在同一次对照中复用这对专用身份。轮换顺序并记录各轮结果，避免将短时间链路波动误判为协议差异。

5. 结束后停止临时监听、撤销放行规则，清除两端专用测试身份。保留报告时删除地址、路径等环境信息。
