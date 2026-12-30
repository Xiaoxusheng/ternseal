# TernSeal、HTTP/2 与 gRPC 对照

这个独立 Go 模块只监听 `127.0.0.1` 的临时端口。客户端和服务端在同一进程运行，每场独立创建数据库，结束后清理。本模块依赖 gRPC 和 protobuf，主项目的构建依赖保持不变。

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

## 共同条件

- 每场复用一条连接，使用同一组临时证书、双向 TLS 1.3 和同一套租户与主体授权。禁用会话恢复。握手次数必须恰好为 1。
- 三条路径都传输相同格式的 Tern 二进制信封。`tern` 使用原生 QUIC，`http2` 使用 Go 标准库 HTTPS POST 并强制 HTTP/2，`grpc` 使用 grpc-go 一元 RPC，以标准 protobuf `BytesValue` 包装信封。各自承担当次协议的正常封装、流控和解码成本。
- 三种服务端都调用同一个 `store.Handle` 实现。PUT 把业务变更、版本与回执同步提交到 bbolt。默认逐次提交，`-group` 在三种通道同时开启服务端组提交。各场都不使用客户端 Journal，不能与双端持久化成绩直接比较。
- READ 读取同一份 1 KiB 热资源，逐次核对正文、版本和格式。PUT 生成新操作号，用 1 KiB 正文覆盖同一路径，核对每个响应并在计时结束后验证版本唯一、首个计时样本的原始回执和最终资源内容。
- 计时前完成初始写入和握手，再预热该场计时次数的十分之一，向下取整且不超过 64 次。固定 1 或 8 个工作协程，每个协程等前一笔响应后再发下一笔。每次请求的延迟包含请求构造与结果校验，不包含预热和计时后的复查。

## 解读 CSV

`rps` 为成功次数除以该场墙钟耗时。`p50_ms`、`p95_ms` 和 `p99_ms` 按最近秩计算，以毫秒为单位。可以按协议、组提交开关、操作、正文大小和并发分组，各项指标分别取多轮中位数。请求错误、结果不一致、重连或处理次数异常都会使基准退出，不能只取中断前的数据行作为有效结果。

这组测量回答的是同一持久化业务使用三种 Go 传输时的回环开销。它不覆盖公网延迟、首次握手、其他应用编码、HTTP/1.1、HTTP/3 或跨机器吞吐。
