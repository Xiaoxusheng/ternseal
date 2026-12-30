# TernSeal 两台机器快速开始

目标是在同一可信局域网内，让一台服务端和一台客户端用 QUIC v1 与双向 TLS 1.3 通信。默认单机模式仍只访问本机。下面用 `192.168.1.20:7443` 举例，**两端都要换成服务端实际的私网 IP 和同一个 UDP 端口**。客户端不需要监听固定端口。

## 1　选程序和目录

两台机器可以使用不同系统。把各自平台的程序放到可写的私有目录，在该目录打开终端。下文命令使用 Windows PowerShell。Linux 和 macOS 把 `.\ternseal.exe` 换成 `./ternseal`，必要时先执行 `chmod +x ./ternseal`，把路径中的反斜杠改为正斜杠。

| 目录 | 适用平台 |
|---|---|
| `windows-amd64` | Windows x64 |
| `linux-amd64` | Linux x86-64 |
| `linux-arm64` | Linux AArch64 |
| `darwin-amd64` | Intel Mac |
| `darwin-arm64` | Apple Silicon Mac |

客户端和服务端各自维护 `.tern` 目录。如果原来执行过单机 `init`，请用新工作目录，或给每条命令都加相同的 `-dir` 参数。所有参数放在子命令前。不要把数据目录放到共享盘、源码仓库或公共同步目录。

## 2　两端分别生成身份

在服务端执行一次。

```powershell
.\ternseal.exe init-server
```

在客户端执行一次。

```powershell
.\ternseal.exe init-client
```

每端会输出一份公开证书路径和 64 位十六进制 SHA-256 指纹。需要重新查看时运行 `.\ternseal.exe fingerprint`。私钥只在本地生成，证书有效期 365 天。两台机器都要校准时间。

## 3　交换公开证书并核对指纹

| 从哪里取 | 复制到哪里 |
|---|---|
| 服务端 `.tern/server.crt` | 客户端工作目录里的 `server.crt`，和程序同级 |
| 客户端 `.tern/client.crt` | 服务端工作目录里的 `client.crt`，和程序同级 |

**只传这两份公开的 .crt 文件。** 不要传 `.key`、数据库或整个 `.tern`。再通过另一条可信渠道核对屏幕上显示的指纹。指纹按证书 DER 内容计算，使用程序输出的值。以下引号内的中文须替换为真实指纹。

在服务端信任客户端。

```powershell
.\ternseal.exe pair .\client.crt "客户端显示的64位指纹"
```

在客户端信任服务端。

```powershell
.\ternseal.exe pair .\server.crt "服务端显示的64位指纹"
```

配对命令验证角色、签名、有效期和指纹，写入本地 `paired-*.crt`。已配对的对端不能用这个命令覆盖。公开证书原件只需交换一次。不要在两端共用同一个身份目录。

## 4　启动和验证

例如在服务端用 Windows `ipconfig` 查看局域网接口的 IPv4 地址。确认网络允许这两台机器之间的 UDP 流量。如果入站被阻止，只允许来自客户端地址、到选定服务端 UDP 端口的流量。程序不会修改防火墙、路由器或系统证书库。

在服务端执行并保持窗口开启。

```powershell
.\ternseal.exe -addr 192.168.1.20:7443 serve
```

在客户端执行。

```powershell
.\ternseal.exe -addr 192.168.1.20:7443 put /hello hello
.\ternseal.exe -addr 192.168.1.20:7443 read /hello
```

首条应得到 `STORED`，第二条应得到 `VALUE` 和 `hello`。要测试重连回执，可在客户端执行以下两条命令。也可在两条命令之间用 Ctrl+C 停止服务端，再用原目录、原 IP、原端口启动。

```powershell
$job = .\ternseal.exe -addr 192.168.1.20:7443 call /jobs '{}' | ConvertFrom-Json
.\ternseal.exe -addr 192.168.1.20:7443 check $job.ticket
```

返回结果中的任务号应与首次 `CALL` 一致。命令行每次启动都会建立新连接。任务服务只负责登记，未配置外部执行器。

## 排查

| 现象 | 优先检查 |
|---|---|
| 提示需要新的私有目录 | 当前目录已包含身份或单机状态。用新的 `-dir` 初始化，保留旧数据 |
| 指纹不符 | 应使用对端程序给出的指纹。重新核对渠道、文件和角色，禁止跳过校验 |
| 找不到 `paired-*.crt` | 检查当前目录、`-dir` 和 `pair` 是否成功 |
| 连接超时 | 服务端正在监听的网卡地址、端口、UDP 入站、访客网和无线客户端隔离 |
| 收到 EARLY 或 EXPIRED | 校准双方时间。用旧票号查回执，禁止自动换新号重发 |
| 服务或客户端身份变化 | 客户端恢复绑定原地址、端口和证书。先核对原身份与历史回执，再决定后续处理 |

本版为一对一配对。获准的客户端拥有该服务实例的全部示例资源权限。只支持具体回环地址、私有 IPv4 和 IPv6 ULA 地址，拒绝通配监听和公网 IP。没有自动发现、NAT 穿透、多客户端权限管理或无缝换证。配对目录、客户端日志和服务端数据库应按各自的访问权限妥善保管。
