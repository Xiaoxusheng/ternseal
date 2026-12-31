# 浏览器网关

网关在浏览器与 [实时服务](LIVE.md) 之间转发消息和视频。浏览器用 HTTP(S) 访问网关，网关使用已配对的客户端身份连接 `serve-live`。普通请求、文件服务和管理命令不通过网页开放。

**一个网关代表一个共享身份。** 所有持令牌的访问者都能使用该身份对所有主题和频道的权限，包括读取历史。面向观众优先使用只读身份。需要隔离用户或限制可读内容时，请拆分配对组和网关。此版本不提供独立的浏览器用户账号。

## 本机试用

以下示例在仓库外的私有目录运行。使用新目录，切勿覆盖已有令牌。Linux 和 macOS 可用以下命令生成 32 字节随机值的十六进制表示。令牌、证书私钥和身份目录都应放在仓库以外，仅授予运行网关的账号读取权限。

```sh
umask 077
openssl rand -hex -out gateway.token 32
./ternseal -dir .demo init
./ternseal -dir .demo -addr 127.0.0.1:7444 serve-live
```

在同一目录另开一个终端，启动网关。

```sh
./ternseal -dir .demo -addr 127.0.0.1:7444 gateway -listen 127.0.0.1:8080 -token-file gateway.token
```

Windows PowerShell 可使用以下命令创建令牌。将上文的 `./ternseal` 换成 `.\ternseal.exe`。

```powershell
$random = [Security.Cryptography.RandomNumberGenerator]::Create()
$bytes = New-Object byte[] 32
$random.GetBytes($bytes)
$random.Dispose()
[IO.File]::WriteAllText((Join-Path (Get-Location) "gateway.token"), [Convert]::ToBase64String($bytes), [Text.Encoding]::ASCII)
```

在两个窗口访问 `http://127.0.0.1:8080/`，从本地文件取出令牌填入网页，使用相同主题并点击“连接”。发送消息后两个窗口均可看到相同的消息序号。网页只显示最近 80 条已接收的消息。切换主题时先断开。

- 网页通过 Fetch 读取 [SSE 事件流](https://html.spec.whatwg.org/multipage/server-sent-events.html)，断线时使用最后显示的游标重连。游标仅在当前连接会话内保留。页面刷新或主动断开后重新从仍保留的最早消息开始。
- 主题的历史窗口有限。遇到历史缺口，网页会停止订阅并显示提示。先核对遗漏的数据，再重新订阅。发布结果未知时不会自动重发。
- 网关令牌只放在私有文件和浏览器页面内存中。文件要求单行、32 至 256 个可见 ASCII 字符，不含空格和 BOM，可带行尾换行。请使用随机生成的令牌，不要放入仓库、网址、命令行参数或日志。不要将身份目录、令牌或 HTTPS 私钥分发给其他人。
- 网关约每两秒重读令牌文件。更换令牌值或删除文件将撤销原来的长连接，文件缺失或格式错误时停止授权。已经提交的操作不会撤销。

## 网页直播

进入页面并连接后，选择频道 `camera` 与视频格式，点击“观看”，等显示“等待推流”。在另一个终端中运行对应的推流命令。示例使用 FFmpeg 生成无声测试图。Windows 的二进制管道应使用 cmd.exe，并将下文的 `./ternseal` 换成 `.\ternseal.exe`。

**fMP4 · H.264**

```sh
ffmpeg -loglevel error -re -f lavfi -i testsrc2=size=480x270:rate=24 -t 20 -an -c:v libx264 -preset ultrafast -profile:v baseline -level:v 3.0 -tune zerolatency -g 12 -movflags +empty_moov+default_base_moof+frag_keyframe -f mp4 - | ./ternseal -dir .demo -addr 127.0.0.1:7444 stream camera
```

**WebM · VP8**

```sh
ffmpeg -loglevel error -re -f lavfi -i testsrc2=size=480x270:rate=24 -t 20 -an -c:v libvpx -deadline realtime -g 12 -cluster_time_limit 200 -f webm - | ./ternseal -dir .demo -addr 127.0.0.1:7444 stream camera
```

内置播放器通过浏览器的 [MediaSource](https://developer.mozilla.org/en-US/docs/Web/API/MediaSource/addSourceBuffer) 接收分片，请使用支持所选编码的现代浏览器。网关不转码，也不缓存初始化片段。中途加入或中断后通常需要先重新观看，再重启推流端。网页播放器只支持上述两种约定格式，不直接播放命令行示例中的 MPEG-TS 或自适应频道。

## 显式启用 HTTPS 访问

先完成[身份配对](LAN.md)。为网关准备独立客户端目录和访问令牌，并准备浏览器信任、与网关访问域名匹配的 HTTPS 证书链与私钥。以下地址均为示例，部署前替换为实际地址。全局参数必须放在 `gateway` 之前，网关参数放在它之后。

```sh
./ternseal -public -dir .client -addr live.example.org:7444 gateway -listen 192.168.1.20:8443 -token-file gateway.token -tls-cert fullchain.pem -tls-key gateway.key
```

- `-addr` 指定 TernSeal 实时服务的 UDP 入口。`-listen` 指定浏览器访问的 TCP 入口，只接受具体的 IPv4 或带方括号的 IPv6 地址。网关拒绝通配监听。端口填 0 可自动分配，实际入口打印在标准输出。
- 默认只在本机回环地址监听。非回环监听要求显式传入 `-public`、已配对的客户端身份和两份 HTTPS 文件。HTTPS 入口使用 TLS 1.3，更换网页 HTTPS 证书后重启网关。请勿将回环 HTTP 直接转发到外部网络。
- 网页静态文件公开，所有数据接口都检查令牌。带其他来源标记的浏览器请求会被拒绝，不提供跨域授权。网页不依赖第三方脚本或在线资源。
- 单网关最多 64 条 TCP 连接，同时处理最多 24 个已授权数据请求。每个来源地址同时最多 6 个数据请求，每分钟窗口最多 120 次数据请求，未通过认证的尝试也计数。IPv6 按 /64 合并来源。网关以直接连接地址为准，不解析转发头。反向代理后的客户端可能共享同一份限额。每个请求都使用独立的后端连接。启用[公网模式](PUBLIC.md)时，后端每张证书最多 12 个连接，可能先达到该限制。
- 这些上限用于控制单进程资源。正式部署还需按实际情况配置入口防护、访问控制和日志脱敏，尤其不能记录 `Authorization`。使用代理转发时关闭事件流与直播的响应缓冲。

## 数据接口

请求必须携带 `Authorization: Bearer <token>`，不接受 URL 查询参数。名称规则与实时模式相同。

| 方法和路径 | 请求与响应 |
|---|---|
| `POST /api/publish/{topic}` | `text/plain` UTF-8 正文，1 至 65,536 字节。成功返回含 `cursor` 的 JSON 对象 |
| `GET /api/events/{topic}` | 可用 `Last-Event-ID` 传入已处理的 48 位十六进制游标。响应为 `text/event-stream`，每条的 `id` 是游标，`data` 为含 `cursor` 和 `text` 或 `base64` 的 JSON |
| `GET /api/watch/{channel}` | 响应为 `application/octet-stream`，从观看开始按原顺序转发实时字节。没有历史、范围读取或自动断点续传 |

网关将 SSE 事件写入 HTTP 连接并刷新后，向实时服务发出确认。这无法保证浏览器已经处理完消息。业务程序需自行保存处理进度。订阅空闲时约每 12 秒发送一条注释心跳。流开始后出现问题时可能收到 `stopped` 事件，内容为 `history_gap`、`denied` 或 `interrupted`，也可能直接断开。

HTTP 状态码中，400 表示参数错误，401 表示缺少有效令牌，403 表示来源或身份不允许，409 表示历史缺口，413 表示正文过大，415 表示格式错误，429 表示达到限额，502 表示后端不可用或结果未知。
