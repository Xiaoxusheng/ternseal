# TernSeal 实时通信试用指南

实时模式支持聊天、消息通知和视频转发。跨互联网部署请先阅读[公网试用指南](PUBLIC.md)。服务端运行 `serve-live`，客户端用一条 QUIC 连接同时发送和接收。消息可从有限历史中补读，直播只转发正在传输的字节。要完整保存视频、校验文件和断点续传，请用[文件模式](FILES.md)。

## 1　先让两个窗口互相发消息

使用包含 `serve-live` 的程序。三个 PowerShell 窗口进入同一私有工作目录。以下仅在回环地址试用，使用单独的状态目录和 UDP 端口。所有选项写在子命令前。Linux 和 macOS 把 `.\ternseal.exe` 换成 `./ternseal`。

在窗口 A 执行以下两行。以后启动只执行第二行。

```powershell
.\ternseal.exe -dir .live-demo init
.\ternseal.exe -dir .live-demo -addr 127.0.0.1:7444 serve-live
```

窗口 B 和 C 各执行一次以下命令。

```powershell
.\ternseal.exe -dir .live-demo -addr 127.0.0.1:7444 chat room
```

等两边都显示 `READY`，在 B 输入 `hello` 并回车，在 C 输入 `hi` 并回车。每个窗口都应收到两条 JSON 消息，包括自己发出的那条。比较两边的 `cursor` 可以核对每条消息及其顺序。用 Ctrl+C 退出 B 和 C，保持 A 运行。

`chat` 在进入时跳过已有历史，保持一条流订阅新消息，每次发布再单独开流。每个非空输入行发布一条消息，也会保存在历史库中。主题和视频频道名区分大小写，长度 1 至 96 字节，只允许 ASCII 字母、数字、点、下划线和连字符，排除单独的 `.` 和 `..`。

## 2　断线后从上一条消息继续

窗口 B 先开始订阅。首次使用这个主题时，看到 `READY` 后会等待新消息。

```powershell
.\ternseal.exe -dir .live-demo -addr 127.0.0.1:7444 subscribe notices
```

窗口 C 发布一条消息并保留发布结果。核对 B 收到的 `cursor` 与 C 的输出相同。

```powershell
$first = .\ternseal.exe -dir .live-demo -addr 127.0.0.1:7444 publish notices first | ConvertFrom-Json
$first.cursor
```

在 B 按 Ctrl+C 断开订阅。回到 C，发布第二条消息，再用第一条的游标订阅。也可以在最后一步前用原目录重启 A。

```powershell
.\ternseal.exe -dir .live-demo -addr 127.0.0.1:7444 publish notices second
.\ternseal.exe -dir .live-demo -addr 127.0.0.1:7444 subscribe notices $first.cursor
```

应收到 `second`，然后继续等待。不给游标时，`subscribe` 从仍保留的第一条消息开始。给出游标时，只接收它之后的消息。默认不会替你保存进度或自动重连。需要时可启用[自动重连与本地检查点](RECONNECT.md)。按 Ctrl+C 停止订阅。

- `publish TOPIC TEXT` 成功时输出含 `cursor` 的 JSON。每条消息 1 字节至 64 KiB。只有同一主题内的消息按序排列。
- `subscribe` 和 `chat` 将每条消息写成一行 JSON，包含 `cursor` 和 UTF-8 的 `text`，非 UTF-8 数据改用 `base64`。写入标准输出后客户端才确认。下游程序是否处理成功仍需自行记录。
- **恢复时使用最后一条已处理消息的游标。** 每个订阅最多有一条待确认消息。服务端不持久保存消费位置，不会为慢订阅者延长历史窗口。游标超出窗口、来自其他主题或其他新建库时会返回 `ErrGap`。先向业务系统核对状态，再决定起点。去掉游标重新订阅可能跳过已过期的消息。
- `publish` 只确认消息已提交到实时历史库。响应丢失后重发可能产生新消息。需要去重时请在消息中携带业务标识。普通 `PUT` 或 `CALL` 不会自动触发消息，消息发布与普通服务的回执之间没有跨库事务。

## 3　推流和观看

以下用 FFmpeg 生成一段 20 秒无声测试图，边生成边传输。需安装带 `libx264` 的 `ffmpeg` 和带显示功能的 `ffplay`。在 Linux 或 macOS 的终端运行。Windows 请在 **cmd.exe** 中运行这两条二进制管道，把 `./ternseal` 换成 `.\ternseal.exe`。避免通过会转换文本编码的管道传递视频字节。

先启动观看端，等它在标准错误显示 `READY`。标准输出只有原始视频字节，直接接入播放器。

```sh
./ternseal -dir .live-demo -addr 127.0.0.1:7444 watch camera | ffplay -autoexit -f mpegts -i -
```

再在另一个窗口启动推流端。可先开多个观看端，同一频道同时只允许一个推流端。

```sh
ffmpeg -hide_banner -loglevel error -re -f lavfi -i testsrc2=size=640x360:rate=25 -t 20 -an -c:v libx264 -preset veryfast -tune zerolatency -g 25 -f mpegts - | ./ternseal -dir .live-demo -addr 127.0.0.1:7444 stream camera
```

观看端应在推流结束前显示画面。要播放已有视频，可将 `-f lavfi -i testsrc2=size=640x360:rate=25 -t 20` 替换为 `-i clip.mp4`。保留 `-re` 按播放速度发送。推流端从标准输入读到正常文件末尾就结束本场直播，下一场需重新执行 `watch`。

- TernSeal 只转发有序字节，编解码、封装、设备采集和播放由外部工具完成。推流程序本身是否成功还需检查其退出状态。上游异常退出也可能使管道读到正常文件末尾。
- 观看者从加入后的下一块开始。中途加入可能需要等待解码参数和关键帧。频道没有录像、回放或续传。只在服务端内存中为已加入的观看者暂存最近 16 块，每块最多 32 KiB，与视频帧边界无关。落后超过缓冲容量的观看者会被断开，其他人继续观看。
- 传输使用可靠的 QUIC 流。丢包重传、编码和播放缓冲都会增加延迟。需要自动选择码率时可使用[双档直播命令](ADAPTIVE.md)。当前没有实时通话控制或固定的延迟保证。

## 4　在不同机器上试用

先按[局域网配对指南](LAN.md)配置独立的服务端和客户端身份。只交换公开证书，并核对指纹。以下使用默认的 `.tern` 目录，请把所有地址换成服务端实际私网 IP 和选定的 UDP 端口。

```sh
# Server
./ternseal -addr 192.168.1.20:7444 serve-live
# Client A
./ternseal -addr 192.168.1.20:7444 subscribe notices
# Client B
./ternseal -addr 192.168.1.20:7444 publish notices hello
```

同一目录复用配对名单。主客户端和 `read-write` 成员可发布、订阅、推流、观看。`read-only` 成员只可订阅和观看。**组内所有成员均可读任意已知主题的历史并观看任意已知频道。** 主题名和频道名不提供访问控制。不同信任组请使用独立目录、身份和端口。变更配对后重启所有使用该名单的服务。

客户端与服务端分别通过双向 TLS 认证对方。服务端可以读取内容，消息中不附带经过认证的发布者身份。不要把密钥、凭据等敏感内容放进命令行。消息历史在服务端单独的 `live.db` 中以明文保存，须限制目录访问。命令行服务绑定服务端证书身份，换证或恢复旧快照时须先核对历史及游标。旧快照可能复用相同的序号，不能仅凭游标判断历史是否完整。

## Go 接入

导入 `github.com/Xiaoxusheng/ternseal/live`。客户端通过 `live.Dial(ctx, addr, cfg)` 建立连接，`cfg` 需提供服务 DNS 名、可信根和一份静态客户端证书及其私钥。复用同一客户端 `c` 时，可在其他 goroutine 调用 `c.Publish(ctx, topic, payload)`。下例中 `commit` 由应用实现，用于处理消息并保存游标。

```go
func consume(ctx context.Context, c *live.Client, after live.Cursor, commit func(live.Event) error) error {
    sub, err := c.Subscribe(ctx, "notices", after, false)
    if err != nil {
        return err
    }
    defer sub.Close()
    for {
        ev, err := sub.Next()
        if err != nil {
            return err
        }
        if err := commit(ev); err != nil {
            return err
        }
        if err := sub.Ack(); err != nil {
            return err
        }
    }
}
```

首次订阅传 `live.Cursor{}`，重连时用 `live.ParseCursor` 解析已保存的 `ev.Cursor.String()`。将 `Subscribe` 最后一个参数改为 `true` 并传零游标可只看之后的新消息。由一个消费者依次调用 `Next`、`Ack` 和 `Position`。确认前再次调用 `Next` 会返回本地错误 `live.ErrPending`。`Position()` 返回起点或最近成功发出确认的位置。

推流调用 `c.OpenStream(ctx, channel)` 获得写端，正常结束检查 `Close()` 的结果，源读取失败时用 `Abort()` 中断。写端正常关闭仅确认中继已收到结束标志，无法判断观看者是否成功解码。观看调用 `c.Watch(ctx, channel)` 获得读端，用完关闭。`Dial` 的上下文只控制建连，各操作的上下文控制各自的流。全部操作完成后关闭客户端。

服务端调用 `live.OpenHistory(path, service, retention)` 打开历史库，然后将它和授权回调传给 `live.Listen(addr, name, cfg, history, allow)`。回调按对端证书、主题和动作检查权限，须并发安全。运行 `srv.Serve(ctx)`，取消上下文并等待返回后再关闭历史库。

## 实时协议草案

协商标识为 `tern-live/1-d01`，使用 QUIC v1 和双向 TLS 1.3，关闭会话恢复与 0-RTT。每次操作由客户端打开一条双向流。普通请求及文件服务继续使用 `tern/1-d01`。两者并行运行时请选不同 UDP 端口。浏览器通过[网关](GATEWAY.md)访问，无法直接用 HTTP 或 WebSocket 连接实时服务。

每帧依次为 1 字节类型、4 字节无符号大端载荷长度和载荷。长度不含帧头，上限 65,633 字节。流的首帧载荷为 1 字节名称长度、名称和下表规定的附加内容。游标由非全零的 16 字节主题标识和 8 字节无符号大端序号组成，对外表示为 48 个十六进制字符。第一条消息的序号为 1。

| 首帧 | 附加内容 | 正常流程 |
|---|---|---|
| `01 PUBLISH` | 消息 | 客户端发 FIN，服务端提交后发 `READY(游标)` 和 FIN |
| `02 SUBSCRIBE` | 空或 24 字节游标 | 服务端发 `READY(起始位置)`，逐条发 `EVENT` 并等待对应 `ACK` |
| `03 TAIL` | 空 | 同订阅，起始游标取当前最后一条消息的游标，空主题取序号 0 |
| `04 STREAM` | 空 | 服务端发空 `READY`，客户端发零或多块 `DATA`、`END` 和 FIN，服务端回 `END` 和 FIN |
| `05 WATCH` | 空 | 客户端发 FIN，服务端登记观看者后发空 `READY`、零或多块 `DATA`、`END` 和 FIN |

表中类型均为十六进制。FIN 是 QUIC 发送方向的正常结束。订阅起始位置是第一条待投递消息之前的游标。观看端只有收到 `END` 和正常 FIN 才视为本场直播完成。

| 后续帧 | 载荷 |
|---|---|
| `10 READY` | 空或一个游标，取决于首帧 |
| `11 EVENT` | 游标加 1 至 65,536 字节消息 |
| `12 ACK` | 与当前待确认事件完全相同的游标 |
| `13 DATA` | 1 至 32,768 字节 |
| `14 END` | 空 |
| `15 PING` | 空，服务端在订阅和观看空闲时约每 5 秒发送，无须回复 |
| `7f FAILURE` | 1 字节原因码，操作终止 |

错误原因码按十进制列出。若连接或流已中断，可能只收到传输错误。

| 码 | Go 错误 | 含义 |
|---|---|---|
| 0 | `ErrUnavailable` | 操作未完成或结果未知 |
| 1 | `ErrInvalid` | 帧、参数或调用顺序无效 |
| 2 | `ErrDenied` | 无权限或证书已过期 |
| 3 | `ErrGap` | 游标与当前主题或历史窗口不符 |
| 4 | `ErrCapacity` | 达到容量上限 |
| 5 | `ErrBusy` | 该频道已有推流端 |
| 6 | `ErrSlow` | 观看者落后超过缓冲容量 |
| 7 | `ErrInterrupted` | 直播等操作异常中断 |
| 8 | `ErrClosed` | 相关资源已关闭 |

### 当前实现限制

- 每个实时服务最多接纳 64 条连接，每连接最多 12 条并行流，全局最多 128 个活跃处理器。最多同时登记 16 个频道和 64 名观看者。等待推流的频道也占用名额。
- 每个历史库最多包含 64 个发布过消息的主题，空订阅不占用主题名额。每个主题默认保存最近 256 条。Go 服务端可设置 1 至 1,024 条，传 0 使用默认值。调小窗口重新打开库会立即裁剪历史。空闲页可复用，数据库文件不会随裁剪自动缩小。
- 每帧读取限时 30 秒，写入和等候 FIN 各限时 10 秒。订阅端应在 30 秒内确认，推流端不能长时间停止发送。连接空闲超时上限为 90 秒。超时后需由应用重新连接或建立新流。
