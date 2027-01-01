# 公网模式试用指南

公网模式适用于两端都能安装 TernSeal、能独立核对证书指纹的小规模部署。默认命令仍限制在回环或私网。只有显式加 `-public` 的配对端才启用公网地址和域名。浏览器通过[网关](GATEWAY.md)接入。

## 先验证连接

下面的地址均用于文档。将它们换成服务端实际拥有的单播 IP、客户端可解析的域名及服务端实际看到的客户端来源网段。网络需允许双方在选定端口收发 UDP。只在一个专用的私有目录内初始化身份。不要把目录、私钥、令牌或数据库发给对端。

1. 按[配对指南第 2 和第 3 步](LAN.md)分别执行 `init-server`、`init-client`，通过可信渠道核对两端指纹，只交换两张公开证书并执行 `pair`。已配对的目录可以继续使用。
2. 在服务器执行第一条命令。在客户端执行第二条。命令行全局选项均在子命令之前。Windows 请将 `./ternseal` 换成 `.\ternseal.exe`。

```sh
# Server
./ternseal -public -addr 203.0.113.20:7444 -allow-cidr 198.51.100.10/32 serve-live

# Client
./ternseal -public -addr edge.example.org:7444 -reconnect -checkpoint desk subscribe notices
```

3. 客户端出现 `READY` 后，在同一个客户端目录的另一个终端发布一条消息。核对发送端与订阅端的游标一致。

```sh
./ternseal -public -addr edge.example.org:7444 publish notices hello
```

有多张网卡时，可以加 `-bind-ip 198.51.100.10` 选择客户端本机已有的 UDP 源地址。未指定时由操作系统选路。固定地址在切网后可能失效，移动客户端通常应省略该参数。指定的来源网段也须允许新的出口。IPv6 示例使用方括号包围监听地址，网段参数不加方括号。

```sh
# Server
./ternseal -public -addr '[2001:db8::20]:7444' -allow-cidr 2001:db8:1::/64 serve-live

# Client
./ternseal -public -addr '[2001:db8::20]:7444' -reconnect chat room
```

- 同一进程监听一个具体地址。拒绝通配地址、组播、带区域标识的地址及 IPv4 映射地址。客户端可使用 ASCII 域名。每次拨号重新解析，交替尝试两种地址族的最多四个目标。只在握手完成后通过一个连接提交请求。域名仅用于寻址，TLS 仍使用配对身份固定的服务名和证书指纹。
- 在 NAT 后面部署时，监听本机实际拥有的地址。程序不会创建路由、自动打洞或修改防火墙。仅 TCP 可达不能证明 UDP 能通。先用本机回环地址和配对身份验证，再检查两端 UDP 路由、监听地址、端口、源网段和网络策略。
- 省略 `-allow-cidr` 时允许任意可通过来源验证的地址尝试握手，仍强制双向证书验证。该选项只检查 QUIC 建连时的来源，不能替代网络边界策略。没有实施公网抗流量攻击的可用性保证。

## 验证公网 IPv6 直连

先确认两个地址分别属于服务端和客户端。下面只允许一台客户端，客户端用 `-bind-ip` 固定同一个来源。将所有示例地址换为实际值。服务端的监听地址、主机防火墙、上游网络策略和客户端目标必须使用同一 UDP 端口。可先用 `ss -uln` 检查端口是否空闲。

Linux 服务端使用 firewalld 时，先运行 `firewall-cmd --get-active-zones` 核实入站网卡对应的区域。以下示例适用于已获准临时放行的专用测试端口。以普通用户在服务端配对目录运行，只有管理防火墙时使用 `sudo`。已有同一条规则时示例会退出，请直接使用已有权限启动服务。不要与其他管理员同时修改这条规则。

```sh
(
  set -eu
  zone=public
  rule='rule family="ipv6" source address="2001:db8:1::10/128" destination address="2001:db8::20/128" port port="7444" protocol="udp" accept'
  fw() { sudo firewall-cmd --zone="$zone" "$@"; }
  if fw --query-rich-rule="$rule"; then
    echo "Rule already exists, leaving it unchanged." >&2
    exit 1
  else
    [ "$?" -eq 1 ] || exit 1
  fi
  fw --add-rich-rule="$rule" --timeout=210
  trap 'fw --remove-rich-rule="$rule"' EXIT
  ./ternseal -public -addr '[2001:db8::20]:7444' -allow-cidr 2001:db8:1::10/128 serve-live
)
```

在客户端配对目录先执行订阅命令，出现 `READY` 后在另一个终端发布。确认接收的正文和游标与发布结果匹配。

```sh
./ternseal -public -addr '[2001:db8::20]:7444' -bind-ip 2001:db8:1::10 -reconnect subscribe notices
./ternseal -public -addr '[2001:db8::20]:7444' -bind-ip 2001:db8:1::10 publish notices hello
```

测试结束后按 Ctrl+C 停止服务。上面的脚本在退出时请求删除本次添加的规则。[firewalld 的超时选项](https://firewalld.org/documentation/man-pages/firewall-cmd.html)让这条运行时规则在 210 秒后自动失效。超时仅影响防火墙规则，服务进程仍需停止。用 `firewall-cmd --zone=public --list-rich-rules` 和 `ss -uln` 复核规则和监听器，区域名称应与实际配置一致。

如果客户端超时，先核对所选源地址和入站网卡。观察同一端口的入站计数和返回流量，再检查 `-allow-cidr`、双向证书与两端服务模式。只验证 SSH 登录或另一个随机 UDP 端口无法确认此端口可用。参见[真实链路测试记录](TRIAL.md#公网-ipv6-直连)。

## 24 小时公网读写与重连验证

使用两台时钟准确、不会休眠的主机和专用配对目录。先停止短测服务，确认专用 UDP 端口空闲。上面的 210 秒放行只适合短测。长测需要获准覆盖整个测试时段的单来源网络规则，并在结束后撤销。请将下列示例地址替换为两台主机实际拥有的、同一地址族的公网单播 IP。服务端只允许该客户端，选用普通请求模式，在测试结束后关闭。

```sh
./ternseal -dir "$SERVER_STATE" -public -addr '[2001:db8::20]:7444' \
  -allow-cidr 2001:db8:1::10/128 -max-db-mib 128 serve
```

将 `SERVER_STATE` 和 `CLIENT_STATE` 分别设为对应主机的配对目录。客户端在源码仓库根目录使用 Python 3.8 或更高版本运行[长测脚本](../benchmarks/public_soak.py)。将 `REPORT` 设为仓库外私有目录下尚不存在的 JSONL 文件。请为每次运行使用新报告。

```sh
python3 benchmarks/public_soak.py --bin ./ternseal --dir "$CLIENT_STATE" \
  --addr '[2001:db8::20]:7444' --bind-ip 2001:db8:1::10 \
  --seconds 86400 --interval 60 --report "$REPORT"

python3 benchmarks/public_soak.py --verify "$REPORT"
```

每轮由三个独立进程分别写入 1 KiB 合成文本、重连核对现值与版本、再次重连核对上一轮完整回执。首轮查当轮回执。单进程超时为 25 秒。普通请求的 Go 客户端仅在 QUIC 建连超时且调用方仍有时间时再拨一次，复用相同身份和本地源地址约束。多地址错误中含证书失败或其他非超时错误时不重拨。脚本不重发写入。每轮报告同步落盘，保留计数、阶段、耗时、客户端库大小和时间。失败行另有 `error_kind`、`stage_ms` 和 `exit_code`，进程未启动或被限时终止时退出码为空。报告不保存地址、原始错误、票号或正文。

校验时在内存中检查全程的票号、版本唯一性以及非零版本。报告只记录操作结果，不提供握手次数或单包丢失率。测试进程中断后，请选择新报告从头计时，保留原报告供排查。累计 5 次错误、错过整个采样间隔、客户端库达到 128 MiB 或客户端状态盘及报告盘任一可用空间不足 256 MiB 时中止。另行监控服务端的磁盘空间。

短测可改成 `--seconds 4 --interval 2`。本机试跑须使用两份独立配对身份、两端回环地址和客户端脚本的 `--loopback`，报告标记为回环。验收上面的公网长测时要求 `--verify` 退出码为 0、`mode` 为 `public6` 或 `public4`、`planned_s=86400`、`interval_s=60`、`elapsed_ms >= 86400000`，首尾共 1,441 轮，写入、读回、查询均为 1,441 次且零错误。中断报告不可拼接。另核对两端路由与实际入站流量，脚本只能校验报告内部一致性。此项覆盖低频重连读写，持续高负载和回执到期另行验证。

## 选择服务

| 模式 | 服务端 | 客户端 |
|---|---|---|
| 可靠请求 | `serve` | `read`、`put`、`invoke`、`check`、`resume` 等 |
| [大文件](FILES.md) | `serve-files` | `upload`、`download` |
| [实时通信](LIVE.md) | `serve-live` | `chat`、`subscribe`、`publish`、`stream`、`watch` |
| [双档直播](ADAPTIVE.md) | `serve-live` | `stream-adaptive`、`watch-adaptive` |
| [浏览器访问](GATEWAY.md) | `serve-live` | 已配对的网关转发 HTTP(S) 消息、事件和媒体 |

在表中相应的两端命令前加 `-public -addr 地址:端口`。普通请求和文件模式独占同一目录内的 `server.db`，要同时运行两者请使用独立身份目录。实时模式使用 `live.db`，可以和其中一个模式共用身份，在不同端口运行。启用公网模式前请核对已有成员可读取的全部数据，必要时单独建组。

[自动重连](RECONNECT.md)按游标补读消息。普通观看端重新加入当前直播，无法找回离线片段。自适应视频需 FFmpeg 生成两档无声视频。网页播放使用单独的 fMP4 或 WebM 字节流，无法直接播放双档命令的分段数据。请求、发布和播放的确认含义不同。写入结果未知时应查回执或核对业务记录，避免自动重复执行。

## 授权、换证和撤销

管理命令在持有身份目录的主机上运行，无需 `-public`。限制该目录的操作系统访问权限。串行执行管理命令。不要并发手改文件。

- 按[配对指南](LAN.md)运行 `pair-client read-only CERT FP` 或 `pair-client read-write CERT FP` 添加成员。更改角色先执行 `unpair-client FP`，再以新角色重新配对。额外成员最多 15 个。只读权限适用于整个配对组，包含所有主题的历史和所有频道的观看权限。没有逐用户的主题隔离。
- `clients` 显示当前配置。公网监听器按需每秒重读一次配置，已有连接约每秒复核一次。更新不是瞬时操作，已提交的写入不撤销。配置损坏会拒绝访问。普通监听器需要重启。过期或损坏的额外配对可能阻止加载，请及时移除。
- `revoke-client FP` 将主客户端或额外客户端的完整指纹持久列入拒绝名单。若只是临时移除额外配对，用 `unpair-client FP`。该命令不会清除拒绝名单。主客户端被撤销后，须由本地管理员核验新身份并替换主配对。

### 轮换主客户端或服务器证书

1. 在要换证的一端运行 `new-cert`，生成新的独立密钥对。记录输出的公开证书路径与新指纹。用 `fingerprint` 核对当前激活的旧指纹。
2. 仅将新公开证书复制到对端，独立核对指纹。对端执行 `replace-peer OLD_FP NEW_CERT NEW_FP`。更换服务器证书时，所有需要继续访问的客户端都要更新信任。
3. 在生成证书的一端执行 `activate-cert NEW_FP`，用 `fingerprint` 确认。用新连接重新验证读写和订阅。切换期间可能短暂无法新建连接。原有连接不会重新握手，紧急撤权需明确撤销旧客户端身份或停止监听器。
4. 额外成员换证时，用新证书执行 `pair-client`，激活后撤销并移除旧配对。保留原始的公开证书文件用于识别存储域。切勿将主客户端的配对主体移交给不同用户。新旧私钥均须妥善管理，程序不会自动清理旧密钥。

普通写入日志及订阅检查点绑定原身份和地址。换证前先处理未决回执，保存最后确认的消息游标。切换后核对历史再显式选取订阅起点。程序拒绝用新身份自动恢复旧记录。证书签发、续期和分发均由操作方负责。

## 当前公网限制

| 范围 | 单个监听器的限制 |
|---|---|
| 来源验证 | 对未验证地址启用 QUIC Retry。经验证的新连接全局每秒 64 次，单个 IPv4 或 IPv6 /64 每秒 8 次 |
| 并发 | 共 64 个已接纳会话、128 个活跃处理器，每张客户端证书最多 12 个连接 |
| 流与载荷 | 每证书每秒 240 条新流，普通请求字段与正文、读取结果、实时消息和媒体数据合计每秒 8 MiB。速率桶允许两秒突发量 |
| 持久存储 | 每个数据库默认 1 GiB 页分配高水位，可用 `-max-db-mib N` 调整。达到时新操作或发布返回容量错误，已有记录可读 |

高水位在事务中检查，批量提交、页分配和数据库内部维护可能使实际文件超过阈值。空闲页不会自动缩小文件。须另行监控磁盘并预留空间。流量额度按应用载荷统计，不覆盖 UDP 包头、重传、握手和所有非法输入。客户端、浏览器网关、不同进程及多台主机之间不共享配额。

## 回执配额和恢复余量

在已完成配对的普通请求服务上，可把下列参数加到 `serve` 前。示例指定数据库水位为 256 MiB，其中最后 16 MiB 预留给恢复。实际值应根据 24 小时写入量、回执大小、并发数和磁盘容量确定。

```sh
ternseal -dir STATE -public -addr "[2001:db8::1]:7443" -allow-cidr "2001:db8::2/128" -max-db-mib 256 -recovery-mib 16 -max-receipts 50000 -max-seals 5000 serve
```

- `-max-receipts` 限制每个租户内每个主体可持有的普通终态数，包括确定性业务错误。`-max-seals` 单独限制新建的封存回执。非公网的普通请求服务也能用这两项。均默认 0，表示不限条数。
- `-recovery-mib` 仅用于公网普通请求服务，默认 0。设置时须小于生效的数据库水位。[同步镜像](RECOVERY.md#小库同步镜像与人工接管)的水位最高 16 MiB。普通新写到达预留区时返回 `BUSY`，仍允许在总水位和封存配额内创建封存。已经提交的操作可查回执或重放。
- 触发配额不会写入 `BUSY` 回执，也不会提前淘汰未过期记录。保留原请求和操作号，退避后先查 `CHECK`。每个带 Op 的请求最多清理 64 条过期记录，过期积压时可能暂时继续返回 `BUSY`。重启并启用条数配额时按现有记录重建计数。
- 使用组提交并启用上述任一项后，128 个等候位里有 8 个为 `CHECK` 和 `SEAL` 保留。队列和水位仅控制准入，整组事务、磁盘故障和文件系统开销仍可能影响恢复。Go 端的 `store.Options` 对应字段为 `MaxReceiptsPerPrincipal`、`MaxSealsPerPrincipal`、`RecoveryReserveBytes`，最后一项以字节计。
