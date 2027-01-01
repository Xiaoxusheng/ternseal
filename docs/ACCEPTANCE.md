# TernSeal 1.0 阶段验收记录

截至 2027-01-01，可以在受控环境继续试用。协议仍使用 `tern/1-d01`。已有证据覆盖隔离业务接入和[24 小时只读旁路试验](TRIAL.md#业务旁路试验)，生产写流量尚未切换。本文区分业务验证、独立实现互通和安全评审。

## 已有项目的任务登记

在现有 Go 项目的临时测试进程中，HTTP 入口沿用会话、角色和 CSRF 检查，内部经真实回环 QUIC 和双向 TLS 转发。使用 Go overlay 让原任务写入 SQL 接受事务对象，复用原输入校验和详情读取处理器。新建测试适配器只允许登记禁用任务。HTTP 端通过 `httptest` 发请求，使用预建测试会话，未运行原任务调度器和执行器。

客户端用业务键和主体绑定原始请求。服务端将任务行和回执写入同一 SQLite 事务。两种构建分别使用原驱动 `modernc.org/sqlite`（SQLite 3.53.3）与低内存备选驱动 `ncruces/go-sqlite3`（SQLite 3.51.2），临时库均为 `synchronous=FULL`。两个构建都通过下列用例。原业务配置没有改变。

| 场景 | 实测结果 |
|---|---|
| 无会话、只读角色、缺少 CSRF | 依次返回 HTTP 401、403、403，转发 0 次 |
| 已提交，客户端尚未收到响应时取消连接上下文 | HTTP 503，日志重开后为 `PENDING`，库中已有 1 条任务与 1 份回执 |
| 使用原业务键重试两次 | 均返回 200。连同首次请求共 1 次 `CALL`、2 次 `CHECK`。原详情接口读到正确的禁用任务 |
| 同一业务键修改参数 | HTTP 409，原任务不变 |
| SQLite 触发器拒绝回执写入 | HTTP 503，两行一起回滚。解除故障后用原键重试，只新增 1 条任务 |
| 非法参数、封存后迟到、撤权后查询 | 分别得到 HTTP 400、`SEALED`、`DENIED`。最终 2 条禁用任务、4 份回执、0 次执行 |
| `CALL` 和 `SEAL` 提交时到期、回拨、时间水位写失败 | 六项测试通过。确认撤销且水位落盘才返回 `EXPIRED`，回拨或写失败返回 `UNAVAILABLE` |

### 两个主体的业务隔离

在独立的临时副本中，把两个合成会话分别绑定到独立测试证书。上述两个 SQLite 驱动均再次通过。相同业务键与内容在两个主体下各登记一条任务。重开同一份客户端日志后，两个主体分别查到原结果，修改参数得到 HTTP 409。分别撤权后返回 HTTP 403，恢复授权后返回 200。

再对完全相同的 Op 做隔离验证。第二个主体首次查询得到 `UNSEEN`，发起 `CALL` 后得到自己的任务。撤权后原连接上的 `CALL`、`CHECK`、`SEAL` 全部返回 `DENIED`，另一主体仍能查原结果。恢复授权后三种请求均回放原 `RESULT`。连同基线用例，每次完整试验最终有 5 条禁用任务、7 份回执、0 次执行。

### 单账户灰度与撤回演练

2027-01-01，在独立临时库中把一个合成账户的任务登记请求交给 TernSeal，其余测试账户仍走原有入口。使用原 HTTP 鉴权、CSRF、输入校验、任务 SQL 和详情处理器。分别使用 SQLite 3.53.3 和 3.51.2，均为 `synchronous=FULL`，后者还开启了 Go 竞态检查。调度器和执行器未启动。

| 步骤 | 两次演练各自的结果 |
|---|---|
| 未登录、只读、缺少 CSRF、错误业务键 | HTTP 401、403、403、409，向试点服务转发 0 次 |
| 提交后取消响应，重开客户端日志并以原键重试两次 | 首次 503，两次恢复均为 200。完整任务响应与持久记录和原详情接口一致 |
| 改参数或换键，再关闭试点入口 | 两种改动均返回 409。入口关闭后原键返回 503，没有转去原入口再次登记 |
| 对账及撤回 | 1 次 CALL、3 次 CHECK，登记 1 条禁用任务，执行 0 次。首次撤回 1 条，再次撤回 0 条，两条非试点对照任务未变。回执保留至试验库销毁 |

业务源码与适配器独立保存。生产入口会默认启用新任务。此次仅验证隔离库中的分流与撤回，未接入真实账户或生产写入。上线前仍需限定账户、写入和撤回权限，确保禁用状态无法被调度或意外启用，核对迁移、审计和回执回收。任务执行端还需独立去重和对账。

## 两套实现与故障证据

- [Python 测试端和 Go CLI](../interop/README.md)使用独立的编解码和存储逻辑，双向调用全部六个方法。两套实现核对 32 个向量，重复并发登记只产生一条任务。Python 服务限单身份，依赖 aioquic 内部测试接口。
- [跨机和存储试验](TRIAL.md)覆盖 Go 端点间跨机重连、虚拟机提交前后强制关机、临时盘满和两次同步失败。用[库外可信记录](RECOVERY.md)验证一致快照，确认恢复后旧回执、最新版本、封存状态、计数器和时间水位仍在。
- 2026-12-31 补测了[公网 IPv6 直连](TRIAL.md#公网-ipv6-直连)，服务重启后可查回原有任务，重复登记未产生第二个任务。[两组回环长测](TRIAL.md#连续运行验证)均验证首笔回执到期后服务端返回 `EXPIRED`，客户端仍可离线查到原结果。
- [单写入端接管](RECOVERY.md#小库同步镜像与人工接管)与[跨主机演练](TRIAL.md#跨主机接管)补充了 A07、A11、A16。另有[持续混合读写与大库恢复](PERFORMANCE.md#持续混合读写)。仍需独立评审和真实硬件掉电。这些结果适用于单写入端。本次新增的[三节点独立演练](CLUSTER.md#故障演练)单独验证自动换主和少数派停止读写，尚未接入实际业务写流量。

## 草案第 10 节逐项核对

2026-12-31 按[草案验收条件](Tern-1-draft-01.md)整理。仓库根目录执行 `go test -p 1 -count=1 . ./store ./wire ./benchmarks/takeover` 复测 [Go 回环验收](../draft_acceptance_test.go)、[集成测试](../integration_test.go)、[存储测试](../store/)和[报文向量](../wire/)，再按[互通说明](../interop/README.md)运行 [Python 脚本](../interop/run.py)。下表分别列出覆盖来源。Python 使用独立编码器和 SQLite，部分场景仅覆盖 Go 服务端。

| 编号 | 可复查的测试入口 | 已验证的行为及边界 |
|---|---|---|
| A01 | `TestDraftV03AndOverload/A01`、`python_draft` | 两端分别将 V03 逐字节写入流，暂缓 FIN，查询均为 `UNSEEN`。Go 另查 PUT 处理次数为零且资源不存在。发送 FIN 后仅写入一次。逐字节写入不指定 UDP 分包方式 |
| A02 | `TestDraftV03AndOverload/A02`、`duplicate_calls` | Go 测试占满处理槽，确认 `BUSY` 后查不到回执。释放后两条连接并发发送相同 CALL 共 100 次，最终回执均指向任务 1，无任务 2 |
| A03 | `TestDraftA03LostPut` | 提交后截住响应并断开客户端。重连更新资源，再重发原 PUT，返回原版本，当前值与新版本不变 |
| A04 | `python_client` | 保留 Op 分别改路径、正文或仅增加 JSON 尾部空格，均返回 `CONFLICT`，没有第二条任务 |
| A05 | `duplicate_calls`、`python_client`、`TestSeal` | 先查空，CALL 先提交则 SEAL 取得原结果，SEAL 先提交则迟到 CALL 得到 `SEALED`。存储层另测 PUT 与 SEAL 竞争 |
| A06 | `TestDraftA06StaleBeforePolicy`、`python_draft`、`python_client` | 对受保护路径写入且版本不匹配，优先返回 `STALE`。创建匹配版本后，两端均拒绝新 Op，旧 Op 重发与查询仍为 `STALE` |
| A07 | `TestProcessExit`、`TestMirrorTakeover`、`TestAliasTakeover` | 在提交前、本地暂存后、镜像确认后强退。接管只读取权威镜像，任务和回执同时缺失或同时存在。跨机另测提交前和确认后 |
| A08 | `TestAdmissionAndRetention`、`admission_windows` | 两端分别注入时间，核对提前 30 秒、首次受理 5 分钟、保留 24 小时的边界和边界前 1 ms。Go 另查清理及重启后的旧号拒绝 |
| A09 | `TestWindowCheckedAfterWaitingForWriter`、`TestExpiryAtCommit`、`TestGroupCommitWindow`、`clock_boundaries` | 等待写锁跨期后不能首次执行，提交前到期须撤销，覆盖 Go 合批写入及 Python 事务提交检查 |
| A10 | `TestAuthorizationAndScopes`、`TestReauthorizeAfterLock` | 撤权后重发、查询和封存均返回 `DENIED`。另查租户和主体隔离、等待写锁后的重新鉴权 |
| A11 | `TestMirrorRejectsStaleOrIncomplete`、`TestMirrorPublishFailure`、`TestMirrorPublishedClockAcrossReopen`、`TestRestoreSnapshot` | 新旧历史不符或备份损坏时拒绝启动。在线发布失败或时间回拨时返回 `UNAVAILABLE`。依赖独占且不可回滚的镜像卷 |
| A12 | `TestLargeBodyConditionalAndReplay`、`TestStreamBoundaries`、`python_client` | 初始流窗口 64 KiB，完整上传并读回 1 MiB。只发送超限头，未发送正文或 FIN 时已收到完整 `TOO_LARGE` 和响应 FIN |
| A13 | `python_client`、`TestVersionsAndRefusals` | 使用同一版本并发条件 PUT，只有一笔成功。删除再建使用新版本，旧版本写入被拒 |
| A14 | `TestRejectInvalidHandshake`、`TestDraftA14WrongClientCA`、`TestDraftA14RejectEarlyData` | 错误 SNI、ALPN，缺少证书或同名证书由其他 CA 签发均被拒绝。测试监听器签发临时票据，确认实际发出带流数据的 0-RTT 并被 Go 服务拒绝，未登记任务 |
| A15 | `TestStreamBoundaries`、`python_client` | 同一连接并发发送非法路径和正常读取请求。前者返回 `MALFORMED`，后者仍取得完整内容 |
| A16 | `TestAliasTakeover`、`TestJournalIsolation` | 不同 SNI 和端口共用同一写入域，并发提交同一 CALL。接管后原回执逐字节一致，原号重放仍无任务 2。另验证日志误用时不跨信任域发包 |

## 内部安全复核

本次复核结合 Go 源码审阅、自动化测试和模块级扫描。尚未取得外部独立安全评审意见。

| 范围 | 检查结果与限制 |
|---|---|
| [传输](../transport.go)和[局域网配对](../internal/lanpki/lanpki.go) | Go 端限制 TLS 1.3、SNI、ALPN 和双向证书，禁用 0-RTT 与会话恢复。局域网配对固定对端证书。公网提供[手动换证与撤销流程](PUBLIC.md#授权换证和撤销)，证书续期和分发仍由部署方负责 |
| [访问控制](../store/store.go)和[提交](../store/group.go) | 未配置授权则拒绝，进入事务后重新鉴权。CLI 仅为配对身份提供演示租户，不能直接承接多租户授权 |
| [报文](../wire/codec.go)和资源 | 元数据限 4 KiB，正文限 1 MiB，完整请求须等正常 FIN。Go 端限 64 条已接纳连接、每连接 32 条双向流和 128 个活跃处理器。可配置主体回执配额和恢复余量，仍须另配文件系统硬配额 |
| [客户端日志](../journal.go)和[服务端备份](../store/snapshot.go) | 文件含明文业务数据。须限制权限并保护备份与日志。数据库和外部记录一起被回滚时无法自行判别历史缺口 |

复核发现 Python 对已知报文码方向错误的判定顺序有偏差，另发现两套 SQLite 测试适配器在事务跨期时需要保留已观察到的时间。已修正报文判定，用保存点回滚业务，增加到期、回拨和水位写失败测试，并复核修正。水位写入失败后，进程内保护不能跨重启延续，恢复前要再确认时钟和历史。

## Go 依赖复核

在根模块和 `benchmarks/compare` 分别运行以下命令。

```sh
go version
go mod verify
go vet ./...
go test -count=1 -shuffle=on ./...
go test -race -p 1 -count=1 ./...
govulncheck -scan module ./...
```

本次使用 `govulncheck v1.9.0`，扫描时数据库更新时间为 2026-12-16 21:59 UTC。Go 1.27.2 的模块扫描报告 8 条标准库公告，未判定各调用路径的可达性。两个模块的建议工具链均更新为 Go 1.27.5，最低版本保持 1.27.2。用 1.27.5 重扫，两个模块均未报告已知问题。参见 [Go 发布记录](https://go.dev/doc/devel/release#go1.27.0)。

建议用 `go version` 确认实际工具链。上述检查不涵盖 Python 依赖、操作系统或外部服务。外部评审仍需覆盖身份隔离、授权撤销、资源耗尽、灾难恢复及多节点历史一致性。

## 兼容与回退

2026-12-31 核对 [IANA 的 ALPN 登记表](https://www.iana.org/assignments/tls-extensiontype-values/tls-extensiontype-values.xhtml#alpn-protocol-ids)，未查到 `tern/1-d01` 和 `tern-live/1-d01` 的登记项。两者仅用于双方事先约定的试验，未申请公共分配。登记流程需要专家评审，不能据此假定标识已保留或不存在私下使用。稳定发布前须重新核对登记表，提供公开规范、准确的字节标识、用途与兼容边界并完成登记。

1. 草案的固定头、方法、返回码、字段语义、摘要和时间窗保持不变。需要改变这些语义时使用新的协商标识，保留旧入口直到未决请求完成对账。禁止在握手失败时把同一写入转换为其他协议重新发起。
2. 灰度按主体固定入口。先验证历史回执、业务计数和撤权，再扩大流量。出现重复登记、回执冲突或历史不完整时停止新写，保留两端原始日志和独立备份。切回原系统前逐条核对未决操作，防止两套入口同时写。
3. 已启用镜像的库不得交给不识别镜像标记的旧程序。文件配额、回收标记和主体限额也不能依靠旧版本执行。回退需要能读取现有状态且保留安全检查的程序，若只剩旧备份，须先确认后续所有提交的去向。
