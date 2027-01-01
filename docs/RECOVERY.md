# 可靠调用与断线恢复

备份调度器提交一次任务后，可能还没保存任务号就退出。重启后，调度器用**同一个步骤键和原始 JSON 字节**重新调用。TernSeal 从本地日志找回第一次的操作号。

收到 `RESULT {"job":1}` 表示服务端登记了 1 号任务。读取 `/jobs/1` 可查看提交的参数。示例服务只登记任务，不执行备份。

## 在两个终端验证

先按 [README](../README.md) 构建程序。在全新的工作目录打开第一个 PowerShell 窗口，执行以下命令并保持服务运行。已有单机环境可跳过初始化。

```powershell
.\ternseal.exe init
.\ternseal.exe serve
```

第二个窗口使用同一目录。这里显式写入无 BOM 的 UTF-8 文件，避免命令行重新转义 JSON。

```powershell
[IO.File]::WriteAllText("$PWD/task.json", '{"kind":"backup","volume":"data"}', [Text.UTF8Encoding]::new($false))
$key = 'backup-42/register'
$a = .\ternseal.exe -file task.json invoke $key /jobs | ConvertFrom-Json
$b = .\ternseal.exe -file task.json invoke $key /jobs | ConvertFrom-Json
if ($a.code -ne 'RESULT' -or $b.code -ne 'RESULT' -or $a.ticket -ne $b.ticket -or $a.json.job -ne $b.json.job) {
    throw 'Unexpected replay result'
}
.\ternseal.exe read "/jobs/$($a.json.job)"
.\ternseal.exe result $a.ticket
```

两个独立客户端进程应得到相同的票号和任务号。在空库上首次任务号为 1，此时 `read /jobs/2` 仍返回 `MISSING`。改变文件内容并再次使用同一键时，命令退出码非零，不会发出新的任务请求。

## 如何选择命令

| 业务意图 | 操作 | 是否可能提交任务 |
|---|---|---|
| 首次提交，或重启后仍要完成这一步 | `invoke KEY /jobs JSON` | 会。新键首次发出原请求，已有键按原票号恢复 |
| 只查看本地历史回执 | `result TICKET` | 不会，可离线 |
| 只查询服务器 | `check TICKET` | 不会。查到 `UNSEEN` 时原请求仍可能在途 |
| 继续原来未决的任务或写入 | `resume TICKET` | 可能。先查回执，未查到才按原意重发 |
| 放弃未提交的操作 | `seal TICKET` | 先在本地停止重发，再请求封存。若已提交则返回原结果 |

`invoke` 和 `resume` 命令会先连接服务确认身份。若步骤已经结束，Go 库校验身份后直接读取本地历史回执。需要核实当前权限和服务端历史时用 `check`。原来的 `call` 仍会每次生成独立操作，不能用作重试。

## Go 工作流接入

在长期运行的进程里复用一个已连接的 `Client` 和一份 `Journal`。以下代码的 `step` 由编排器生成并持久保存。调用方要检查错误和结果码，只有 `wire.Result` 表示任务登记成功。

```go
package example

import (
    "context"

    tern "github.com/Xiaoxusheng/ternseal"
    "github.com/Xiaoxusheng/ternseal/wire"
)

func Register(ctx context.Context, c *tern.Client, j *tern.Journal, step string, input []byte) (string, wire.Message, error) {
    req, err := tern.NewWrite(wire.Call, "/jobs", 3, input, nil)
    if err != nil {
        return "", wire.Message{}, err
    }
    return j.Invoke(ctx, c, step, req)
}
```

- 用稳定的批次 ID 和步骤 ID 组成步骤键。同一批次中两次有意提交同一种任务也要用不同的键。键长 1 至 256 个 UTF-8 字节，禁止控制字符和首尾空白。步骤键不能在每次重试时重新生成，也不要在其中包含密钥。
- 步骤键只在**同一份客户端日志**内有效。首次把键的摘要、身份绑定、完整原请求和票号原子保存。在同一日志里更换地址、身份、方法、目标、格式、条件、扩展字段或正文会拒绝复用。只有新建请求里的候选 Op 可以不同。JSON 的空格、字段顺序和换行也属于正文。
- `PrepareOnce` 可单独落盘，返回票号及是否为首次绑定。调用方决定何时 `Resume`。若 `Invoke` 返回错误但票号非空，请保留该票号。若票号来不及保存，同一键仍能定位原调用。
- 本地日志保留原始请求和结果，需限制文件访问。多个进程不能同时独占打开同一个 bbolt 文件。多实例各持一份日志、删除日志、还原旧备份或换键都会破坏去重前提。历史不完整时先对账。

## 断线后的决定

1. `PENDING` 先发 `CHECK`。收到 `UNSEEN` 后再次读取本地状态，仍要继续时才按原字节发送。服务端只在首次受理窗口内接受新写入。已提交的操作可查询原始回执。
2. `STOPPING` 只发 `SEAL`。返回 `SEALED` 才能确定没有提交。若原请求先提交，则得到原回执。已开始执行的外部任务需要独立的取消机制。
3. 通信丢失时临时重连，`BUSY` 或 `UNAVAILABLE` 时退避再查。首次尝试后最多再试 4 轮，退避上限依次为 100、200、400、800 毫秒，等待时间随机。总网络预算取调用方期限与 60 秒中更短者。最后一轮前每次握手或请求轮次最多使用剩余时间的一半，且不超过 10 秒。同步磁盘提交可能晚于网络期限完成。临时连接用完即关闭，不替换调用方原连接。
4. `DENIED`、`CONFLICT` 或 `EXPIRED` 令未决票号进入 `REVIEW`，停止自动恢复。首次受理到操作号创建后 5 分钟截止。原写入过期时还可显式 `check` 或 `seal`。到创建后 24 小时回执也过期，须用业务标识对账。遇到两份不同终态时保留第一份证据，停止自动处理。请勿自动换键。
5. 提交后可能收到确定的业务拒绝，例如 `REJECTED`。这也是终态。命令行输出 JSON 时务必读取 `code`，不能只凭进程退出码判断成功。

服务端的原子边界覆盖任务计数器、任务内容和回执。接入真实的外部工具时，应另行实现下游去重、执行记录和失败对账。测试覆盖见 [客户端重放](../invoke_test.go)、[恢复状态](../resume_test.go)与[服务端事务](../store/agent_receipt_test.go)。

## 备份和恢复服务端数据库

[快照接口](../store/snapshot.go)适用于 Go 的 `store.Store`。示例中的 `s` 为已打开的存储实例。两个目标路径都必须是可信私有目录中的新文件，所在文件系统须支持硬链接。备份时一个只读事务同时复制资源、任务、回执、计数器和时间水位。大库备份可能拖慢扩容。

```go
record, err := s.Backup(snapshotPath)
if err != nil {
    return err
}
// saveRecord 是调用方提供的独立持久化函数。
return saveRecord(record)
```

1. 在业务库以外可信、能防止回滚的位置保存返回的完整 `store.SnapshotRecord`。记录包括服务名、事务号、字节数和 SHA-256。另行记录业务提交进度。写入记录失败时，不能把这次快照用作自动恢复点。
2. 切换前隔离原写入端，等待在途事务结束。确认可信记录对应目标服务，核对快照后有无更新。只要有遗漏或无法判断，就保持停写，核对业务、回执和客户端意图。快照不包含客户端日志和证书。
3. 从独立存储读取最新可信记录 `latest`，调用 `store.RestoreSnapshot(snapshotPath, newDBPath, latest)`。恢复先复制到目标目录内的临时文件，再核对大小、摘要、事务号、服务、必需的数据桶和 bbolt 结构。验证通过才发布目标文件。函数不会启动服务或覆盖已有文件。
4. 验证时间、身份和业务历史完整后才能启用唯一写入端。用原客户端日志和原票号查询未决请求。历史不明时，即使得到 `UNSEEN` 也不得据此重做业务。

**校验一致只说明文件与给定记录匹配。** 如果快照与记录一起回滚，或者快照后又有写入，该 API 无法自行识别。需要零遗漏切换时，可在停写并排空请求后再做最终快照。手动复制的独立数据库之间没有自动同步或故障切换。新建的普通请求服务可另行试用[三节点自动切换](CLUSTER.md)。

两种操作均同步文件，再通过硬链接发布。非 Windows 平台还尝试同步父目录。Windows 未验证突然掉电后目录项是否保留。发布后的目录同步或临时文件清理可能报错，此时目标文件可能已存在。保留现场，核实错误和文件内容后再决定如何处理。

可在仓库根目录复测[快照校验](../store/snapshot_test.go)和[提交后丢失响应再恢复](../integration_test.go)。

```sh
go test -count=3 -run '^TestRestoreSnapshot$' ./store
go test -count=3 -run '^TestLostResponseAnd(Restore|Restart)$' .
```

## 小库同步镜像与人工接管

普通请求的 `serve` 可选择把**唯一可写节点**与一份外部权威镜像绑定。目标是对照完整历史后再接管，适用于小型配置和任务登记服务。每一组带 Op 的请求会先提交到本地 bbolt，再把全库快照、摘要、事务号和已观察到的时间水位同步提交到另一份 bbolt。同步期间不暴露暂存结果。镜像发布失败会停止本实例的读、写和备份，调用方保留原票号。读写请求不能据此推断事务是否已提交。

**前提**　镜像必须位于可独占挂载、保证同步落盘并由部署方防止回滚的独立卷。只允许一个挂载者。不能让两台机器同时通过网络文件系统打开 bbolt。切换前须在存储或计算层隔离旧主，撤销它的写入能力。两个库一同被替换为旧版本、两个节点分别持有可写卷副本或本地管理员改写所有校验数据，超出本机制的检测范围。同步镜像模式需要人工接管，不能直接作为集群节点启动。

### 启用

预先初始化普通请求服务，完全停写并核对独立备份。下面的 `STATE` 是已有身份和 `server.db` 的私有状态目录，`VOLUME/head.db` 为专用卷上的新文件。示例沿用受控本机入口。实际接入还须保持原有地址、认证、准入及容量参数。

```sh
ternseal -dir STATE -mirror VOLUME/head.db mirror-init
ternseal -dir STATE -mirror VOLUME/head.db serve
```

- 只对已有、页分配小于 16 MiB 的普通请求库执行一次初始化。文件服务使用单独目录。已标记的库拒绝无镜像打开，缺少任一文件时不会自动重新初始化。启用前保留旧备份，初始化中断时停写核查，不能直接重跑或删除标记。
- 业务库准入水位最高 16 MiB，若配置更低按低值执行。它按事务开始时已分配的页计算，一组写入可超出该值。全量镜像单次最多 64 MiB，超出则拒绝发布。两端均需预留写放大和空闲页，不能用该水位代替文件系统配额。此模式不适合大库或高吞吐写入。
- Go 对应接口为 `store.EnableMirror`、`store.Options.MirrorPath`、`store.RestoreMirror`。多个入口须共用一个已打开的 Store、一致的逻辑服务标识、主体映射和授权规则。普通快照没有镜像中最后一次发布时的独立时间水位，恢复快照后仍要和当前权威镜像核对。

### 接管或恢复

1. 停止流量，隔离旧写入端。确认外部卷的身份、完整性、时间和最近进度。如无可信依据，保持停写并对账。
2. 在新节点独占挂载同一个卷。通过已验证的私有部署流程提供相同服务身份和授权。CLI 配对服务需要保留原始服务证书用于识别写入域。保存任何旧库作为取证副本，确保目标 `STATE/server.db` 不存在。
3. 执行恢复。程序检查镜像记录、全量摘要、库结构、服务与事务号，只向新路径发布完整的业务库。若本地历史领先、落后或摘要不同，带镜像的服务启动会失败。不得跳过检查从旧副本开写。

```sh
ternseal -dir STATE -mirror VOLUME/head.db mirror-restore
ternseal -dir STATE -mirror VOLUME/head.db serve
```

4. 先查已知票号和业务计数，再开放新写入。保留原服务地址、名称、信任根和客户端身份。更换这些绑定时客户端日志会拒绝自动恢复，不要改写票号或自动重发旧请求。遇到 `UNAVAILABLE` 先排除介质或时钟异常，未确认的请求按原 Op 查询和对账。

在仓库根目录运行以下测试。跨主机演练的边界和结果见[试验记录](TRIAL.md#跨主机接管)。

```sh
go test -count=1 -run 'TestMirror|TestFileHistoryRejectsMirror' ./store ./cmd/tern
go test -count=1 -run TestAliasTakeover ./benchmarks/takeover
```
