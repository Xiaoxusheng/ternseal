# AI Agent 如何可靠地提交任务

假设工作流 `run-42` 有一步 `summarize-3`，要登记一份报告摘要任务。服务端可能已提交，但 Agent 还没保存任务号就退出了。重启后，工作流用**同一个步骤键和原始 JSON 字节**重新调用。TernSeal 从本地日志找回第一次的操作号。

当前服务只登记任务。收到 `RESULT {"job":1}` 表示成功登记了 1 号任务。读取 `/jobs/1` 可查看提交的参数。模型推理、进度推送和外部工具执行不在这笔事务里。

## 在两个终端验证

先按 [README](../README.md) 构建程序。在全新的工作目录打开第一个 PowerShell 窗口，执行以下命令并保持服务运行。已有单机环境可跳过初始化。

```powershell
.\ternseal.exe init
.\ternseal.exe serve
```

第二个窗口使用同一目录。这里显式写入无 BOM 的 UTF-8 文件，避免命令行重新转义 JSON。

```powershell
[IO.File]::WriteAllText("$PWD/task.json", '{"tool":"summarize","document":"report-7"}', [Text.UTF8Encoding]::new($false))
$key = 'run-42/summarize-3'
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
package agent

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

- 用稳定的工作流运行 ID 和工具调用 ID 组成步骤键。同一运行中两次有意调用同一工具也要用不同的键。键长 1 至 256 个 UTF-8 字节，禁止控制字符和首尾空白。不要把模型每次重新生成的随机值、提示词或密钥用于步骤键。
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
