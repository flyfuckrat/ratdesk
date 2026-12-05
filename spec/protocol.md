# RatDesk 线路协议 v2（PROTO_VER = 2）

> **地位**：本文件是 RatDesk 线路协议的契约文本。各端（`pc/ratdesk.py`、`android/`、Rust 重写）
> **不共享实现，共享本 spec**；改协议先改这里，再改各端。
>
> **以谁为准**：本文由 `pc/ratdesk.py` 逆向整理而来。两者冲突时，**以已合并的 `pc/ratdesk.py`
> 的实际行为为准**，并且先修正本文、再改其他端；其他端与本文冲突时按本文修。
> 主仓库里尚未合并的参考实现改动不算「已合并的行为」，等它合并后再回来更新本文。
> 已经知道的差距记在下面的「§0 · 基线与已知差异」，不要把「没写进正文」当成「不存在」。
>
> **来源**：2026-12-02 从 `pc/ratdesk.py` v1.15 与 `android/protocol/` v0.5 逆向整理。
> 每条后面的 `py:NNNN` 是 `pc/ratdesk.py` 的行号（v1.15，提交 `c76e614`），用来对照。
> 标 **〔未定〕** 的是现实现里的行为，但还没确认它是有意的契约。

---

## 0 · 基线与已知差异

正文按 v1.15 整理。参考实现之后又发了 v1.16–v1.18.1，Rust 被控端只实现了其中一部分；
另有一批审计修复还在主仓库工作区、没有合并。三处的差距都记在这里，免得各自以为对方知道。

### 0.1 参考实现 v1.16–v1.18.1 新增、正文尚未收录的内容

| 范围 | 变化 | Rust 被控端 |
|---|---|---|
| 控制连接 | 新增 `ping` → `{"ok":true}`，控制端用来测 RTT | 未实现 |
| `info.caps` | 新增 `gamepad`（bool） | 未实现 |
| `desktop_begin` | 请求可带 `ack`、`jpeg`，响应回 `ack`、`jpeg` | 未实现（WP4） |
| 桌面 input | 新增 `ack {seq}`（每收到一帧，回累计帧号）、`mr {dx,dy}`（相对鼠标）、`pad_add {id,name}`、`pad_del {id}`、`pad {id,b,lt,rt,lx,ly,rx,ry}`；`release` 同时复位手柄 | 未实现（WP4） |
| 桌面 stream | 新增通知 `pad_status {id,ok,backend,msg}`、`rumble {id,lm,sm}` | 未实现（WP4） |
| 帧格式 | `flags` bit1 = JPEG 帧：单矩形、单数据块，`raw_total` 等于 JPEG 的字节数 | 未实现（WP4） |
| 发送策略 | 帧率上限 30 → 60，`eco` 档 15（发送方策略，不是契约） | — |

### 0.2 Rust 被控端有意偏离参考实现的地方

这些偏离是定下来的，不是遗漏。改动前先改这里。

| 项 | 参考实现（v1.18.1） | Rust 被控端 | 理由 |
|---|---|---|---|
| `--read-only` 门控 | 只拦 `put_file put_batch mkdir mkdirs del`，文案「写入操作已禁用」 | 另拦 `exec`、`clip_set`、`msg`，文案「该写入/控制操作已禁用」 | 只读是「可看不可控」，留着 `exec` 等于没有只读。与 §0.3 的审计修复一致 |
| `info.caps` | `exec`、`msg` 等恒为 true，不反映启动开关 | 新增 `read_only`、`no_exec`、`clip_write`；RO 时 `exec`、`clip_write`、`msg` 为 false，NX 时 `desktop`、`screen`、`clip`、`exec` 等为 false | 控制端按 `caps` 置灰入口，不能夸大能力。与 §0.3 的审计修复一致 |
| `nstreams` 缺省或为 0 | 全新上传按 `auto_streams(size)`（py:789）；续传而 sidecar 没记分段数时按 1 段（py:777–778）；`get_file` 按 1 段（py:863） | 这三处都按 `auto_streams(size)`；续传时 sidecar 记了分段数仍以它为准 | `get_file` 的大文件只有一路连接。与 §0.3 的审计修复一致 |
| `put_end` | 直接比对文件大小 | 先等在途的 `put` 数据连接写完（总上限 30 s，5 s 无进展也结束），再比对 | 控制端 `sendall` 一返回就能发 `put_end`，这时数据可能还没落盘，会被误判成失败。与 §0.3 的审计修复一致 |
| 续传的分段数 | sidecar 没记 `nstreams` 时按 1 段 | sidecar 没记时用控制端这次给的 `nstreams`，再没有就 `auto_streams(size)` | 同上 |
| 目录遍历 | `os.walk` 会跟着 junction 一路递归，遇到指向自己的 junction 要到路径超长才停 | 目录链接（junction、符号链接）只登记进 `dirs`，不进去 | 避免成环和越界遍历 |
| `ls` 里的目录链接 | Windows 上 junction 是 `d:1`、目录符号链接是 `d:0`；类 Unix 上符号链接都是 `d:0` | Windows 上 junction 和目录符号链接都是 `d:1`；类 Unix 一致 | 标准库分不出 junction 和目录符号链接；控制端要能把它们当文件夹点进去 |
| `del` 一个链接 | 先解析到目标，删掉的是**目标**；目标是目录时连内容一起递归删 | 路径本身是链接时只删链接，不动目标 | 删一个 junction 不应该把目标目录的内容删光 |
| 子进程输出解码 | utf-8 → gbk → cp936 → locale → latin-1 | UTF-8 → 936 → 系统 ANSI 代码页 → 系统 OEM 代码页 → latin-1 | 标准库不带编码表，改用系统接口；比参考实现多试一个 OEM 代码页 |
| 证书文件只缺一个 | `server_cert.pem`、`server_key.pem` 缺任何一个都重新生成一对（py:386），目标机 ID 随之改变 | 只有两个都不存在才生成；只缺一个时报错退出、不覆盖，提示修复或删除后重启 | 重新生成等于悄悄换掉目标机的身份。只剩一个文件多半是文件损坏或磁盘出了问题，该由人来确认 |
| `known_hosts.json` 损坏 | 读不出来就当空记录（py:1420–1426），所有主机重新按首次连接处理 | 解析失败时报错、不连接（`ratdesk-net` 的 `tofu`） | 当空记录等于把「指纹变化即拦截」整体关掉，而用户只看到一句「首次连接」，不知道记录已经丢了 |
| 操作缺必填参数 | 回 `KeyError: 'path'` | 回 `缺少参数: path` | 两边都拒绝、都不猜默认值，只是文案不同；文案面向人，控制端原样显示 |

### 0.3 主仓库里尚未合并的参考实现改动

主仓库工作区里有一批审计修复还没合并。合并之后它们就是参考行为，届时要回头补正文。已知的线路可见变化：

- 新操作 `rename`（`src, dst, overwrite?`）、`drives`、`hash`；`--read-only` 同时拦 `rename`。
- `ls` 响应新增 `path`、`total`、`truncated`。
- `put_end` 接受可选的 `token`、`mtime`、`want_sha256`：成功时恢复 mtime，并回 `sha256`；
  `get_file` 回 `mtime`，带 `want_sha256` 时回 `sha256`。
- `info.caps` 新增 `clip_write`、`read_only`、`no_exec`、`text_input`、`rename`、`drives`、`hash`。
- 中继：target 注册成功回 `{"ok":true,"hb":间隔}`；target 每 25 s 发 `{"op":"hb"}`，75 s 无包判掉线；
  `auth` 带一次性 `nonce`（HMAC 的输入多拼一段），中继在 120 s 内拒绝重复的 nonce；
  `dial` 带 `client_ip`；同一 ID 重新注册时替换旧连接。
- 桌面 input 新增 `text`（文本输入）、`refresh_mons`（重新枚举显示器）；stream 新增 `monitors` 通知。

其中只读门控扩展、`caps` 的策略字段、`nstreams` 自动分段、`put_end` 落盘屏障四项，
Rust 被控端已经按这批改动实现（见 §0.2）；其余没有实现。

---

## 1 · 传输层

| 项 | 值 |
|---|---|
| 被控端监听端口 | TCP `47777`（`DEFAULT_PORT`，py:63） |
| 中继端口 | TCP `47780`（`DEFAULT_RELAY_PORT`，py:1353） |
| 加密 | 所有被控端连接都是 TLS；被控端用自签名证书 |
| 证书校验 | 控制端不走 CA 校验，用 **TOFU 指纹固定**（§1.1） |
| 会话票据 | 被控端握手后**不发** TLS 1.3 会话票据（py:1289 `ctx.num_tickets = 0`）。控制端的数据连接是「发完就关、不读回」的，票据留在它的接收缓冲里没读，关闭时系统发的是复位包，被控端还没读走的数据就丢了（上传丢尾、`put_end` 大小不符） |
| TCP 选项 | 双方 `TCP_NODELAY`；收发缓冲各 4 MiB（py:1400，Kotlin `RatClient`） |

### 1.1 证书指纹与目标机 ID

- 指纹 = `sha256(证书 DER)` 的小写 hex（Kotlin `Crypto.sha256Hex(cert.encoded)`）。
- 目标机 ID = `upper(sha256_hex("ratdesk-id:" + 指纹)[:6])`（py:1527）。中继寻址用它。
- 证书和私钥保存在 `~/.ratdesk/`（py:73、py:382）。**换证书 = 指纹和 ID 都会变**，已固定该指纹的
  控制端会报警告。所以重写必须**原样读取已有证书文件**，不能重新生成。
- 同一会话的数据连接，指纹必须和控制连接一致，否则拒绝（Kotlin `openDataConn`）。

---

## 2 · 消息帧

所有 JSON 消息和桌面二进制包都用同一种帧（py:404–428）：

```
u32 BE  length
bytes   payload[length]
```

- JSON 负载是 UTF-8，`ensure_ascii=False`（可以直接含中文）。
- `length == 0` 解码成空对象 `{}`。
- 单条上限：PC 端 `MSG_MAX = 64 MiB`（py:65），Kotlin 是 512 MiB。
  **〔未定〕** 两端上限不一样。按 spec，接收方至少要接受 64 MiB。
- **兼容规则**：未知字段一律忽略；缺字段按默认值处理（Kotlin `ignoreUnknownKeys = true`）。

数据连接上除了帧，还有**裸字节流**（文件段、测速），见 §5。

---

## 3 · 连接类型分流

被控端读每条新 TLS 连接的**第一条消息**（py:1128）：

- 含 `"op"` 键 → **控制连接**，第一条必须是 `auth1`（§4）。
- 不含 `"op"` → **数据连接**，第一条是 `{"token": <hex>, "mode": <str>?, ...}`（§5）。

---

## 4 · 控制连接

### 4.1 认证握手（py:1133–1172；Kotlin `RatClient.auth`）

```
C → S  {"op":"auth1", "nc":hex(16B 随机), "ver":2, "app":<客户端版本串>}
S → C  {"ok":true, "salt":hex(16B 随机), "ver":2}
       | {"ok":false, "error":...}          // 被锁定 / 版本不一致
C → S  {"op":"auth2", "proof":hex(HMAC(key, "ratdesk-c" ‖ nc ‖ salt))}
S → C  {"ok":true, "proof":hex(HMAC(key, "ratdesk-s" ‖ salt ‖ nc)),
        "host":str, "user":str, "cwd":str, "ver":2, "app":<被控端版本串>}
       | {"ok":false, "error":"密码错误"}
```

- `key = PBKDF2-HMAC-SHA256(utf8(password), salt, 200000 次, 32 字节)`。
- `HMAC` 即 HMAC-SHA256；`‖` 表示字节拼接；`"ratdesk-c"`/`"ratdesk-s"` 是 ASCII 字面量。
- 被控端用常数时间比较 `proof`；验证失败先延迟 0.6 s 再回应（py:1159）。
- 控制端**必须**校验服务端 `proof`，不一致就断开（双向认证）。
- 两端 `ver` 不一致：被控端拒绝并说明原因；控制端也必须拒绝。
- `host`、`user` 取自系统接口（Python：`platform.node()`、`getpass.getuser()`），
  不能只读环境变量：Windows 服务、systemd、cron 里启动的进程常常没有 `COMPUTERNAME`、`USERNAME` 这些变量。
- **失败锁定**：同一来源 IP 连续失败 8 次，锁定 30 s（py:566–581）。
  **〔未定〕** 经中继进来的连接，peer 一律记作 `"relay"`（py:1758），所以所有中继用户共用同一个锁定计数。

### 4.2 超时

| 阶段 | 超时 |
|---|---|
| 握手阶段（服务端） | 30 s |
| 认证后控制连接 | 1800 s |
| 数据连接（文件） | 600 s |
| 桌面 stream 发送 | 20 s（发不出去就当对端失联，回收会话） |
| 桌面 input | 1800 s |

### 4.3 请求 / 响应

认证之后严格**一问一答**：`C → S {"op":<名>, ...参数}`，`S → C {"ok":bool, ...}`。
失败统一是 `{"ok":false, "error":<人类可读>}`。

- `op` 不区分大小写（服务端先转小写，py:1176）。
- 重复的 `auth1`/`auth2` 直接忽略、不回应（py:1177）。**〔未定〕**
- 未知 op → `{"ok":false,"error":"未知操作: <op>"}`。
- `bye` → `{"ok":true}`，然后服务端关闭连接。

### 4.4 操作表（`ServerOps`，py:667–978）

路径参数都由服务端按会话 `cwd` 解析；设了 `--root` 时，解析结果必须落在 root 内，
否则返回权限错误（py:483–500）。

- 解析会跟随路径上的符号链接，**包括目标还不存在的悬空链接**（`os.path.realpath` 的行为）：
  root 里的一个悬空链接不能把写入引到 root 外。链接层数超过 32 层时报错，既不算越界、也不放行。
- 没设 `--root` 时只做词法规范化：先消解 `.` 和 `..`，所以 `cd ..` 之后回给控制端的 `cwd` 里不带 `..`。
- 规范化按路径组件做，不依赖平台的系统调用：`std::path::absolute` 只在 Windows 上消解 `..`，POSIX 上原样保留。
- `--root` 指向的目录可以还不存在（全新部署）。这时候它照样是一个 root：解析后的路径落在它下面才算在内。

`stat`、`mkdir`、`mkdirs`、`del`、`put_file`、`put_end`、`put_batch`、`get_begin`、`get_file` 的 `path` 是**必填**：
缺失或不是字符串时回 `{"ok":false,"error":"缺少参数: path"}`，不按当前目录猜。参考实现在这几处写的是 `a["path"]`，
结果同样是拒绝（见 §0.2）。只有 `ls`、`cd` 的 `path` 可以省略，默认 `.`。

必填不等于非空：`path` 是空串时照样按当前目录解析，参考实现也是这样。`del` 带空 `path` 会删掉整个会话目录，
控制端不要发出空的 `path`。

| op | 参数 | 成功响应字段 | 门控 |
|---|---|---|---|
| `ls` | `path?`（默认 `.`） | `entries[{n,d,s,m}]`（最多 5000 条，目录在前、按名字不分大小写排序），`cwd` | |
| `cd` | `path` | `cwd` | |
| `pwd` | — | `cwd` | |
| `stat` | `path` | `isdir, size, mtime` | |
| `mkdir` | `path` | — | RO |
| `mkdirs` | `path, dirs[]`（相对路径） | — | RO |
| `del` | `path` | — | RO |
| `put_file` | `path, size, nstreams?` | `token, ranges[[off,len]], done[[off,len]], resume, cwd` | RO |
| `put_end` | `path, size, token?` | `size`（实际大小，不存在时为 -1）, `expect` | |
| `put_batch` | `path`（目标目录） | `token` | RO |
| `put_batch_end` | `token` | `files, bytes, done[rel]` | |
| `get_begin` | `path, only?[rel]` | 文件：`kind:"file", base, size`；目录：`kind:"batch", base, token, dirs[], batch[{rel,size}], big[{rel,size}], total` | |
| `get_file` | `path, nstreams?` | `size, token, ranges` | |
| `exec` | `cmd, timeout?`（缺省或 0 按 3600，最大 86400） | `code, elapsed, out, err`（各截断到 8 MiB） | NX, RO |
| `screen` | — | `png`（base64） | NX |
| `msg` | `text` | — | NX, RO |
| `clip_get` | — | `text` | NX |
| `clip_set` | `text` | — | NX, RO |
| `desktop_begin` | `quality?, view_w?` | `token, quality, monitors[{x,y,w,h,primary?}], max_scale` | NX |
| `info` | — | `host, user, platform, cpu, cwd, caps, disk_total?, disk_free?, mem_total?, mem_free?` | |
| `speed_begin` | `mb?`（缺省或 0 按 256，最大 8192）, `dir:"down"\|"up"` | `token, size` | |

门控：`NX` = 被控端 `--no-exec` 时拒绝；`RO` = `--read-only` 时拒绝（py:1184–1193）。
拒绝时回 `{"ok":false,"error":<文案>}`：NX 是「被控端为纯文件模式(--no-exec)，该操作已禁用」，
RO 是「被控端为只读模式(--read-only)，该写入/控制操作已禁用」。
**`exec`、`msg`、`clip_set` 上的 RO 是 Rust 端的扩展**（见 §0.2）：参考实现 v1.18.1 在只读模式下只拦文件写入。
`put_end` 和 `put_batch_end` 不受 RO 拦截，但它们只做收尾。

字段说明：
- `entries` 项：`n` 名字，`d` 是否目录，`s` 字节数（目录为 0），`m` 修改时间（Unix 秒，整数）。
  `d`、`s` 取的是**不跟随链接**的元数据（py:742 `_entries`）：Windows 上 junction 在 `os.lstat` 里就是目录，
  所以是 `d:1`、`s:0`。指向文件的符号链接是 `d:0`。
- 判断参数路径的类型时**跟随**链接：`ls`、`cd` 可以进目录链接，`stat` 报目标的大小，悬空链接按「不存在」处理。
- 路径不存在时的文案：`stat`、`get_begin` 回 `不存在: <path>`（py:732、py:810），`get_file` 回 `不是文件: <path>`。
- `del`：存在性按跟随链接判断，悬空链接回 `不存在: <path>`（py:750）。路径本身是链接时只删链接、不动目标
  （Rust 端行为，见 §0.2）。越界检查仍按完整解析做：最后一段是指向 root 外的链接（包括悬空链接）时照样拒绝。
- `put_file` 会先建父目录（py:760–762）。全新上传时 `nstreams` 缺省或为 0 按 `auto_streams(size)` 分段
  （同参考实现）；续传时以 sidecar 记的分段数为准（§4.6）。
- `put_end` 可以带 `token`，不带时按 `path` 找最近一次 `put_file` 的令牌（Windows 上不区分大小写）。
  找到令牌后先等这个文件的 `put` 数据连接写完，再比对大小（§4.6）。
- `get_begin` 目录模式：< 8 MiB 的文件进 `batch`（打包走一条批量流），其余进 `big`（逐个 `get_file`）。
  跳过以 `.` 开头的子目录。读不了的子目录照样列进 `dirs`，只是不进去；取不到大小的文件跳过，
  整个列举不因它们失败。目录链接（junction、符号链接）只登记进 `dirs`、不进去（见 §0.2），
  悬空链接跳过。`batch` 超过 20000 条直接报错；这个上限在按 `only` 过滤**之前**查（py:830），
  所以带 `only` 也绕不过去。传 `only` 时只保留 `batch` 里的这些 rel，`big` 置空。
- `exec`：命令串**原样**交给系统 shell（Windows `cmd /C`，类 Unix `sh -c`），工作目录是会话 `cwd`。
  不能按 C 运行库的规则给参数加转义，否则带引号的命令（`dir "C:\Program Files"`）会被改坏。
  输出的解码顺序见 §0.2。超时时杀掉子进程，回 `code:-1`；`out` 是超时之前已经产出的 stdout，
  `err` 是 `TIMEOUT after <N>s` 紧接着原有的 stderr，中间没有换行（py:874–877）。
  类 Unix 上子进程被信号终止时，`code` 是负的信号号（同 Python 的 `returncode`）。
- `speed_begin` 的 `mb`、`exec` 的 `timeout` 写的是 `int(a.get(k) or 默认值)`（py:867、py:1005）：
  缺省和显式的 0 都按默认值处理，不是「0 = 不限」。
- `info.caps`（py:650）：`{platform:"win"|"x11"|"cli", desktop, screen, exec, clip, clip_write, msg,
  read_only, no_exec}`，均为 bool。后三个键和 `clip_write` 是 Rust 端新增的（见 §0.2），旧控制端忽略即可。
  取值同时反映平台能力和启动开关：`read_only`、`no_exec` 原样回显开关；`exec`、`clip_write`、`msg`
  在 RO 或 NX 下为 false；`desktop`、`screen`、`clip` 在 NX 下为 false。
  **没有 `caps` 的旧被控端，控制端按「全能力 Windows」处理。**
- `info.python` 是 Python 端特有字段，其他实现可以不发。Rust 被控端会填自己的版本串，
  因为现有的 Python 控制端无条件读它。

### 4.5 分段规则（py:431–454）

- `split_ranges(size, k)`：`k' = clamp(k, 1, ceil(size / 8 MiB))`，按 `ceil(size / k')` 等分，
  返回 `[[off, len], ...]`。`size <= 0` 返回 `[[0, 0]]`。
- `auto_streams(size)`（控制端选 `nstreams` 时用）：≥256 MiB → 6，≥64 MiB → 4，≥8 MiB → 2，否则 1。
- 被控端在 `get_file`、`put_file` 的 `nstreams` 缺省或为 0 时也用 `auto_streams(size)`。
  `put_file` 全新上传时这一点与参考实现相同（py:789）；`get_file` 和「续传而 sidecar 没记分段数」
  是 Rust 端的偏离（见 §0.2）。明确给了正数就用给的值，再经 `split_ranges` 夹到上限。

### 4.6 断点续传（py:734–783）

- 被控端在目标文件旁边写 `<path>.lpart` sidecar：`{"size":N, "nstreams":k, "done":[[off,len],...]}`。
- `put_file` 时，sidecar 存在、`size` 相同且目标文件存在 → `resume:true`，用 sidecar 里的 `nstreams` 重新分段，
  并回传 `done`。控制端只需要补传不在 `done` 里的段。
  sidecar 没记 `nstreams` 时用控制端这次给的值，再没有就用 `auto_streams(size)`（见 §0.2）。
- 否则清空目标文件、删除 sidecar，从头开始。
- `put` 数据连接每完整收到一段，就把这段记进 sidecar 的 `done` 并落盘；传了一半断掉的段不记，
  所以续传时这一段要整段重传。
- `put_end` 先等落盘再比对：这个文件的 `put` 数据连接可能还在写（控制端的 `sendall` 只是把数据交给了
  内核发送缓冲）。被控端等到「没有在途的 `put` 连接，且所有非空分段都已登记完成」才读文件大小；
  总上限 30 s，既没有在途连接也没有新分段完成时最多再等 5 s，到头就按当时的大小比对（见 §0.2）。
- 实际大小等于 `size` → 删除 sidecar。
- **sidecar 的文件名和格式就是持久化契约**，Python 和 Rust 被控端必须能互相续传。

---

## 5 · 数据连接

第一条消息：`{"token":<hex64>, "mode"?, "offset"?, "length"?, "idx"?, "k"?}`。

- 令牌 = 32 字节随机数的 hex。TTL 120 s，**每次使用都续期**（py:518–541）；
  因此同一个令牌可以开多条数据连接。
- 令牌无效或过期 → 服务端直接关闭连接，不回应。
- 处理完毕后服务端关闭连接。

| 令牌 mode | 首条消息额外字段 | 之后的线路内容 |
|---|---|---|
| `put` | `offset, length` | C→S 裸字节 `length` 个，写到文件 `offset` 处；无回应 |
| `get` | `offset, length` | S→C 裸字节 `length` 个 |
| `batch_put` | — | C→S 重复 `{u32 BE 名长 n; utf8 rel[n]; u64 BE size; 字节[size]}`，`n == 0` 结束；S→C `{"ok":true,"files","bytes"}` |
| `batch_get` | `idx, k` | S→C 发送 `batch[idx::k]` 中的文件，格式同上，最后 `u32 0` 结束；然后 S→C `{"ok":true}` |
| `speed` | — | `down`：S→C 发 `size` 个裸字节；`up`：C→S 发 `size` 个；之后 S→C `{"ok":true,"bytes","elapsed"}` |
| `desktop` | `mode:"desktop_stream"\|"desktop_input"` | §6 |

- `batch_put` 的 rel：`\` 转成 `/`，去掉首尾 `/`；任何一段为空、等于 `..` 或含 `:` 都拒绝（py:503）。
  名长上限 4096。
- 多条 `batch_get` 连接用 `idx = 0..k-1` 把文件列表分成 k 份并行拉取（按下标取模，不是按大小均衡）。
  **〔未定〕** 控制端怎么选 `k`、`batch` 怎么分组（`_balance_groups`，py:457），还要回头核对 `Cli` 的实现。

---

## 6 · 远程桌面

`desktop_begin` 拿到令牌后，控制端用同一个令牌开**两条**数据连接：

- `{"token":T, "mode":"desktop_stream"}`：S→C 画面与通知。
- `{"token":T, "mode":"desktop_input"}`：C→S 键鼠与控制。

同一被控端最多同时 3 条 stream（py:550），超出时先发 `stream_end` 再关闭。
**〔未定〕** v1.15 的提交说明写了「并发会话共享抓屏」，这里还要对照最新实现确认。

### 6.1 `desktop_begin` 参数

- `quality`：`auto | fluent | hd | eco`，非法值按 `auto` 处理。
- `view_w`：控制端视口宽度（像素）。若 `主屏宽 > view_w × 1.4`，
  则 `max_scale = min(4, ceil(主屏宽 / view_w))`，否则 1（py:891–905）。

画质档（py:1920）：

| 档 | 缩放 | 帧率上限 | zlib 级别 |
|---|---|---|---|
| `auto` | 自适应，下限 `max_scale` | 30 | 1 |
| `fluent` | 2 | 30 | 1 |
| `hd` | 1 | 30 | 1 |
| `eco` | 2 | 10 | 6 |

上表是 v1.15 的值。参考实现 v1.18.1 的帧率上限是 60、`eco` 档 15（见 §0.1）。

缩放和帧率调度属于被控端内部策略，**不是线路契约**；线路上只有帧头里的 `scale` 字段。

### 6.2 stream 连接（S→C）

每条消息都用 §2 的帧，按负载**首字节**区分：

- `'{'`（0x7B）→ JSON 通知：

  | op | 字段 | 含义 |
  |---|---|---|
  | `cursor` | `shape` | 远端光标形状变了（`arrow ibeam wait cross uparrow sizenwse sizenesw sizewe sizens sizeall no hand appstarting help`；未知形状一律按 `arrow`） |
  | `clip` | `text` | 远端剪贴板变了（只在 `clipsync` 打开且非只读时发） |
  | `paused` | `reason`（`locked`\|`no-surface`\|…）, `msg` | 画面暂时抓不到；期间约每 20 s 重发一次，兼作心跳 |
  | `resumed` | — | 画面恢复，紧接着发全帧 |
  | `stream_end` | `msg` | 流异常结束，附原因 |

- `0x02` → **帧头**（大端，py:3369）：

  ```
  u8  0x02
  u16 sw, sh            帧空间宽高（物理尺寸 / scale）
  u8  flags             bit0 = 全帧
  u8  scale             1..4
  u16 nrect
  nrect × { u16 x, u16 y, u16 w, u16 h }   帧空间坐标
  u32 nchunk
  u32 raw_total         所有矩形像素的总字节数
  ```

  帧头后面**紧跟** `nchunk` 条数据消息（每条都是独立的 §2 帧）：

  ```
  u32 comp_len
  u32 raw_len
  bytes data[comp_len]   comp_len == raw_len 表示未压缩；否则是独立的 zlib 流
  ```

  把所有块解压后按顺序拼起来，长度等于 `raw_total`；内容是各矩形**依次**按行主序紧凑排列的
  **BGRX**（每像素 4 字节，B、G、R、填充）像素。控制端维护一块 `sw×sh` 的缓冲，按矩形写回。
  `sw/sh` 变化或 `flags.bit0` 置位时，控制端应当先重建缓冲。
  被控端分块大小是 128 KiB，压缩收益不到 10% 就发原始数据，这些都是**发送方策略**，接收方不能依赖。

### 6.3 input 连接（C→S）

都是 JSON，除 `bye` 外**没有回应**。

| op | 字段 | 语义 |
|---|---|---|
| `mm` | `x, y` | 鼠标绝对移动，**帧空间**坐标；服务端乘当前 scale、加显示器偏移，并夹在当前屏内 |
| `md` / `mu` | `btn` | 按下 / 抬起：1 左 2 右 3 中 4 X1 5 X2 |
| `wh` / `whh` | `d` | 垂直滚动（>0 向上）/ 水平滚动（>0 向右），单位为「格」（Windows 一格 = 120） |
| `kd` / `ku` | `vk` | 按下 / 抬起，**Windows 虚拟键码**（1..254）；Linux 被控端负责转换 |
| `release` | — | 松开所有已按下的键和鼠标键（控制端失焦时发） |
| `quality` | `q` | 切换画质档 |
| `resync` | — | 请求全帧 |
| `mon` | `i` | 切换显示器（`monitors` 的下标），随后发全帧 |
| `clipsync` | `on`（默认 true） | 开关剪贴板双向同步 |
| `clip` | `text` | 写被控端剪贴板（只读时忽略） |
| `view` | `ro` | 只读查看模式：为 true 时忽略所有注入 |
| `bye` | — | 回 `{"ok":true}` 后关闭 |

- 画面处于 `paused` 时，丢弃 `mm md mu wh whh kd ku`（避免盲操作）。
- 每次注入后唤醒画面流，让它立刻追一帧。

---

## 7 · 中继（py:1431–1758）

中继只转发 TCP 字节，**TLS 是控制端和被控端端到端建立的**，中继看不到内容。
握手用**一行 JSON + `\n`**（明文，单行上限 64 KiB），之后是裸字节桥接。

中继认证：`auth = hex(HMAC-SHA256(utf8(中继密码), utf8(role + "|" + session + "|" + id)))`。
中继没设密码时，`auth` 为空串，任何人都能用（需显式 `--insecure-relay`）。

| role | 发起方 | 请求字段 | 中继行为 |
|---|---|---|---|
| `target` | 被控端，长连接 | `id`（目标机 ID）, `auth`（session 为空） | 注册 ID；ID 已在线 → `{"ok":false,"error":"id already online"}`。**成功时不回应**，之后中继通过这条连接下发 `{"op":"dial","session":S}\n` |
| `client` | 控制端，每条连接一个 | `id`, `session`（8 字节随机 hex）, `auth` | 目标不在线 → `{"ok":false,"error":"target offline"}`；否则回 `{"ok":true}`，暂存 15 s，并通知 target 来 dial |
| `dial` | 被控端，收到通知后 | `session`, `auth`（id 为空） | 和暂存的 client 桥接；session 不存在就关闭 |
| `ping` | 任意，探测在线 | `id`, `auth`（session 为空） | 回 `{"ok":true,"online":bool}` 后关闭 |

- `dial` 之后，被控端在这条连接上**作为 TLS 服务端**握手，再按 §3 正常处理。
- 控制端的**每一条**连接（控制连接和每条数据连接）都单独走一次 `client` 握手。
- target 断线后每 10 s 重连一次。

---

## 8 · 本地持久化（客户端 / 被控端各自所有，不上线路）

列在这里，是因为重写后要能**无缝接管**老用户的数据目录 `~/.ratdesk/`：

| 文件 | 所有者 | 说明 |
|---|---|---|
| `server_cert.pem` + `server_key.pem` | 被控端 | 自签名证书。两个文件都在时**原样复用**（常见为 RSA-2048 + PKCS#1 `RSA PRIVATE KEY`，py:362–365、py:384）；Rust 新生成用 ECDSA P-256 + PKCS#8 `PRIVATE KEY`（参 `DECISIONS` D6）。决定指纹和目标机 ID（§1.1）。只缺一个文件时怎么办，两端不同，见 §0.2 |
| `known_hosts.json` | 控制端 | TOFU 指纹记录（py:74、py:1369）。文件损坏时怎么办，两端不同，见 §0.2 |
| `hosts.json` | GUI 控制端 | 主机簿；Windows 上密码用 DPAPI 加密（py:5188、py:6032） |
| `menu.json` | CLI 菜单 | 上次的参数 |
| `<目标>.lpart` | 被控端 | 断点续传 sidecar（§4.6） |

**〔未定〕** 各文件的字段格式还没逐个整理，接管前要补齐。

---

## 9 · 待核对清单

- [ ] 控制端 `get` 和批量上传怎么选 `nstreams`、`k`（`Cli`，py:3894 起）。
- [ ] v1.15 「并发会话共享抓屏」之后的 stream 上限语义。
- [ ] `~/.ratdesk/` 下各 JSON 的字段格式。
- [ ] Linux 被控端的 VK → keysym 映射表（Windows VK 是线路契约，映射表是 X11 实现细节）。
- [ ] 把 §0.1 列的 v1.16–v1.18.1 新增内容补进正文：`ping`、`caps.gamepad`、`desktop_begin` 的
  `ack` / `jpeg`、手柄与相对鼠标输入、`pad_status` / `rumble` 通知、JPEG 帧。
- [ ] §0.3 的审计修复合并之后，把 `rename` / `drives` / `hash`、`ls` 的新字段、`mtime` / `sha256`、
  caps 新键、中继心跳与 nonce、`text` / `refresh_mons` / `monitors` 补进正文。
- [ ] Rust 被控端对 §0.1、§0.3 的支持范围逐项确认，更新 §0 里标「未实现」的栏。
- [ ] `ls` 的 `d` 对目录符号链接的取值（§0.2）要不要和参考实现完全对齐：需要区分 junction 和
  目录符号链接，标准库做不到。
