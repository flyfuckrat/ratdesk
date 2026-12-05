# Agent 笔记：Rust 被控端的文件系统语义——跟随与不跟随分开、目录链接不进去、悬空链接也要过 root 守卫

状态：已实现

## 先说结论

Rust 被控端的文件操作要对齐参考实现 `pc/ratdesk.py`。PR 初版把「这条路径自己是不是链接」和「它指向的东西是什么」混成了一份元数据，结果是：`ls`、`cd` 进不了 junction（Windows 上最常见的目录链接，不需要管理员权限就能建），批量下载会跟着 junction 一路递归到路径超长，`--root` 里的一个悬空链接还能把上传的文件创建到 root 之外。

现在定下来三条：判断「参数路径是什么类型」时**跟随**链接；列目录项时**不跟随**；`--root` 守卫解析路径时把悬空链接也跟到底。另有一处有意偏离参考实现：`del` 一个链接只删链接本身，不删目标。改 `fs.rs`、`ops.rs`、`session.rs`、`realfs.rs` 之前先读本篇，偏离项登记在 `spec/protocol.md` 的「§0 · 基线与已知差异」。

## 问题

- **进不了目录链接。** 参考实现用 `os.path.isdir` 判断路径能不能进，它会跟随链接。PR 初版只有一份不跟随的元数据，junction 的 `is_dir` 是 false，于是 `ls`、`cd`、`stat`、`get_begin` 都把 junction 当成普通文件。
- **目录遍历会成环。** 参考实现的 `os.walk` 在 Windows 上会跟着 junction 递归，遇到指向自己的 junction 要到路径超长才停。PR 初版的遍历在读不了的子目录上直接让整个 `get_begin` 失败，参考实现是跳过。
- **`--root` 能被悬空链接绕过。** PR 初版解析一个还不存在的路径时，只把父目录解析到真实位置、再拼上最后一段。如果最后一段是指向 root 外的悬空链接，它被当成 root 内的普通路径放行；接着 `put_file` 打开它写入，操作系统跟随链接，文件就落在了 root 外。
- **`cd ..` 不规范化。** 没设 `--root` 时，`cwd` 里会留着 `..`，越拼越长；参考实现每次都做 `os.path.normpath`。

## 决策

1. **两份元数据，各管各的。** `Fs` trait（`crates/ratdesk-core/src/fs.rs`）提供 `metadata` 和 `symlink_metadata`：
   - `metadata` 跟随链接，对应参考实现的 `os.path.isdir / isfile / getsize`。悬空链接返回 `NotFound`。
   - `symlink_metadata` 不跟随，路径本身是链接时 `is_link` 为 true。`read_dir` 返回的每一项用的都是它。
   - `read_link` 读出链接的目标，只给 `--root` 守卫用。

   判断「参数路径是文件还是目录」只能用 `metadata`；列目录项只能用 `read_dir` 的结果。把两者用反了，就会出现「进不了 junction」或「目录项大小变成目标大小」。

2. **Windows 上 junction 的目录位在平台层补回来。** 标准库把 junction 归为链接，不跟随时 `is_dir` 是 false；参考实现的 `os.lstat` 却把它当目录。`RealFs` 的 `meta_of`（`crates/ratdesk-platform/src/realfs.rs`）用 `FileTypeExt::is_symlink_dir` 把 `is_dir` 置为 true，`is_link` 保持 true。平台差异只写在这里，`ops.rs` 里不要出现 `cfg(windows)`。

3. **目录遍历不进目录链接，也不整体失败。** `ops::walk`（`get_begin` 的目录模式）的规则：
   - 永不返回错误。读不了的子目录跳过，但它自己照样列进 `dirs`（参考实现的 `os.walk` 也是先列再下）。
   - `is_link` 的项按目标分类：目标是目录，只登记进 `dirs`、不递归；目标是文件，按目标的大小列入；目标取不到（悬空链接），跳过。

   以后给遍历加功能，不要对带 `is_link` 的项调用 `walk`。

4. **`del` 只删链接本身。** 存在性用 `metadata` 判断，所以悬空链接回「不存在」；真正删除时 `remove_all` 遇到链接只删链接。**这是有意偏离参考实现**：参考实现先把路径解析到目标再删，删掉的是目标；目标是目录时连内容一起递归删——删一个 junction 会把目标目录删光。
   设了 `--root` 时也一样：`op_del` 先做一次完整解析过越界检查，再用 `resolve_without_following_last` 取「父目录解析到真实位置 + 最后一段原样保留」的路径去删。只做前者的话，完整解析会把目录链接换成目标目录，删掉的就是目标的内容——这是 PR 第二轮的 P1-1。给 `del` 加新逻辑时，**越界检查走完整解析，删除走不跟随最后一段的解析**，两步都不能省。

5. **`--root` 守卫把链接跟到底，root 本身可以还不存在。** `session.rs` 的解析顺序是：先做词法规范化（消解 `.` 和 `..`，去掉 Windows 的 `\\?\` 前缀），再逐级解析链接。`canonicalize` 失败时解析父目录，最后一段如果是链接就用 `read_link` 取目标继续解析；超过 32 层报「符号链接层数过多」，不放行。没设 `--root` 时也做词法规范化。
   词法规范化按**路径组件**做（`dots_resolved`），不要依赖 `std::path::absolute`：它只在 Windows 上消解 `..`，POSIX 上原样保留，`cd ..` 之后 `cwd` 会越拼越长（PR 第二轮的 P2）。root 和候选项都用 `canonicalize_lenient` 解析：root 指向一个还没建的目录时照样是 root，一边带 `\\?\` 前缀、一边不带会让所有路径都被误判越界（Windows 上全新部署即触发）。

6. **以上偏离写进 spec。** 目录链接不进去、`ls` 里目录符号链接在 Windows 上显示为目录、`del` 只删链接，这三项登记在 `spec/protocol.md` 的 §0.2。再增加偏离时先改 spec。

### 正确做法

- `cd`、`ls`、`stat`、`get_begin`、`get_file` 判断参数路径：`ctx.fs.metadata(&path)`。
- 要知道目录项是不是链接：用 `read_dir` 返回的 `is_link`，不要再对每一项调用 `symlink_metadata`。
- `--root` 内指向 root 内的链接是正常用法，照常放行；判定的依据是解析后的真实位置，不是「路径里有没有链接」。

### 不要这样做

- 在 `ops.rs` 里写 `if cfg!(windows) { ... }` 判断 junction。平台差异属于 `ratdesk-platform`。
- 在遍历里对目录链接递归，再靠「路径长度上限」之类的办法防环。
- 给 `--root` 守卫加「最后一段不存在就直接放行」的捷径：最后一段可能是指向 root 外的悬空链接。

## 考虑过的备选方案

### 只保留一份不跟随的元数据，用到的地方自己再查一次目标

最省事，trait 不用改。没采用：每个操作都要记得补一次跟随查询，漏掉一处就是「进不了 junction」这类缺陷，而且测试替身也得跟着模拟；两份元数据把「用哪一份」变成类型上的显式选择。

### 目录遍历跟着链接递归，用「访问过的真实路径」集合防环

在不成环的时候，输出和参考实现完全一致，会把链接目标里的文件也列出来。没采用：Windows 上 junction 很常见（「用户」目录下的 `Application Data` 之类都是），递归进去等于把 root 之外的内容也列出来、下载走；登记不进去是更安全的语义。

### 用 FFI 读 reparse tag，精确区分 junction 和目录符号链接

能让 `ls` 与参考实现逐项一致。没采用：`ratdesk-platform` 要为此多写一组 `unsafe` 调用，而收益只覆盖「目录符号链接」这种需要管理员权限才能创建的少见情况。

## 后果

- 收益：Python 控制端可以进入 junction 目录；批量下载不会成环，也不会越过 `--root`；`--root` 内的悬空链接不能再把写入引到外面。
- 代价：`Fs` trait 多了两个方法，测试替身要实现逐段解析链接；目录链接指向的内容不会被批量下载，控制端得到的是一个空目录；Windows 上目录符号链接在 `ls` 里显示为目录，和参考实现不同。
- 需要重新评估的触发条件：参考实现改了 `del` 对链接的处理，或者 `os.walk` 不再跟随 junction；控制端提出要下载目录链接指向的内容。

## 验证

- `cargo test -p ratdesk-core --test server_wp2`：`root_escape_rejects_parent_and_symlink`、`dangling_link_cannot_redirect_writes_outside_root`、`directory_listing_skips_unreadable_dirs_and_does_not_descend_into_links`、`del_removes_the_link_itself_and_treats_dangling_as_missing`、`del_under_root_removes_the_link_itself`、`root_may_not_exist_yet`、`cd_without_root_is_normalized`。
- `cargo test -p ratdesk-core --lib`：`dots_are_resolved_on_every_platform`（词法规范化不依赖平台）。
- `cargo test -p ratdesk-platform --test realfs`：在真实临时目录里建 junction，验证跟随与不跟随、目录清单、删除、悬空链接和 `root_that_does_not_exist_yet_is_still_a_root`。
- `node .agents/skills/stable-tests/scripts/verify-test-stability.mjs`
- 与参考实现的互操作结果见 `docs/STATE_2026-12-04.md`。

## 适用范围

- `crates/ratdesk-core/src/fs.rs`
- `crates/ratdesk-core/src/ops.rs`
- `crates/ratdesk-core/src/session.rs`
- `crates/ratdesk-platform/src/realfs.rs`
- `crates/ratdesk-core/tests/server_wp2.rs`
- `crates/ratdesk-platform/tests/realfs.rs`
- `spec/protocol.md`
