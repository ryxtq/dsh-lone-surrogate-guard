# dsh-lone-surrogate-guard — 孤代理项防护

在工具执行前**确定性拒绝**会造成 DSH 会话「孤代理项中毒」的操作，并在工具结果落库前做第二道清洗。

## 背景

DSH `0.3.0-rc.2` 有一个会毁掉整个会话的缺陷：工具结果里只要有**未配对 UTF-16 代理项**（lone surrogate，例如 `U+DF00`），之后每次请求体都会被 API 以 `400 INVALID_REQUEST: lone leading surrogate in hex escape` 拒绝，会话再也发不出消息。本项目 2026-12-15 已经因此坏了 3 次，源头都是同一类操作：

```js
const s = fs.readFileSync('.../sovietEnglish.btf').toString('utf16le')
inspect('first', s.slice(0, 500))       // ← 二进制乱码里有未配对代理项
```

而且**读旧会话事件**（`session_event_read`）会把同样的字符带进当前会话，所以“交接”也被传染。

## 做了什么

### 1. 前置拒绝：`ctx.tools.guard()`

对每个工具调用，只检查它的**可执行载荷**字段（`code`、`command`、`script`、`cmd`、`program`、`source`、`expression`、`commandLine`），不检查 `description` 等说明文字。

拒绝条件（同时满足）：

- 出现 UTF-16 解码信号：`utf16le` / `utf-16le` / `utf-16` / `utf16` / `ucs2`，或 PowerShell 的 `-Encoding Unicode`；
- **并且**出现以下任一：
  - 二进制/本地化目标：`.btf`（含 `sovietEnglish.btf` / `sovietChinese.btf`），或 `.nmf`、`.exe`、`.dll`、`.dds`、`.png`、`.blend` 等二进制扩展名；
  - 或输出调用：`inspect(`、`console.log(`、`print(`、`stdout.write`、`Write-Output`、`echo` 等。

**放行**：载荷里带明确的安全处理——JS `.toWellFormed()`、Python `.decode(..., 'replace')` / `errors='replace'`，或调用 `_btf_scan.py`；并且没有同时触发上面的条件。普通 UTF-8 读写、`Get-Content -Encoding UTF8` 等不受影响。

它是 `ctx.tools.guard()`，在 `tools/pre-execute`（自动审查在内的所有审查策略）之后、**工具本体执行之前**求值，不受监听器顺序影响。被拒后返回一条 `Error: 已拒绝（孤代理项防护）…` 的 `tool/result`，并带 `info.code = LONE_SURROGATE_GUARD`；**工具本体不会执行**。即使自动审查/人工审批点了允许，guard 仍然会拒绝。

### 2. 结果清洗：`tools/post-execute`

作为第二道保险：任何工具结果（含 `session_event_read`、`cua_run_code` 的输出等）在落库前，若字符串里有未配对代理项，就替换为 `U+FFFD`，并追加一条说明块：

`[孤代理项防护] 工具结果里有 N 个未配对 UTF-16 代理项，已替换为 U+FFFD，避免下一次请求 400。…`

合法的代理对（emoji、扩展汉字）保持不变。这一层能兜住“通过别的路径把毒带进来”的情况；就算前置规则没命中，会话也不会再被 400 锁死。

## 配置

默认开启。可在 profile 的 `cordis.patch.yml` 覆盖这一行（`id` 匹配会整体替换 `config`）：

```yaml
- id: lone-surrogate-guard
  name: dsh-lone-surrogate-guard
  config:
    enabled: false
```

## 安装

从 GitHub 或 npm：

```sh
dsh plugin --profile desktop add github:ryxtq/dsh-lone-surrogate-guard
dsh plugin --profile desktop add dsh-lone-surrogate-guard
```

也可以在插件管理器里「添加插件 → 本地目录」。`desktop` 换成你所用宿主的 profile 名。

## 自测

```sh
node --test test/guard.test.mjs
node --check index.js
```

单元测试覆盖：典型中毒写法、Python/PowerShell 变体、安全写法放行、描述字段不误伤、代理对保留等。

## 限制

- 是确定性启发式规则，不是沙箱：不覆盖“先写脚本文件、再由另一条不含关键词的命令运行”的间接路径；`tools/post-execute` 清洗仍会兜底。
- 只看 `code`/`command` 等载荷字段；若某工具把可执行内容放在别的字段名下，前置规则不会扫到（结果清洗仍在）。
- 安全例外按文本匹配，理论上可被写在注释里的 `toWellFormed()` 绕过；这不是防恶意攻击的边界。
- 只处理未配对 UTF-16 代理项这一种失败模式；不修复 DSH 的 API 序列化问题，也不清洗 user/assistant 文本。
- 若前置拒绝看到 `— 已拒绝` 文案，可以按原因提示改用 `python wrsr_terminal\notes\_btf_scan.py <文件.btf> <关键词>` 做 UTF-16LE 字节搜索。
