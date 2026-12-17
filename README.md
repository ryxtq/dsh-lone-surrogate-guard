# dsh-lone-surrogate-guard — lone surrogate guard

Deterministically denies the tool operation that poisons a DeepSeek Harness session with unpaired UTF-16 surrogates, and sanitizes any unpaired surrogate in a tool result before it is committed.

## Background

DSH `0.3.0-rc.2` has a session-fatal failure mode: if a tool result contains an **unpaired UTF-16 surrogate** (for example `U+DF00`), every later request body is rejected by the API with `400 INVALID_REQUEST: lone leading surrogate in hex escape`; the session can no longer send a message. On 2026-12-15 this project hit it three times, each time from the same class of operation:

```js
const s = fs.readFileSync('.../sovietEnglish.btf').toString('utf16le')
inspect('first', s.slice(0, 500))       // ← binary garbage contains unpaired surrogates
```

Reading old session events (`session_event_read`) copies the same characters into the current session, so handovers are infected too.

## What it does

### 1. Pre-execution denial: `ctx.tools.guard()`

For every tool call, only the **executable payload** fields are screened (`code`, `command`, `script`, `cmd`, `program`, `source`, `expression`, `commandLine`); prose such as `description` is ignored.

A call is denied when:

- it contains a UTF-16 decode signal: `utf16le` / `utf-16le` / `utf-16` / `utf16` / `ucs2`, or PowerShell `-Encoding Unicode`; **and**
- it contains either a binary/localization target (`.btf`, `sovietEnglish.btf`, `sovietChinese.btf`, or a binary extension such as `.nmf`, `.exe`, `.dll`, `.dds`, `.png`, `.blend`); **or** an output call (`inspect(`, `console.log(`, `print(`, `stdout.write`, `Write-Output`, `echo`, ...).

**Allowed** explicit-safe forms: JS `.toWellFormed()`, Python `.decode(..., 'replace')` / `errors='replace'`, and calls to `_btf_scan.py`. Ordinary UTF-8 reads/writes are untouched.

Because this is a `ctx.tools.guard()`, it is evaluated after every `tools/pre-execute` listener (including Auto review) and before the tool body, independent of listener order. A denial returns a `tool/result` with `Error: 已拒绝（孤代理项防护）…` and `info.code = LONE_SURROGATE_GUARD`; the body never runs. Even an approval or an Auto review "allow" cannot override it.

### 2. Result sanitizer: `tools/post-execute`

Second line of defence: before any tool result is committed (including `session_event_read` and `cua_run_code` output), unpaired surrogate code units in strings are replaced with `U+FFFD`, and a notice block is appended:

`[孤代理项防护] 工具结果里有 N 个未配对 UTF-16 代理项，已替换为 U+FFFD，避免下一次请求 400。…`

Valid surrogate pairs (emoji, rare CJK extensions) are preserved. This catches poison arriving by other routes, so the session cannot be locked out even when the pre-execution heuristic misses.

## Configuration

Enabled by default. Override the row in the profile `cordis.patch.yml` to turn it off:

```yaml
- id: lone-surrogate-guard
  name: dsh-lone-surrogate-guard
  config:
    enabled: false
```

## Install

From GitHub or npm:

```sh
dsh plugin --profile desktop add github:ryxtq/dsh-lone-surrogate-guard
dsh plugin --profile desktop add dsh-lone-surrogate-guard
```

Or use the plugin manager's **Add plugin** → local directory. Replace `desktop` with the profile name of the host you run.

## Tests

```sh
node --test test/guard.test.mjs
node --check index.js
```

## Limitations

- A deterministic heuristic, not a sandbox. It does not cover two-stage indirection (write a script file, run another command with no keywords); the post-execute sanitizer still catches the resulting surrogates.
- Only known executable payload field names are screened; a tool with a differently named payload field is not covered by the pre-check (the result sanitizer still applies).
- Safe-pattern detection is textual; a comment saying `toWellFormed()` could bypass the pre-check. It is not an anti-adversarial boundary.
- Only unpaired UTF-16 surrogates are handled; it does not fix the DSH API serialization bug and does not sanitize user/assistant text.
