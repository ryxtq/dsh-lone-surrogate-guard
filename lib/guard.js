/**
 * Deterministic screening for the operation that has poisoned several DSH
 * sessions: decoding a binary/localization file as UTF-16LE and printing the
 * decoded text.  Random binary words become unpaired UTF-16 surrogate code
 * units; once such a string is committed as a tool result, every later request
 * body is rejected by the API with 400 INVALID_REQUEST.
 *
 * The check is deliberately conservative and only looks at executable payload
 * fields (`code`, `command`, `script`, ...), never at free-form description or
 * prose fields.  `screenPayload` is pure so the behaviour is unit-testable.
 */

/** Structured error identity recorded beside the denial reason. */
export const GUARD_DENIAL_INFO = Object.freeze({
  name: 'LoneSurrogateGuardError',
  code: 'LONE_SURROGATE_GUARD',
})

const UTF16_DECODE = /utf[\s_-]?16|ucs[\s_-]?2|-Encoding\s+(?:Unicode|BigEndianUnicode)\b/i

const BINARY_TARGET =
  /\.btf\b|soviet(?:English|Chinese)\.btf|\.(?:nmf|exe|dll|dds|bin|png|jpe?g|webp|gif|bmp|ico|zip|7z|rar|gz|blend|blend1|ttf|otf|wav|mp3|mp4|avi|mkv|pdf|dat|db|sqlite|asar)\b/i

const PRINTS_OUTPUT =
  /\binspect\s*\(|\bconsole\.(?:log|error|warn|info)\s*\(|\bprint\s*\(|stdout\.write|sys\.stdout|\bWrite-Output\b|\becho\b|\bprocess\.stdout\.write\b/i

/**
 * Explicit well-formedness handling means the decoded string cannot retain an
 * unpaired surrogate: String#toWellFormed(), Python decode(..., 'replace') /
 * errors='replace', or the project's byte-scanning helper.
 */
const SAFE_DECODE =
  /\.toWellFormed\s*\(|\.decode\([^)]*['"]replace['"]|errors\s*=\s*['"]replace['"]|_btf_scan\.py/i

const PAYLOAD_KEYS = new Set(['code', 'command', 'script', 'cmd', 'program', 'source', 'expression', 'commandline'])

const DENIAL_TAIL =
  '二进制里随机的 UTF-16 代码单元会产生未配对代理项（lone surrogate），一旦进入工具结果，' +
  '之后每次请求都会 400 INVALID_REQUEST。请改用 UTF-16LE 字节搜索' +
  '（如 `python wrsr_terminal\\notes\\_btf_scan.py <文件.btf> <关键词>`）；' +
  '确实要解码时请先做安全清洗（JS `.toWellFormed()` / Python `.decode("utf-16le", "replace")`）。'

/** Build a reason that matches the rule that actually fired. */
function denialReason(binary) {
  return (binary
    ? '已拒绝（孤代理项防护）：检测到把 .btf/二进制文件按 UTF-16LE 整段解码并输出。'
    : '已拒绝（孤代理项防护）：检测到按 UTF-16LE 解码并打印输出。') + DENIAL_TAIL
}

/**
 * Screen one executable payload.
 * @param {string} payload - source code or shell command that is about to run.
 * @returns {{ rule: string, reason: string } | null} a denial description, or null to allow.
 */
export function screenPayload(payload) {
  if (typeof payload !== 'string' || payload.length === 0) return null
  if (!UTF16_DECODE.test(payload)) return null
  if (SAFE_DECODE.test(payload)) return null

  const binary = BINARY_TARGET.test(payload)
  const prints = PRINTS_OUTPUT.test(payload)
  if (!binary && !prints) return null

  return {
    rule: binary ? 'utf16-decode + binary-target' : 'utf16-decode + printed-output',
    reason: denialReason(binary),
  }
}

/**
 * Extract only the executable payload strings from one tool call's parsed
 * arguments.  Description fields and other prose are intentionally ignored.
 * @param {unknown} args - parsed tool arguments.
 * @returns {string[]} the candidate source/command strings.
 */
export function executableTexts(args) {
  if (typeof args === 'string') return [args]
  if (args === null || typeof args !== 'object') return []
  const texts = []
  for (const [key, value] of Object.entries(args)) {
    if (typeof value !== 'string' || value.length === 0) continue
    if (PAYLOAD_KEYS.has(key.toLowerCase())) texts.push(value)
  }
  return texts
}

/**
 * Assess one pending tool execution.
 * @param {{ name?: string, arguments?: unknown }} execution - pending execution.
 * @returns {{ rule: string, reason: string } | null} a denial description, or null to allow.
 */
export function assessExecution(execution) {
  for (const text of executableTexts(execution?.arguments)) {
    const hit = screenPayload(text)
    if (hit !== null) return hit
  }
  return null
}
