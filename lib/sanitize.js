/**
 * Replace unpaired UTF-16 surrogate code units with U+FFFD without touching
 * valid surrogate pairs (emoji, rare CJK extensions).
 */

/** @param {string} text */
export function sanitizeString(text) {
  if (typeof text !== 'string' || text.length === 0) return { text, count: 0 }
  if (!/[\uD800-\uDFFF]/.test(text)) return { text, count: 0 }
  let out = ''
  let count = 0
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i)
    if (c >= 0xd800 && c <= 0xdbff) {
      const d = text.charCodeAt(i + 1)
      if (d >= 0xdc00 && d <= 0xdfff) {
        out += text[i] + text[i + 1]
        i++
      } else {
        out += '\uFFFD'
        count++
      }
    } else if (c >= 0xdc00 && c <= 0xdfff) {
      out += '\uFFFD'
      count++
    } else {
      out += text[i]
    }
  }
  return count === 0 ? { text, count: 0 } : { text: out, count }
}

function isPlainObject(value) {
  if (value === null || typeof value !== 'object') return false
  const proto = Object.getPrototypeOf(value)
  return proto === Object.prototype || proto === null
}

/**
 * Deeply sanitize a lossless-JSON tool value.
 * Returns the original reference when nothing changed.
 * @param {unknown} value
 * @returns {{ value: unknown, count: number }}
 */
export function sanitizeJson(value) {
  if (typeof value === 'string') {
    const r = sanitizeString(value)
    return { value: r.text, count: r.count }
  }
  if (Array.isArray(value)) {
    let count = 0
    let changed = false
    const out = value.map((item) => {
      const r = sanitizeJson(item)
      if (r.count > 0) {
        count += r.count
        changed = true
      }
      return r.value
    })
    return changed ? { value: out, count } : { value, count: 0 }
  }
  if (isPlainObject(value)) {
    let count = 0
    let changed = false
    const out = {}
    for (const key of Object.keys(value)) {
      const r = sanitizeJson(value[key])
      if (r.count > 0) {
        count += r.count
        changed = true
      }
      out[key] = r.value
    }
    return changed ? { value: out, count } : { value, count: 0 }
  }
  return { value, count: 0 }
}

/**
 * Append the model-facing explanation after a sanitized content block list.
 * @param {unknown} content
 * @param {number} count
 */
export function appendNotice(content, count) {
  if (!Array.isArray(content)) return content
  const notice =
    `[孤代理项防护] 工具结果里有 ${count} 个未配对 UTF-16 代理项，已替换为 U+FFFD，避免下一次请求 400。` +
    '这是工具输出里混入二进制乱码的信号；不要原样复述该结果。'
  return [...content, { type: 'text', text: notice }]
}
