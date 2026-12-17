/**
 * Host half of the lone-surrogate guard bundle.
 *
 * Two layers protect a session from DSH's lone-surrogate failure mode:
 *   1. `ctx.tools.guard()` — a deterministic, order-independent denial of the
 *      operation that decodes a .btf/binary file as UTF-16LE and prints it
 *      (the exact operation that poisoned several sessions). The denial runs
 *      after pre-execute policy, i.e. inside the review gate, and before the
 *      tool body; the body never executes.
 *   2. `tools/post-execute` — a safety net that replaces any unpaired UTF-16
 *      surrogate in a tool result with U+FFFD before it is committed to the
 *      session.  This catches poison arriving through other routes (for example
 *      reading an old event via session_event_read) and appends a short note.
 *
 * Disable with `config.enabled: false` in the profile patch.
 */

import { assessExecution, GUARD_DENIAL_INFO } from './lib/guard.js'
import { appendNotice, sanitizeJson } from './lib/sanitize.js'

/** Cordis plugin name used by loader diagnostics. */
export const name = 'lone-surrogate-guard'
/** The tool service is the only host service this plugin needs. */
export const inject = ['tools']

/**
 * Install the guard and the post-execute sanitizer.
 * @param {import('@deepseek-ai/cordis').Context} ctx
 * @param {{ enabled?: boolean }} [config]
 */
export function apply(ctx, config = {}) {
  if (config !== null && typeof config === 'object' && config.enabled === false) {
    ctx.logger.info('lone-surrogate-guard: disabled by configuration')
    return
  }

  ctx.effect(() => ctx.tools.guard((exec) => {
    const hit = assessExecution(exec)
    if (hit === null) return undefined
    try {
      ctx.logger.info('lone-surrogate-guard: denied tool "%s" (%s)', exec.name, hit.rule)
    } catch {
      // Logging must never turn a denial back into execution.
    }
    return { reason: hit.reason, info: { ...GUARD_DENIAL_INFO } }
  }), 'lone-surrogate-guard: deny guard')

  ctx.effect(() => ctx.on('tools/post-execute', async (exec, result, next) => {
    const decision = await next()
    try {
      const { decision: cleaned, count } = sanitizePostDecision(decision, result)
      if (count > 0) {
        try {
          ctx.logger.warn('lone-surrogate-guard: replaced %d unpaired surrogate(s) in the "%s" result', count, exec.name)
        } catch {
          // A logging failure must not fail the already-sanitized result.
        }
      }
      return cleaned
    } catch (error) {
      try {
        ctx.logger.warn(
          'lone-surrogate-guard: post-execute sanitize failed (%s); passing the original decision through',
          error instanceof Error ? error.message : String(error),
        )
      } catch {
        // Ignore logging failures.
      }
      return decision
    }
  }, { prepend: true }), 'lone-surrogate-guard: result sanitizer')

  ctx.logger.info('lone-surrogate-guard: active')
}

/**
 * Sanitize the final post-execute decision while preserving its kind and
 * unrelated fields.  Content is only appended to when something changed.
 * @param {any} decision
 * @param {{ content?: readonly unknown[] }} result
 * @returns {{ decision: any, count: number }}
 */
function sanitizePostDecision(decision, result) {
  let count = 0
  let out = decision
  const extra = {}

  if (decision.kind === 'accept') {
    if (Object.hasOwn(decision, 'value')) {
      const sanitized = sanitizeJson(decision.value)
      count += sanitized.count
      if (sanitized.count > 0) extra.value = sanitized.value
    } else {
      const content = decision.content ?? result.content
      const sanitized = sanitizeJson(content)
      count += sanitized.count
      if (sanitized.count > 0) extra.content = appendNotice(sanitized.value, sanitized.count)
    }
    if (decision.additionalContexts !== undefined) {
      const sanitized = sanitizeJson(decision.additionalContexts)
      count += sanitized.count
      if (sanitized.count > 0) extra.additionalContexts = sanitized.value
    }
    if (Object.keys(extra).length > 0) out = { ...decision, ...extra }
  } else if (decision.kind === 'block') {
    const sanitized = sanitizeJson(decision.feedback)
    count += sanitized.count
    if (sanitized.count > 0) extra.feedback = appendNotice(sanitized.value, sanitized.count)
    if (decision.additionalContexts !== undefined) {
      const contexts = sanitizeJson(decision.additionalContexts)
      count += contexts.count
      if (contexts.count > 0) extra.additionalContexts = contexts.value
    }
    if (Object.keys(extra).length > 0) out = { ...decision, ...extra }
  }

  return { decision: out, count }
}
