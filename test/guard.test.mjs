import test from 'node:test'
import assert from 'node:assert/strict'

import { assessExecution, executableTexts, screenPayload } from '../lib/guard.js'
import { sanitizeJson, sanitizeString, appendNotice } from '../lib/sanitize.js'

const DANGEROUS_SNIPPETS = {
  'JS btf utf16le peek': `const s = fs.readFileSync('E:\\\\steam\\\\...\\\\media_soviet\\\\sovietEnglish.btf').toString('utf16le')\ninspect('first', s.slice(0, 500))`,
  'JS utf16le + binary ext': `const b = fs.readFileSync('model.nmf'); inspect(b.toString('utf16le').slice(0, 100))`,
  'Python decode + print': `print(open('sovietEnglish.btf','rb').read().decode('utf-16le')[:500])`,
  'TextDecoder + btf': `const t = new TextDecoder('utf-16le').decode(fs.readFileSync('sovietChinese.btf')); console.log(t)`,
  'pwsh -Encoding Unicode + btf': `$s = Get-Content 'sovietEnglish.btf' -Encoding Unicode -Raw; Write-Output $s.Substring(0, 500)`,
  'bare utf16le + inspect': `const s = buf.toString('utf16le'); inspect(s.slice(0, 500))`,
}

const SAFE_SNIPPETS = {
  'ordinary utf8 read': `const s = fs.readFileSync('HANDOFF.md', 'utf8'); inspect(s.slice(0, 100))`,
  'Get-Content UTF8': `Get-Content -LiteralPath 'E:\\x\\note.md' -Encoding UTF8 -TotalCount 20`,
  'toWellFormed': `const s = fs.readFileSync('sovietEnglish.btf').toString('utf16le').toWellFormed(); inspect(s.slice(0, 500))`,
  'python replace': `print(open('sovietEnglish.btf','rb').read().decode('utf-16le','replace')[:500])`,
  'python errors replace': `print(open('sovietEnglish.btf','rb').read().decode('utf-16le', errors='replace')[:500])`,
  'safe helper': `python wrsr_terminal/notes/_btf_scan.py sovietEnglish.btf 存放场`,
  'normal pwsh': `Get-ChildItem -LiteralPath 'E:\\x' | Select-Object Name`,
}

test('denies the historic btf UTF-16LE decode-and-inspect variants', () => {
  for (const [name, code] of Object.entries(DANGEROUS_SNIPPETS)) {
    assert.notEqual(screenPayload(code), null, name)
  }
})

test('allows safe or unrelated payloads', () => {
  for (const [name, code] of Object.entries(SAFE_SNIPPETS)) {
    assert.equal(screenPayload(code), null, name)
  }
})

test('only executable payload fields are screened; description is ignored', () => {
  const hit = assessExecution({
    name: 'cua_run_code',
    arguments: {
      code: 'inspect(1 + 1)',
      description: 'never use utf16le on sovietEnglish.btf; it breaks the session',
    },
  })
  assert.equal(hit, null)
  assert.deepEqual(executableTexts({ code: 'a', command: 'b', description: 'c', name: 'd' }), ['a', 'b'])
})

test('assessExecution finds a dangerous payload and reports its rule', () => {
  const hit = assessExecution({
    name: 'cua_run_code',
    arguments: {
      code: `inspect(fs.readFileSync('sovietEnglish.btf').toString('utf16le').slice(0, 500))`,
      description: 'should not leak',
    },
  })
  assert.ok(hit)
  assert.match(hit.rule, /binary-target/)
  assert.match(hit.reason, /孤代理项防护/)
  assert.equal(hit.reason.includes('\uD800'), false)
})

test('print-only UTF-16 decode gets a reason that matches its rule', () => {
  const hit = screenPayload(`const s = buf.toString('utf16le'); inspect(s.slice(0, 500))`)
  assert.ok(hit)
  assert.equal(hit.rule, 'utf16-decode + printed-output')
  assert.match(hit.reason, /按 UTF-16LE 解码并打印输出/)
  assert.equal(hit.reason.includes('.btf/二进制文件'), false)
})

test('sanitizeString replaces unpaired code units and keeps valid pairs', () => {
  const input = 'x\uD800y\uDC00z\uD83D\uDE00w'
  const r = sanitizeString(input)
  assert.equal(r.count, 2)
  assert.equal(r.text, 'x\uFFFDy\uFFFDz\uD83D\uDE00w')
  assert.equal(sanitizeString('plain').count, 0)
})

test('sanitizeJson walks nested content and preserves untouched references', () => {
  const content = [
    { type: 'text', text: 'ok' },
    { type: 'text', text: 'bad\uDF00\uD801' },
  ]
  const r = sanitizeJson(content)
  assert.equal(r.count, 2)
  assert.equal(r.value[1].text, 'bad\uFFFD\uFFFD')
  const same = ['unchanged']
  assert.equal(sanitizeJson(same).value, same)
})

test('appendNotice adds one explanation block after the sanitized content', () => {
  const out = appendNotice([{ type: 'text', text: 'a\uFFFD' }], 1)
  assert.equal(out.length, 2)
  assert.match(out[1].text, /1 个未配对/)
  assert.equal(appendNotice('not-array', 1), 'not-array')
})
