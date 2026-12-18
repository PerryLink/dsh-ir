/**
 * Redaction / secret scanning / preview helpers.
 *
 * Rules:
 * - Secrets are NEVER written to timeline outputs in any mode; they are replaced
 *   with `[REDACTED:<type>]` and only counted for findings.
 * - `--include-raw` snapshots preserve source bytes verbatim (by design, for
 *   evidence preservation). The pack must then be handled as confidential.
 * - "full" mode only increases excerpt length; it does not disable secret masking.
 */

const MAX_PREVIEW = { strict: 0, standard: 160, full: 600 }

/** Patterns are intentionally conservative and label their match type. */
const SECRET_RULES = [
  { type: 'private-key-block', label: 'PEM private key', re: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g, replace: () => '[REDACTED:private-key-block]' },
  { type: 'deepseek-or-openai-key', label: 'sk-* API key', re: /\bsk-[A-Za-z0-9_-]{12,}\b/g, replace: () => '[REDACTED:api-key]' },
  { type: 'github-token', label: 'GitHub token', re: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b/g, replace: () => '[REDACTED:github-token]' },
  { type: 'npm-token', label: 'npm token', re: /\bnpm_[A-Za-z0-9]{20,}\b/g, replace: () => '[REDACTED:npm-token]' },
  { type: 'aws-access-key', label: 'AWS access key id', re: /\bAKIA[0-9A-Z]{16}\b/g, replace: () => '[REDACTED:aws-access-key]' },
  { type: 'slack-token', label: 'Slack token', re: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g, replace: () => '[REDACTED:slack-token]' },
  { type: 'bearer-token', label: 'Bearer token', re: /\bBearer\s+[A-Za-z0-9._~+/=-]{12,}/gi, replace: () => 'Bearer [REDACTED:bearer-token]' },
  { type: 'url-userinfo', label: 'URL embedded credentials', re: /([a-z][a-z0-9+.-]*:\/\/)[^/\s:@]+:[^/\s@]+@/gi, replace: (_m, scheme) => `${scheme}[REDACTED:userinfo]@` },
  {
    type: 'generic-secret-assignment',
    label: 'password/secret/token assignment',
    re: /\b(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key)\s*([:=])\s*(["']?)([^\s"'`,;&]{6,})\3/gi,
    replace: (_m, key, sep, quote) => `${key}${sep}${quote}[REDACTED:secret]${quote}`,
  },
]

/** Scan and redact secrets; returns counts and never the raw values. */
export function redactText(input) {
  if (typeof input !== 'string' || input.length === 0) return { text: input ?? '', secrets: [] }
  let text = input
  const counts = new Map()
  for (const rule of SECRET_RULES) {
    text = text.replace(rule.re, (...args) => {
      counts.set(rule.type, (counts.get(rule.type) ?? 0) + 1)
      return rule.replace(...args)
    })
  }
  return {
    text,
    secrets: [...counts.entries()].map(([type, count]) => ({ type, count, label: SECRET_RULES.find((r) => r.type === type)?.label ?? type })),
  }
}

/** Count secret patterns without returning any value. */
export function scanSecrets(input) {
  return redactText(input).secrets
}

/** Redact secret patterns in an arbitrary JSON-serializable value (keys are kept). */
export function redactValue(value) {
  if (typeof value === 'string') {
    const { text, secrets } = redactText(value)
    return { value: text, secrets }
  }
  if (Array.isArray(value)) {
    const secrets = []
    const out = value.map((v) => {
      const r = redactValue(v)
      secrets.push(...r.secrets)
      return r.value
    })
    return { value: out, secrets }
  }
  if (value && typeof value === 'object') {
    const secrets = []
    const out = {}
    for (const [k, v] of Object.entries(value)) {
      const r = redactValue(v)
      secrets.push(...r.secrets)
      out[k] = r.value
    }
    return { value: out, secrets }
  }
  return { value, secrets: [] }
}

/** Single-line, trimmed, secret-redacted preview. */
export function preview(input, mode = 'standard', { maxOverride } = {}) {
  if (mode === 'strict') return undefined
  if (typeof input !== 'string' || input.length === 0) return ''
  const { text, secrets } = redactText(input)
  const limit = maxOverride ?? MAX_PREVIEW[mode] ?? MAX_PREVIEW.standard
  const flat = text.replace(/\s+/g, ' ').trim()
  return { text: flat.length > limit ? flat.slice(0, limit) + '…' : flat, secrets }
}

/** Redacted, single-line, length-limited scalar for summaries/targets. */
export function clip(input, max = 200) {
  if (input === null || input === undefined) return undefined
  const { text } = redactText(String(input))
  const flat = text.replace(/\s+/g, ' ').trim()
  return flat.length > max ? flat.slice(0, max) + '…' : flat
}

/** Redact URL query/userinfo for display; host extraction is separate. */
export function safeUrlDisplay(raw, max = 200) {
  if (typeof raw !== 'string') return undefined
  let s = raw
  try {
    const u = new URL(raw)
    s = `${u.protocol}//${u.host}${u.pathname}${u.search ? '?[REDACTED-QUERY]' : ''}`
  } catch {
    const { text } = redactText(raw)
    s = text
  }
  return clip(s, max)
}

export const REDACTION_MODES = ['strict', 'standard', 'full']
export const REDACTION_RULES = [
  'no-secrets: PEM keys, sk-* API keys, GitHub/npm/AWS/Slack/Bearer tokens, URL userinfo, generic password/token assignments replaced with [REDACTED:<type>]',
  'excerpt-length: strict=no content excerpts; standard=160 chars; full=600 chars (secrets still masked)',
  'tool-arguments: allowlisted summary fields only + sha256 of canonical raw arguments; raw arguments never written to timeline',
  'raw-snapshot: when --include-raw is used, source files are copied byte-for-byte and NOT redacted (handle as confidential)',
]
