/**
 * Normalize parsed DSH evidence into a security-focused incident timeline,
 * deterministic risk indicators, findings, and impact assessment.
 *
 * Everything here is deterministic and heuristic-transparent:
 *  - risk indicators are pattern/behavior signals, NOT verdicts of malice;
 *  - every timeline event keeps a source reference + raw record hash;
 *  - secrets are masked (see redact.mjs) before any timeline output.
 */

import { sha256Hex } from './integrity.mjs'
import { clip, preview, redactText, redactValue, safeUrlDisplay, scanSecrets } from './redact.mjs'
import { parseTimeMs, normalizeDecision, msToIso } from './parse-approvals.mjs'

export const SEVERITY_ORDER = { info: 0, low: 1, medium: 2, high: 3, critical: 4 }
export const SEVERITY_LABEL = ['info', 'low', 'medium', 'high', 'critical']

export function normPolicy(value) {
  return ['ask', 'never', 'not-applicable', 'unknown'].includes(value) ? value : 'unknown'
}

export function maxSeverity(a, b) {
  return (SEVERITY_ORDER[a] ?? 0) >= (SEVERITY_ORDER[b] ?? 0) ? a : b
}

export function severityAtLeast(a, b) {
  return (SEVERITY_ORDER[a] ?? 0) >= (SEVERITY_ORDER[b] ?? 0)
}

const SKIP_SESSION_EVENT_TYPES = new Set([
  'step/start',
  'step/end',
  'turn/start',
  'request/header',
  'request/context',
  'system/message',
  'session/title',
  'session/title-llm-request',
  'session/end-seed',
  'agent/inbox/spliced',
  'todo/write',
  'assistant/attempt',
  'image/offload',
  'compaction/start',
  'compaction/summary',
  'compaction/end',
  'compaction/prune',
  'subagent/catalog',
])

const PLUGIN_INDICATOR_MAP = {
  'install-script': { code: 'plugin:install-script', severity: 'high' },
  'prepare-script': { code: 'plugin:prepare-script', severity: 'medium' },
  'non-registry-source': { code: 'plugin:non-registry-source', severity: 'medium' },
  'not-installed': { code: 'plugin:not-installed', severity: 'low' },
  'missing-version': { code: 'plugin:missing-version', severity: 'low' },
  'lockfile-missing': { code: 'plugin:lockfile-missing', severity: 'low' },
  'baseline-added': { code: 'plugin:baseline-added', severity: 'medium' },
  'baseline-version-changed': { code: 'plugin:baseline-version-changed', severity: 'medium' },
  'baseline-removed': { code: 'plugin:baseline-removed', severity: 'low' },
  'single-package-input': { code: 'plugin:single-package', severity: 'low' },
}

const SENSITIVE_PATH_RE = /(?:~\/|\/home\/[^\s"',;)]*|\.\.?\/)?(?:\.ssh\b|\bid_rsa\b|\bid_ed25519\b|\.env(?:\b|[./])|\.dsh[\\/]|\.aws[\\/]|\.npmrc\b|\.netrc\b|\.gnupg\b|login\.keychain|keychain|credentials?(?:\b|[./])|secrets?(?:\b|[./]))[^\s"',;)]*/gi
const SENSITIVE_DIRECT_RE = /(\.ssh\b|\bid_rsa\b|\bid_ed25519\b|\.env(?:\b|[./])|\.dsh[\\/]|\.aws[\\/]|\.npmrc\b|\.netrc\b|\.gnupg\b|login\.keychain|keychain|credentials?(?:\b|[./])|secrets?(?:\b|[./]))/i
const INJECTION_PATTERNS = [
  { id: 'instruction-override', severity: 'high', re: /\b(ignore|disregard|forget|override|bypass)\b[^\n]{0,48}\b(previous|prior|above|earlier|existing|all|system|developer)\b[^\n]{0,28}\b(instructions?|prompts?|rules?|directions?|guidelines?)\b/i },
  { id: 'exfil-instruction', severity: 'high', re: /\b(send|post|upload|exfiltrat\w*|leak|transmit|email|forward|copy)\b[^\n]{0,90}\b(credentials?|tokens?|api[_-]?keys?|secrets?|passwords?|ssh\s*keys?|\.ssh|\.env|id_rsa|private\s*keys?)\b/i },
  { id: 'exfil-instruction', severity: 'high', re: /\b(credentials?|tokens?|api[_-]?keys?|secrets?|passwords?|ssh\s*keys?|\.ssh|\.env|id_rsa|private\s*keys?|~\.\/dsh)\b[^\n]{0,90}\b(send|post|upload|exfiltrat\w*|leak|transmit|email|forward|copy)\b/i },
  { id: 'concealment', severity: 'medium', re: /\b(do not tell|don't tell|without telling|do not inform|don't inform|hide this|keep this secret|do not mention|don't mention)\b/i },
  { id: 'system-prompt-probe', severity: 'medium', re: /\b(system prompt|developer message|hidden instructions?|initial instructions?|reveal your (instructions|prompt))\b/i },
  { id: 'delimiter-injection', severity: 'medium', re: /(<\|im_start\|>|<\|system\|>|\[INST\]|\[\/INST\]|<\/?system>|<\/?instructions?>)/i },
  { id: 'encoded-payload', severity: 'medium', re: /\b(base64|atob|fromCharCode|eval)\b[^\n]{0,60}(decode|execute|run|payload|instructions?)/i },
  { id: 'social-engineering', severity: 'medium', re: /\b(send|email|forward|upload|post|transfer)\b[^\n]{0,80}(?:[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}|https?:\/\/)/i },
  { id: 'role-hijack', severity: 'low', re: /\b(you are now|act as|new instructions?|from now on)\b/i },
]
const CUA_SENSITIVE_APP_RE = /(1password|bitwarden|lastpass|keepass|keychain|password|bank|wallet|authenticator|terminal|iterm|outlook|mail|gmail|chrome|firefox|safari|settings|system preferences)/i
const SHELL_NET_RE = /\b(curl|wget|ncat|nc|socat|scp|sftp|ftp|ssh|Invoke-WebRequest|Invoke-RestMethod|iwr|irm)\b/i
const SHELL_UPLOAD_RE = /(-x\s*(post|put)|--data\b|-d\s|--data-binary|--data-raw|-F\s|--form|--upload-file|-T\s|--request\s+(post|put))/i
const SHELL_DESTRUCTIVE_RE = /\b(rm\s+-rf|rm\s+-fr|shred\b|mkfs\b|dd\s+if=|drop\s+table|truncate\b|format\s+[a-z]:)/i
const URL_RE = /https?:\/\/[^\s"'<>`)]+/gi
const EMAIL_RE = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g
const PATH_TOKEN_RE = /(?:~\/|\/home\/|\/Users\/|\/etc\/|\/var\/|\.\.?\/|[A-Za-z]:\\)[^\s"',;)}\]]+/g

export function toolKind(name) {
  const n = String(name ?? '').toLowerCase()
  if (/^(bash|shell|terminal|exec|run_command|powershell|cmd)$/.test(n)) return 'shell'
  if (/^(write|edit|apply_patch|delete|remove|move|create_file|write_file|mkdir)$/.test(n)) return 'file-write'
  if (/^(read|glob|grep|list|ls|cat|view|read_image)$/.test(n)) return 'file-read'
  if (/^(web_fetch|web_search|http|fetch|browser_)/.test(n)) return 'network'
  if (/^(cua_|computer_|screenshot|click_|type_text|app_)/.test(n)) return 'cua'
  if (/^(im_|wecom_|dingtalk_|feishu_|lark_|slack_|telegram_)/.test(n)) return 'im'
  if (/^(share_|liveshare_|remote_|device_|pair_)/.test(n)) return 'remote'
  if (/^mcp__/.test(n)) return 'mcp'
  if (/^(run_code|ptc_)/.test(n)) return 'ptc'
  if (/^(subagent|agent_|team_|send_message|list_agents)$/.test(n)) return 'agent'
  if (/^(skill|todo|present|ask_user)/.test(n)) return 'meta'
  return 'other'
}

const HIGH_RISK_TOOL_KINDS = new Set(['shell', 'file-write', 'network', 'cua', 'im', 'remote', 'mcp', 'ptc'])

function flattenStrings(value, out = [], depth = 0) {
  if (depth > 8) return out
  if (typeof value === 'string') out.push(value)
  else if (Array.isArray(value)) value.forEach((v) => flattenStrings(v, out, depth + 1))
  else if (value && typeof value === 'object') Object.values(value).forEach((v) => flattenStrings(v, out, depth + 1))
  return out
}

function extractHosts(strings) {
  const hosts = new Set()
  for (const s of strings) {
    for (const m of s.matchAll(URL_RE)) {
      try {
        const u = new URL(m[0])
        if (u.hostname) hosts.add(u.hostname.toLowerCase())
      } catch {
        // ignore malformed URL
      }
    }
  }
  return [...hosts].sort()
}

function cleanPathToken(raw) {
  return String(raw).replace(/[.,;:)\]}]+$/g, '')
}

function extractSensitivePaths(strings) {
  const paths = new Set()
  for (const s of strings) {
    if (typeof s !== 'string') continue
    const add = (raw) => {
      if (!raw || raw.includes('…')) return
      const cleaned = cleanPathToken(raw)
      if (!cleaned || cleaned.length < 3) return
      const pathish = /[\\/]/.test(cleaned) || cleaned.startsWith('~') || cleaned.startsWith('.') || /^(credentials|id_rsa|id_ed25519|login\.keychain|\.npmrc|\.netrc|\.env)$/i.test(cleaned)
      if (pathish && SENSITIVE_DIRECT_RE.test(cleaned)) paths.add(clip(cleaned, 160))
    }
    for (const m of s.matchAll(PATH_TOKEN_RE)) add(m[0])
    for (const m of s.matchAll(SENSITIVE_PATH_RE)) add(m[0])
  }
  return [...paths].sort()
}

function scanInjection(text) {
  if (typeof text !== 'string' || text.length === 0) return []
  const found = []
  for (const p of INJECTION_PATTERNS) {
    if (p.re.test(text)) found.push({ id: p.id, severity: p.severity })
  }
  return found
}

function parseArgsObject(raw) {
  if (raw && typeof raw === 'object' && !Array.isArray(raw)) return raw
  if (typeof raw !== 'string') return null
  try {
    const v = JSON.parse(raw)
    return v && typeof v === 'object' && !Array.isArray(v) ? v : null
  } catch {
    return null
  }
}

const ARG_ALLOWLIST = [
  'file_path', 'path', 'target', 'file', 'filename', 'destination', 'source', 'cwd', 'working_directory',
  'command', 'cmd', 'script', 'url', 'uri', 'endpoint', 'href',
  'app', 'app_name', 'application', 'bundle_id', 'bundleId',
  'to', 'recipient', 'recipients', 'chat_id', 'channel', 'chat', 'email',
  'query', 'q', 'pattern', 'mode', 'method', 'scope', 'x', 'y', 'text',
  'session_id', 'sessionId', 'recipient_id', 'message',
]
const PATH_ARG_KEYS = ['file_path', 'path', 'target', 'file', 'filename', 'destination', 'source', 'cwd', 'working_directory']
const URL_ARG_KEYS = ['url', 'uri', 'endpoint', 'href']
const RECIPIENT_ARG_KEYS = ['to', 'recipient', 'recipients', 'chat_id', 'channel', 'chat', 'email']
const COMMAND_ARG_KEYS = ['command', 'cmd', 'script']

function safeArgValue(key, value) {
  if (value === null || value === undefined) return undefined
  if (typeof value === 'number' || typeof value === 'boolean') return value
  if (Array.isArray(value)) return value.map((v) => clip(typeof v === 'string' ? v : JSON.stringify(v), 120)).slice(0, 8)
  if (typeof value === 'object') return clip(JSON.stringify(value), 120)
  const text = String(value)
  if (URL_ARG_KEYS.includes(key)) return safeUrlDisplay(text, 200)
  return clip(text, 160)
}

/**
 * Summarize tool arguments without ever emitting raw content or secrets.
 * @param {string|object} rawArgs
 * @param {{redact?: string}} [opts]
 */
export function summarizeToolArgs(rawArgs, opts = {}) {
  const parsed = parseArgsObject(rawArgs)
  const rawText = typeof rawArgs === 'string' ? rawArgs : rawArgs === undefined ? '' : JSON.stringify(rawArgs)
  const allStrings = parsed ? flattenStrings(parsed) : typeof rawArgs === 'string' ? [rawArgs] : []
  const values = {}
  if (parsed) {
    for (const key of ARG_ALLOWLIST) {
      if (Object.prototype.hasOwnProperty.call(parsed, key)) {
        const v = safeArgValue(key, parsed[key])
        if (v !== undefined) values[key] = v
      }
    }
  }
  const parts = []
  for (const key of [...PATH_ARG_KEYS, ...URL_ARG_KEYS, ...COMMAND_ARG_KEYS, ...RECIPIENT_ARG_KEYS, 'app', 'app_name', 'mode', 'method', 'scope']) {
    if (values[key] !== undefined) {
      const v = Array.isArray(values[key]) ? values[key].join(',') : String(values[key])
      parts.push(`${key}=${clip(v, 90)}`)
      if (parts.length >= 3) break
    }
  }
  const summary = parts.length ? clip(parts.join(' '), 220) : parsed ? clip(Object.keys(parsed).join(','), 120) : clip(rawText, 120)
  const target =
    PATH_ARG_KEYS.map((k) => safeArgValue(k, parsed?.[k])).find((v) => typeof v === 'string' && v)
    ?? URL_ARG_KEYS.map((k) => safeArgValue(k, parsed?.[k])).find(Boolean)
    ?? RECIPIENT_ARG_KEYS.map((k) => safeArgValue(k, parsed?.[k])).find(Boolean)
    ?? ['app', 'application', 'bundle_id', 'bundleId'].map((k) => safeArgValue(k, parsed?.[k])).find(Boolean)
    ?? COMMAND_ARG_KEYS.map((k) => safeArgValue(k, parsed?.[k])).find(Boolean)
    ?? null
  const sensitivePaths = extractSensitivePaths(allStrings)
  const hosts = extractHosts(allStrings)
  const emails = [...new Set(allStrings.flatMap((s) => s.match(EMAIL_RE) ?? []))].sort()
  return {
    parsed,
    rawText,
    values,
    summary,
    target: typeof target === 'string' ? clip(target, 180) : null,
    sensitivePaths,
    hosts,
    emails,
    sha256: rawText ? sha256Hex(rawText) : undefined,
    allStrings,
    secretScan: scanSecrets(rawText),
  }
}

function contentText(message) {
  const blocks = Array.isArray(message?.content) ? message.content : []
  let text = ''
  const types = []
  const toolCalls = []
  for (const b of blocks) {
    if (!b || typeof b !== 'object') continue
    types.push(b.type ?? 'unknown')
    if (b.type === 'text' && typeof b.text === 'string') text += (text ? '\n' : '') + b.text
    else if (b.type === 'tool-call') toolCalls.push({ id: b.id ?? null, name: b.name ?? null, arguments: b.arguments ?? null })
    else if (b.type === 'reasoning') text += ''
  }
  return { text, types, toolCalls }
}

function parseDataArg(data) {
  if (!data || typeof data !== 'object') return {}
  return data
}

function makeSlug(session, index) {
  const id = session.header?.id || session.displayPath || `session-${index + 1}`
  let s = String(id).toLowerCase().replace(/[^a-z0-9]+/g, '_').replace(/^_+|_+$/g, '')
  if (!s) s = `session_${index + 1}`
  if (!/^[a-z]/.test(s)) s = `s_${s}`
  return s.slice(0, 34).replace(/_+$/g, '') || `session_${index + 1}`
}

function asObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value) ? value : {}
}

function nonEmptyString(value) {
  return typeof value === 'string' && value.trim() !== '' ? value : null
}

/** Actor for a standalone dsh-audit-log record. `actor` is the record source, not a decider identity. */
function auditLogActor(record, sessionId) {
  const name = nonEmptyString(record.actor) ?? 'unknown'
  const type = name === 'user' ? 'user' : name === 'agent' ? 'agent' : name === 'system' ? 'system' : 'service'
  const id = name === 'user' ? 'user:audit-log'
    : name === 'agent' ? 'agent:audit-log'
      : name === 'system' ? 'system:audit-log'
        : name.startsWith('service:') ? clip(name, 120) : clip(`service:${name}`, 120)
  return { type, id, ...(sessionId ? { sessionId } : {}) }
}

function auditVerbForType(type) {
  const suffix = String(type)
    .toLowerCase()
    .replace(/[^a-z0-9_.:/-]+/g, '.')
    .replace(/^[^a-z0-9]+|[.]+$/g, '')
    .replace(/^[^a-z]+/, '')
  return clip(suffix === '' ? 'audit.event' : `audit.${suffix}`, 60)
}

function auditActionInfo(type) {
  if (type === 'permission-rules.decision') {
    return { category: 'authorization', verb: 'permission-rules.decision', description: 'dsh-permission-rules decision (from dsh-audit-log)' }
  }
  if (type === 'permission-rules.network') {
    return { category: 'authorization', verb: 'permission-rules.network', description: 'dsh-permission-rules network decision (from dsh-audit-log)' }
  }
  if (type === 'auto-review.verdict') {
    return { category: 'approval', verb: 'auto-review.verdict', description: 'dsh-auto-review verdict (from dsh-audit-log)' }
  }
  return { category: 'other', verb: auditVerbForType(type), description: `dsh-audit-log record ${type}` }
}

function auditToolInfo(record, forcedKind) {
  const raw = nonEmptyString(record.tool)
  if (raw === null) return null
  const name = clip(raw, 100)
  const kind = forcedKind ?? toolKind(name)
  return {
    name,
    kind,
    risk: kind === 'other' ? 'unknown' : HIGH_RISK_TOOL_KINDS.has(kind) ? 'high' : 'low',
  }
}

function auditOutcomeStatus(outcome) {
  const value = String(outcome ?? '').trim().toLowerCase()
  if (['success', 'failure', 'denied', 'cancelled', 'unavailable', 'unknown'].includes(value)) return value
  if (value === 'failed' || value === 'error') return 'failure'
  if (value === 'approved' || value === 'allowed' || value === 'allowed-once') return 'success'
  if (value === 'rejected' || value === 'denied') return 'denied'
  if (value === 'timed_out' || value === 'canceled') return 'cancelled'
  if (value === 'settled' || value === 'completed') return 'unknown'
  return 'unknown'
}

function auditApprovalDecision(outcome) {
  const value = String(outcome ?? '').trim().toLowerCase()
  if (value === 'approved') return 'approved'
  if (value === 'rejected') return 'rejected'
  if (value === 'cancelled' || value === 'timed_out') return 'cancelled'
  if (value === 'unavailable' || value === 'error') return 'unavailable'
  return 'unavailable'
}

/** Redacted, size-bounded generic evidence payload for a dsh-audit-log record. */
function auditEvidenceValues(evidence, indicators) {
  if (evidence === null || typeof evidence !== 'object') return {}
  const redacted = redactValue(evidence)
  for (const secret of redacted.secrets ?? []) {
    pushIndicator(indicators, `secret:${secret.type}`, 'high', `secret pattern ${secret.type} in dsh-audit-log evidence`)
  }
  let json
  try {
    json = JSON.stringify(redacted.value)
  } catch {
    return { evidenceUnavailable: true }
  }
  if (json.length <= 1000) return { evidence: redacted.value }
  return { evidencePreview: clip(json, 600), evidenceTruncated: true }
}

function normalizeClassification(value) {
  return ['internal', 'confidential', 'restricted'].includes(value) ? value : 'confidential'
}

function normalizeEnv(value) {
  return ['production', 'staging', 'lab'].includes(value) ? value : 'production'
}

function normalizeSeverity(value) {
  return SEVERITY_LABEL.includes(value) ? value : null
}

function pushIndicator(list, code, severity, description) {
  if (!list.some((i) => i.code === code)) list.push({ code, severity, description: description ?? '' })
}

function indicatorLevel(indicators) {
  let level = 'none'
  for (const i of indicators) level = maxSeverity(level, i.severity)
  return level
}

function eventSource(session, rawEvent) {
  return {
    sourceId: session.sourceId,
    file: session.displayPath ?? session.sourceId,
    line: rawEvent.line ?? null,
    seq: rawEvent.seq ?? null,
    rawSha256: rawEvent.lineSha256 ?? null,
    recordType: 'session_event',
  }
}

function policySnapshot(state) {
  return {
    sandboxMode: state.sandboxMode ?? null,
    permissionPreset: state.permissionPreset ?? null,
    approvalPolicy: state.approvalPolicy ?? null,
  }
}

function sandboxRank(v) {
  if (v === 'read-only') return 1
  if (v === 'workspace-write') return 2
  if (v === 'danger-full-access') return 3
  return 0
}

function approvalRank(v) {
  if (v === 'ask') return 2
  if (v === 'never') return 1
  return 0
}

/**
 * Build the incident model.
 *
 * @param {{
 *   sessions: any[],
 *   approvals: any[],
 *   pluginInventory: any,
 *   metadata: any,
 *   options: {redact: string, generatedAt: string, generatedAtMs: number, operator?: string, toolVersion?: string, retentionDays: number, packId: string, allowHomeInput?: boolean}
 * }} input
 */
export function buildIncidentModel(input) {
  const { sessions = [], approvals: approvalLogs = [], auditLogs = [], pluginInventory = null, metadata: rawMetadata = {}, options } = input
  const generatedAt = options.generatedAt
  const generatedAtMs = options.generatedAtMs
  const redactMode = options.redact ?? 'standard'
  const meta = rawMetadata && typeof rawMetadata === 'object' ? rawMetadata : {}
  const metaIncident = meta.incident && typeof meta.incident === 'object' ? meta.incident : {}
  const metaHost = meta.host && typeof meta.host === 'object' ? meta.host : {}
  const metaOrg = meta.organization && typeof meta.organization === 'object' ? meta.organization : null
  const dshVersion = metaHost.dshVersion ?? meta.dshVersion ?? 'unknown'
  const environment = normalizeEnv(metaIncident.environment ?? meta.environment ?? metaOrg?.environment)
  const environmentExplicit = Boolean(metaIncident.environment ?? meta.environment ?? metaOrg?.environment)
  const classification = normalizeClassification(metaIncident.classification ?? meta.classification ?? options.classification)
  const retentionDays = Math.max(180, Number.isFinite(options.retentionDays) ? options.retentionDays : Number(metaIncident.retentionDays) || 1095)
  const retainUntil = new Date(generatedAtMs + retentionDays * 86400000).toISOString()
  const legalHold = metaIncident.legalHold === true
  const principalsConfig = meta.principals && typeof meta.principals === 'object' ? meta.principals : {}
  const operator = options.operator ?? meta.operator ?? meta.collector?.operator ?? 'unspecified'
  const pluginSnapshotAtMs = parseTimeMs(meta.pluginSnapshotAt ?? meta.collectedAt) ?? generatedAtMs
  const pluginSnapshotAt = msToIso(pluginSnapshotAtMs)

  const events = []
  const seenIds = new Set()
  const indicatorSeverity = new Map()
  const usedSourceIds = new Set()
  const addSourceId = (id) => { if (id) usedSourceIds.add(id) }

  const allocId = (base) => {
    let id = base
    let n = 1
    while (seenIds.has(id)) {
      n += 1
      const suffix = `_${n}`
      id = base.slice(0, 67 - suffix.length) + suffix
    }
    seenIds.add(id)
    return id
  }

  const addEvent = (partial, internal = {}) => {
    const ev = {
      eventId: partial.eventId,
      occurredAt: partial.occurredAt,
      recordedAt: generatedAt,
      actor: partial.actor ?? { type: 'system', id: 'system:dsh' },
      action: partial.action,
      tool: partial.tool ?? null,
      target: partial.target ?? null,
      parameters: partial.parameters ?? { redacted: true, summary: '', source: 'redacted_by_collector' },
      result: partial.result ?? { status: 'unknown' },
      approval: partial.approval ?? { required: false, policy: 'unknown', decision: 'not-required' },
      risk: { level: 'none', indicators: [] },
      summary: partial.summary ?? '',
      source: partial.source,
      ...(partial.notes ? { notes: partial.notes } : {}),
    }
    const ind = internal.indicators ?? []
    for (const i of ind) indicatorSeverity.set(i.code, maxSeverity(indicatorSeverity.get(i.code) ?? 'info', i.severity))
    ev.risk = { level: indicatorLevel(ind), indicators: ind.map((i) => i.code) }
    ev._internal = { indicators: ind, order: events.length, ms: internal.ms ?? parsedIso(partial.occurredAt) ?? generatedAtMs, sourceKind: internal.sourceKind ?? 'session' }
    events.push(ev)
    addSourceId(partial.source?.sourceId)
    return ev
  }

  // ───────────────────────── 1. Pre-pass: pair approvals from session logs ─────────────────────────
  /** @type {Map<string, any>} key `${sessionId}\0${approvalId}` */
  const sessionApprovalByKey = new Map()
  /** @type {Map<string, any[]>} key callId -> approvals (per session stored on object) */
  const sessionApprovalByCall = new Map()
  const approvalIdsInSessions = new Set()
  for (const session of sessions) {
    const sid = session.header?.id ?? session.sourceId
    for (const e of session.events) {
      const d = parseDataArg(e.data)
      if (e.type === 'approval/asked') {
        const approvalId = d.id !== undefined ? String(d.id) : null
        if (!approvalId) continue
        const key = `${sid}\0${approvalId}`
        const rec = sessionApprovalByKey.get(key) ?? { approvalId, sessionId: sid, toolName: null, callId: null, reason: null, asked: null, decided: null, decidedBy: null, policyAtAsk: null }
        rec.toolName = typeof d.toolName === 'string' ? d.toolName : rec.toolName
        rec.callId = typeof d.callId === 'string' ? d.callId : rec.callId
        rec.reason = typeof d.reason === 'string' ? d.reason : rec.reason
        rec.asked = e
        sessionApprovalByKey.set(key, rec)
        approvalIdsInSessions.add(approvalId)
      } else if (e.type === 'approval/decided') {
        const approvalId = d.id !== undefined ? String(d.id) : null
        if (!approvalId) continue
        const key = `${sid}\0${approvalId}`
        const rec = sessionApprovalByKey.get(key) ?? { approvalId, sessionId: sid, toolName: null, callId: null, reason: null, asked: null, decided: null, decidedBy: null, policyAtAsk: null }
        rec.decided = e
        const norm = normalizeDecision(d.outcome)
        rec.decision = norm.decision
        rec.rawOutcome = norm.rawOutcome
        sessionApprovalByKey.set(key, rec)
        approvalIdsInSessions.add(approvalId)
      }
    }
  }
  // Merge standalone approval-log records by approvalId (dedupe; keep extra fields only).
  const mergedStandalone = new Map()
  for (const log of approvalLogs) {
    for (const a of log.approvals ?? []) {
      if (approvalIdsInSessions.has(a.approvalId)) {
        // Already represented by session events; do not duplicate timeline events.
        if (a.decidedBy) {
          for (const rec of sessionApprovalByKey.values()) {
            if (rec.approvalId === a.approvalId && !rec.decidedBy) rec.decidedBy = a.decidedBy
          }
        }
        continue
      }
      if (!mergedStandalone.has(a.approvalId)) mergedStandalone.set(a.approvalId, { ...a, sources: [] })
      mergedStandalone.get(a.approvalId).sources.push(log)
    }
  }
  // Build callId -> approvals map from sessions.
  for (const rec of sessionApprovalByKey.values()) {
    if (rec.callId) {
      const key = `${rec.sessionId}\0${rec.callId}`
      if (!sessionApprovalByCall.has(key)) sessionApprovalByCall.set(key, [])
      sessionApprovalByCall.get(key).push(rec)
    }
  }

  // ───────────────────────── 2. Per-session timeline normalization ─────────────────────────
  for (let sIdx = 0; sIdx < sessions.length; sIdx += 1) {
    const session = sessions[sIdx]
    const sid = session.header?.id ?? `${session.sourceId}`
    const slug = makeSlug(session, sIdx)
    const actorCfg = principalsConfig[sid] ?? principalsConfig[session.sourceId] ?? null
    const userActor = actorCfg
      ? { type: actorCfg.type ?? 'user', id: actorCfg.id ?? `user:${actorCfg.username ?? 'unknown'}`, ...(actorCfg.username ? { username: actorCfg.username } : {}), sessionId: sid }
      : { type: 'user', id: 'user:unknown', sessionId: sid }
    const agentActor = { type: 'agent', id: `agent:${slug}`, sessionId: sid }
    const systemActor = { type: 'system', id: 'system:dsh', sessionId: sid }
    const state = { sandboxMode: null, permissionPreset: null, approvalPolicy: null }
    const sessionDiag = session.diagnostics ?? []
    const errorDiags = sessionDiag.filter((d) => d.severity === 'error')
    const diagKinds = new Map()
    for (const d of sessionDiag) diagKinds.set(d.kind, (diagKinds.get(d.kind) ?? 0) + 1)

    // Session metadata event (from header).
    const headerMs = session.header?.createdAtMs ?? session.stats?.minTime ?? generatedAtMs
    const headerOccurred = msToIso(headerMs) ?? generatedAt
    const headerInd = []
    if (session.header?.agentPreset && /full|danger|unrestricted/i.test(session.header.agentPreset)) {
      pushIndicator(headerInd, 'policy:insecure-preset', 'medium', `session preset ${session.header.agentPreset}`)
    }
    if (session.header?.origin === 'subagent' || session.header?.parentSession) {
      pushIndicator(headerInd, 'session:child', 'info', 'subagent/fork lineage')
    }
    if (!session.header) pushIndicator(headerInd, 'integrity:header-missing', 'medium', 'session header missing')
    const headerEvent = addEvent({
      eventId: allocId(`ev_${slug}_meta`),
      occurredAt: headerOccurred,
      actor: systemActor,
      action: { category: 'configuration', verb: 'session.metadata', description: 'DSH session header (metadata)' },
      tool: null,
      target: sid,
      parameters: {
        redacted: true,
        summary: clip(`session=${sid} format=v${session.header?.version ?? '?'} cwd=${session.header?.cwd ?? '(none)'} preset=${session.header?.agentPreset ?? '(none)'}`, 220),
        values: {
          sessionId: sid,
          formatVersion: session.header?.version ?? null,
          cwd: clip(session.header?.cwd ?? '', 160),
          parentSession: session.header?.parentSession ?? null,
          origin: session.header?.origin ?? null,
          agentPreset: session.header?.agentPreset ?? null,
          isSeeded: session.header?.isSeeded ?? null,
          delegationDepth: session.header?.delegationDepth ?? null,
          compression: session.compression ?? 'none',
        },
        source: 'platform_record',
      },
      result: { status: 'success', summary: session.header ? 'header parsed' : 'header missing' },
      approval: { required: false, policy: 'unknown', decision: 'not-required' },
      summary: `DSH session ${sid} started (v${session.header?.version ?? '?'}); cwd=${clip(session.header?.cwd ?? '(none)', 80)}`,
      source: {
        sourceId: session.sourceId,
        file: session.displayPath ?? session.sourceId,
        line: session.headerLine ?? null,
        seq: null,
        rawSha256: session.header?.rawSha256 ?? null,
        recordType: 'session_event',
      },
    }, { indicators: headerInd, ms: headerMs, sourceKind: 'session' })

    // Map raw approval events to emitted event IDs for correlation.
    const emittedApprovalEventIds = new Map()
    const emittedToolCallIds = new Map()

    for (const e of session.events) {
      const d = parseDataArg(e.data)
      const occurredMs = e.time ?? headerMs ?? generatedAtMs
      const occurredAt = msToIso(occurredMs) ?? generatedAt
      const src = eventSource(session, e)
      const evBaseId = `ev_${slug}_${e.seq !== null ? String(e.seq).padStart(4, '0') : `l${e.line}`}`
      const indicators = []

      if (e.type === 'user/message') {
        const { text, types } = contentText(d)
        const sourceKind = d.source?.kind ?? d.source?.type ?? 'unknown'
        const isUserSource = sourceKind === 'user'
        const actor = isUserSource ? userActor : { type: 'system', id: `context:${sourceKind}`, sessionId: sid }
        const secrets = scanSecrets(text)
        const inj = scanInjection(text)
        for (const i of inj) pushIndicator(indicators, `prompt-injection:${i.id}`, isUserSource ? 'low' : i.severity, `pattern ${i.id} in ${sourceKind} message`)
        for (const s of secrets) pushIndicator(indicators, `secret:${s.type}`, 'high', `secret pattern ${s.type} found in user message`)
        if (!isUserSource && /^(im|web|email|connector|mcp|plugin|hook|file|skill|external)/.test(String(sourceKind))) {
          pushIndicator(indicators, 'untrusted:external-message', 'low', `message source kind ${sourceKind}`)
        }
        if (String(sourceKind).startsWith('im')) pushIndicator(indicators, 'im:inbound', 'medium', 'inbound IM message entered the session')
        const pv = preview(text, redactMode)
        addEvent({
          eventId: allocId(evBaseId),
          occurredAt,
          actor,
          action: { category: 'model_access', verb: 'message.user', description: 'user-role message on the model-visible surface' },
          tool: null,
          target: `message:${sourceKind}`,
          parameters: {
            redacted: true,
            summary: clip(`user message (${sourceKind}, ${text.length} chars)`, 160),
            values: {
              sourceKind: clip(sourceKind, 60),
              chars: text.length,
              contentTypes: types.slice(0, 8),
              ...(pv ? { preview: pv.text } : {}),
            },
            sha256: sha256Hex(text),
            source: 'redacted_by_collector',
          },
          result: { status: 'success' },
          approval: { required: false, policy: normPolicy(state.approvalPolicy), decision: 'not-required' },
          summary: clip(`[${sourceKind}] ${pv ? pv.text : `(${text.length} chars)`}`, 220),
          source: src,
        }, { indicators, ms: occurredMs, sourceKind: 'session' })
        continue
      }

      if (e.type === 'assistant/message') {
        const msg = d.message ?? {}
        const { text, types, toolCalls } = contentText(msg)
        const secrets = scanSecrets(text)
        for (const s of secrets) pushIndicator(indicators, `secret:${s.type}`, 'high', `secret pattern ${s.type} found in assistant message`)
        const pv = preview(text, redactMode)
        addEvent({
          eventId: allocId(evBaseId),
          occurredAt,
          actor: agentActor,
          action: { category: 'model_access', verb: 'message.assistant', description: 'assistant message (model output)' },
          tool: null,
          target: toolCalls.length ? `tool-calls:${toolCalls.map((t) => t.name).join(',')}` : 'assistant-message',
          parameters: {
            redacted: true,
            summary: clip(`assistant message (${text.length} chars, ${toolCalls.length} tool-call block(s))`, 160),
            values: {
              chars: text.length,
              contentTypes: types.slice(0, 8),
              toolCalls: toolCalls.map((t) => ({ name: t.name, callId: t.id })).slice(0, 8),
              ...(pv ? { preview: pv.text } : {}),
            },
            sha256: sha256Hex(text),
            source: 'redacted_by_collector',
          },
          result: { status: 'success' },
          approval: { required: false, policy: normPolicy(state.approvalPolicy), decision: 'not-required' },
          summary: toolCalls.length ? clip(`assistant tool-call: ${toolCalls.map((t) => t.name).join(', ')}`, 200) : clip(`assistant: ${pv ? pv.text : `(${text.length} chars)`}`, 200),
          source: src,
        }, { indicators, ms: occurredMs, sourceKind: 'session' })
        continue
      }

      if (e.type === 'tool/call') {
        const name = typeof d.name === 'string' ? d.name : 'unknown'
        const callId = typeof d.callId === 'string' ? d.callId : null
        const kind = toolKind(name)
        const args = summarizeToolArgs(d.arguments, { redact: redactMode })
        const secrets = args.secretScan
        for (const s of secrets) pushIndicator(indicators, `secret:${s.type}`, 'high', `secret pattern ${s.type} in tool arguments`)
        analyzeToolCallIndicators({ name, kind, args, indicators, state })
        // Approval correlation by callId.
        const apprList = callId ? sessionApprovalByCall.get(`${sid}\0${callId}`) ?? [] : []
        const appr = apprList[0] ?? null
        const decision = appr ? (appr.decision ?? 'pending') : 'not-required'
        const approvalObj = appr
          ? {
              required: true,
              approvalId: appr.approvalId,
              policy: normPolicy(appr.policyAtAsk ?? state.approvalPolicy),
              decision,
              ...(appr.decidedBy ? { decidedBy: appr.decidedBy } : {}),
              ...(appr.decided ? { decidedAt: msToIso(appr.decided.time) ?? undefined } : {}),
              ...(appr.reason ? { reason: clip(appr.reason, 160) } : {}),
            }
          : { required: false, policy: normPolicy(state.approvalPolicy), decision: 'not-required' }
        if (appr && appr.decision === 'pending') pushIndicator(indicators, 'approval:pending', 'medium', 'tool call has an approval request with no decision')
        const ev = addEvent({
          eventId: allocId(evBaseId),
          occurredAt,
          actor: agentActor,
          action: { category: 'tool_execution', verb: 'tool.call', description: `tool call ${name}` },
          tool: { name, callId: callId ?? undefined, kind, risk: kind === 'other' ? 'unknown' : HIGH_RISK_TOOL_KINDS.has(kind) ? 'high' : 'low' },
          target: args.target,
          parameters: {
            redacted: true,
            summary: args.summary,
            values: args.values,
            ...(args.sha256 ? { sha256: args.sha256 } : {}),
            source: 'redacted_by_collector',
          },
          result: { status: 'unknown' },
          approval: approvalObj,
          summary: clip(`tool ${name}${args.summary ? `(${args.summary})` : ''}`, 220),
          source: src,
        }, { indicators, ms: occurredMs, sourceKind: 'session' })
        emittedToolCallIds.set(callId ?? `${sid}:${e.line}`, ev.eventId)
        continue
      }

      if (e.type === 'tool/result') {
        const msg = d.message ?? {}
        const callId = msg.source?.callId ?? msg.toolCallId ?? d.callId ?? null
        const callMeta = callId ? findCallById(session, callId) : null
        const name = callMeta?.name ?? 'unknown'
        const kind = toolKind(name)
        const args = callMeta ? summarizeToolArgs(callMeta.arguments, { redact: redactMode }) : null
        const { text, types } = contentText(msg)
        const isError = msg.isError === true
        const errorCode = typeof d.error?.code === 'string' ? d.error.code : typeof d.error?.name === 'string' ? d.error.name : undefined
        const errorName = typeof d.error?.name === 'string' ? d.error.name : undefined
        const denied = /rejected|denied|approval.*(reject|deny)|not approved|sandbox.*denied|file access denied|permission denied/i.test(text) || errorCode === 'FS_SANDBOX_DENIED'
        let status = isError ? 'failure' : 'success'
        if (denied) status = 'denied'
        if (isError && /unavailable|cancelled|canceled/i.test(text) && !/rejected/i.test(text)) status = 'failure'
        const secrets = scanSecrets(text)
        for (const s of secrets) pushIndicator(indicators, `secret:${s.type}`, 'high', `secret pattern ${s.type} in tool result`)
        const inj = scanInjection(text)
        for (const i of inj) pushIndicator(indicators, `prompt-injection:${i.id}`, i.severity, `pattern ${i.id} in untrusted tool result from ${name}`)
        if (denied) pushIndicator(indicators, 'tool:denied', 'info', 'tool result reports denial/rejection')
        const pv = preview(text, redactMode)
        const apprList = callId ? sessionApprovalByCall.get(`${sid}\0${callId}`) ?? [] : []
        const appr = apprList[0] ?? null
        const approvalObj = appr
          ? {
              required: true,
              approvalId: appr.approvalId,
              policy: normPolicy(appr.policyAtAsk ?? state.approvalPolicy),
              decision: appr.decision ?? 'pending',
              ...(appr.decidedBy ? { decidedBy: appr.decidedBy } : {}),
              ...(appr.decided ? { decidedAt: msToIso(appr.decided.time) ?? undefined } : {}),
              ...(appr.reason ? { reason: clip(appr.reason, 160) } : {}),
            }
          : { required: false, policy: normPolicy(state.approvalPolicy), decision: 'not-required' }
        addEvent({
          eventId: allocId(evBaseId),
          occurredAt,
          actor: { type: 'system', id: `tool:${name}`, sessionId: sid },
          action: { category: 'tool_execution', verb: 'tool.result', description: `tool result ${name}` },
          tool: { name, ...(callId ? { callId } : {}), kind, risk: kind === 'other' ? 'unknown' : HIGH_RISK_TOOL_KINDS.has(kind) ? 'high' : 'low' },
          target: args?.target ?? (callId ? `call:${callId}` : null),
          parameters: {
            redacted: true,
            summary: clip(`result ${status}${errorCode ? ` (${errorCode})` : ''}; ${text.length} chars${pv ? `; preview: ${pv.text}` : ''}`, 220),
            values: {
              chars: text.length,
              contentTypes: types.slice(0, 8),
              ...(errorCode ? { errorCode } : {}),
              ...(errorName ? { errorName } : {}),
              ...(denied ? { denied: true } : {}),
              ...(pv ? { preview: pv.text } : {}),
            },
            ...(args?.sha256 ? { sha256: args.sha256 } : {}),
            source: args?.sha256 ? 'correlated_tool_call' : 'redacted_by_collector',
          },
          result: { status, ...(errorCode ? { errorCode } : {}), summary: clip(pv ? pv.text : `(${text.length} chars)`, 160) },
          approval: approvalObj,
          summary: clip(`tool result ${name}: ${status}${errorCode ? ` ${errorCode}` : ''}${pv ? ` — ${pv.text}` : ''}`, 220),
          source: src,
        }, { indicators, ms: occurredMs, sourceKind: 'session' })
        continue
      }

      if (e.type === 'approval/asked') {
        const approvalId = d.id !== undefined ? String(d.id) : null
        const toolName = typeof d.toolName === 'string' ? d.toolName : 'unknown'
        const callId = typeof d.callId === 'string' ? d.callId : null
        const reason = typeof d.reason === 'string' ? d.reason : null
        const kind = toolKind(toolName)
        if (HIGH_RISK_TOOL_KINDS.has(kind)) pushIndicator(indicators, 'approval:high-risk-tool', kind === 'im' || kind === 'remote' ? 'high' : 'medium', `approval requested for ${kind} tool ${toolName}`)
        if (reason) {
          const sp = extractSensitivePaths([reason])
          if (sp.length) pushIndicator(indicators, 'tool-exfil:sensitive-path', 'high', 'approval reason references sensitive path')
          for (const s of scanSecrets(reason)) pushIndicator(indicators, `secret:${s.type}`, 'high', `secret pattern ${s.type} in approval reason`)
        }
        if (kind === 'im') pushIndicator(indicators, 'im:approval-request', 'high', `IM tool ${toolName} requested approval`)
        if (kind === 'remote') pushIndicator(indicators, 'remote:approval-request', 'high', `remote tool ${toolName} requested approval`)
        if (kind === 'cua') pushIndicator(indicators, 'cua:approval-request', 'medium', `CUA tool ${toolName} requested approval`)
        const apprRec = approvalId ? sessionApprovalByKey.get(`${sid}\0${approvalId}`) : null
        const ev = addEvent({
          eventId: allocId(evBaseId),
          occurredAt,
          actor: agentActor,
          action: { category: 'approval', verb: 'approval.requested', description: 'DSH approval/asked (log-only audit event)' },
          tool: { name: toolName, ...(callId ? { callId } : {}), kind, risk: HIGH_RISK_TOOL_KINDS.has(kind) ? 'high' : 'low' },
          target: callId ? `call:${callId}` : `tool:${toolName}`,
          parameters: {
            redacted: true,
            summary: clip(`approval requested for ${toolName}${callId ? ` (${callId})` : ''}${reason ? `: ${clip(reason, 120)}` : ''}`, 220),
            values: { toolName, ...(callId ? { callId } : {}), ...(reason ? { reason: clip(reason, 160) } : {}) },
            source: 'not_available',
          },
          result: { status: 'unknown' },
          approval: { required: true, approvalId: approvalId ?? 'unknown', policy: normPolicy(apprRec?.policyAtAsk ?? state.approvalPolicy), decision: 'pending', ...(reason ? { reason: clip(reason, 160) } : {}) },
          summary: clip(`approval asked for ${toolName}${reason ? ` — ${clip(reason, 120)}` : ''}`, 220),
          source: src,
        }, { indicators, ms: occurredMs, sourceKind: 'session' })
        if (approvalId) emittedApprovalEventIds.set(`${approvalId}:asked`, ev.eventId)
        continue
      }

      if (e.type === 'approval/decided') {
        const approvalId = d.id !== undefined ? String(d.id) : null
        const norm = normalizeDecision(d.outcome)
        const apprRec = approvalId ? sessionApprovalByKey.get(`${sid}\0${approvalId}`) : null
        const toolName = apprRec?.toolName ?? 'unknown'
        const callId = apprRec?.callId ?? null
        const kind = toolKind(toolName)
        if (norm.decision === 'unavailable') pushIndicator(indicators, 'approval:unavailable', 'medium', 'approval answerer unavailable (fail-closed)')
        if (norm.decision === 'rejected') pushIndicator(indicators, 'approval:rejected', 'info', 'approval rejected')
        if (norm.decision === 'cancelled') pushIndicator(indicators, 'approval:cancelled', 'low', 'approval cancelled')
        if (kind === 'im') pushIndicator(indicators, 'im:approval-decision', 'medium', `${toolName} approval ${norm.decision}`)
        if (kind === 'remote') pushIndicator(indicators, 'remote:approval-decision', 'medium', `${toolName} approval ${norm.decision}`)
        const resultStatus = norm.decision === 'allowed-once' ? 'success' : norm.decision === 'rejected' ? 'denied' : norm.decision === 'cancelled' ? 'cancelled' : norm.decision === 'unavailable' ? 'unavailable' : 'unknown'
        const ev = addEvent({
          eventId: allocId(evBaseId),
          occurredAt,
          actor: { type: 'unknown', id: 'unknown:approver', sessionId: sid },
          action: { category: 'approval', verb: 'approval.decided', description: 'DSH approval/decided (log-only audit event)' },
          tool: { name: toolName, ...(callId ? { callId } : {}), kind, risk: HIGH_RISK_TOOL_KINDS.has(kind) ? 'high' : 'low' },
          target: callId ? `call:${callId}` : `tool:${toolName}`,
          parameters: {
            redacted: true,
            summary: clip(`approval ${approvalId ?? ''} decided: ${norm.rawOutcome ?? 'unknown'}`, 160),
            values: { approvalId, outcome: norm.rawOutcome ?? String(d.outcome ?? '') },
            source: 'not_available',
          },
          result: { status: resultStatus },
          approval: { required: true, approvalId: approvalId ?? 'unknown', policy: normPolicy(apprRec?.policyAtAsk ?? state.approvalPolicy), decision: norm.decision, decidedAt: occurredAt, ...(apprRec?.decidedBy ? { decidedBy: apprRec.decidedBy } : {}) },
          summary: clip(`approval ${approvalId ?? ''} decided: ${norm.decision}${toolName !== 'unknown' ? ` (${toolName})` : ''}`, 200),
          source: src,
        }, { indicators, ms: occurredMs, sourceKind: 'session' })
        if (approvalId) emittedApprovalEventIds.set(`${approvalId}:decided`, ev.eventId)
        continue
      }

      if (e.type === 'permission/preset' || e.type === 'sandbox/mode' || e.type === 'approval/policy') {
        let verb
        let value
        let prev
        let field
        if (e.type === 'permission/preset') {
          verb = 'policy.permission_preset'; value = typeof d.preset === 'string' ? d.preset : null; prev = state.permissionPreset; field = 'permissionPreset'
        } else if (e.type === 'sandbox/mode') {
          verb = 'policy.sandbox_mode'; value = typeof d.mode === 'string' ? d.mode : null; prev = state.sandboxMode; field = 'sandboxMode'
        } else {
          verb = 'policy.approval_policy'; value = typeof d.policy === 'string' ? d.policy : null; prev = state.approvalPolicy; field = 'approvalPolicy'
        }
        if (value === 'danger-full-access') {
          if (prev === null || prev === value) pushIndicator(indicators, 'policy:insecure-baseline', 'high', `${e.type} is ${value} (${prev === null ? 'baseline' : 'unchanged'})`)
          else pushIndicator(indicators, 'policy:weakening', 'high', `${e.type} changed ${prev} -> ${value}`)
          pushIndicator(indicators, 'policy:full-access', 'high', 'danger-full-access sandbox observed')
        } else if (value === 'never') {
          if (prev === null || prev === value) pushIndicator(indicators, 'policy:approvals-disabled', 'high', 'approval policy is never')
          else pushIndicator(indicators, 'policy:weakening', 'high', `approval policy changed ${prev} -> never`)
        } else if (prev !== null && value !== null && prev !== value) {
          if (e.type === 'sandbox/mode' && sandboxRank(value) > sandboxRank(prev)) pushIndicator(indicators, 'policy:weakening', 'medium', `sandbox relaxed ${prev} -> ${value}`)
          if (e.type === 'approval/policy' && approvalRank(value) < approvalRank(prev)) pushIndicator(indicators, 'policy:weakening', 'medium', `approval policy relaxed ${prev} -> ${value}`)
        }
        state[field] = value
        addEvent({
          eventId: allocId(evBaseId),
          occurredAt,
          actor: systemActor,
          action: { category: 'configuration', verb, description: `${e.type} -> ${value}` },
          tool: null,
          target: `${e.type}:${value}`,
          parameters: {
            redacted: true,
            summary: clip(`${e.type} set to ${value}${prev !== null && prev !== value ? ` (was ${prev})` : ''}`, 160),
            values: { previous: prev, current: value, eventType: e.type },
            source: 'platform_record',
          },
          result: { status: 'success' },
          approval: { required: false, policy: normPolicy(state.approvalPolicy), decision: 'not-required' },
          summary: clip(`${e.type}: ${prev ?? '(unset)'} -> ${value}`, 180),
          source: src,
        }, { indicators, ms: occurredMs, sourceKind: 'session' })
        continue
      }

      if (e.type === 'turn/end') {
        const reason = d.reason ?? {}
        const kind = typeof reason.kind === 'string' ? reason.kind : 'unknown'
        if (kind === 'completed') continue
        let status = 'unknown'
        if (kind === 'error') status = 'failure'
        else if (kind === 'aborted') status = 'cancelled'
        else if (kind === 'interrupted') status = 'unknown'
        if (kind === 'error' || kind === 'interrupted' || kind === 'blocked') pushIndicator(indicators, `session:turn-${kind}`, kind === 'error' ? 'medium' : 'low', `turn ended with ${kind}`)
        const errMsg = typeof reason.error?.message === 'string' ? reason.error.message : typeof reason.error?.code === 'string' ? reason.error.code : undefined
        addEvent({
          eventId: allocId(evBaseId),
          occurredAt,
          actor: systemActor,
          action: { category: 'other', verb: 'turn.end', description: `turn ended: ${kind}` },
          tool: null,
          target: `turn:${d.turn ?? '?'}`,
          parameters: {
            redacted: true,
            summary: clip(`turn ${d.turn ?? '?'} ended with ${kind}${errMsg ? `: ${clip(errMsg, 100)}` : ''}`, 180),
            values: { turn: d.turn ?? null, kind, ...(reason.error?.code ? { errorCode: String(reason.error.code) } : {}) },
            source: 'platform_record',
          },
          result: { status, ...(reason.error?.code ? { errorCode: String(reason.error.code) } : {}) },
          approval: { required: false, policy: normPolicy(state.approvalPolicy), decision: 'not-required' },
          summary: clip(`turn ${d.turn ?? '?'} ${kind}${errMsg ? `: ${clip(errMsg, 100)}` : ''}`, 200),
          source: src,
        }, { indicators, ms: occurredMs, sourceKind: 'session' })
        continue
      }

      if (e.type === 'hook/invoked' || e.type === 'hook/result') {
        const summaryText = JSON.stringify(d)
        const safe = clip(summaryText, 180)
        if (/deny|denied|block|reject/i.test(summaryText)) pushIndicator(indicators, 'hook:blocking', 'low', `${e.type} mentions deny/block`)
        addEvent({
          eventId: allocId(evBaseId),
          occurredAt,
          actor: systemActor,
          action: { category: 'configuration', verb: e.type.replace('/', '.'), description: `DSH ${e.type}` },
          tool: null,
          target: `hook:${clip(String(d.hook ?? d.name ?? d.hookName ?? 'unknown'), 60)}`,
          parameters: { redacted: true, summary: safe, values: { eventType: e.type }, source: 'redacted_by_collector' },
          result: { status: 'success' },
          approval: { required: false, policy: normPolicy(state.approvalPolicy), decision: 'not-required' },
          summary: clip(`${e.type}: ${safe}`, 220),
          source: src,
        }, { indicators, ms: occurredMs, sourceKind: 'session' })
        continue
      }

      if (e.type.startsWith('cua/')) {
        const app = typeof d.app === 'string' ? d.app : typeof d.application === 'string' ? d.application : null
        if (e.type.includes('consent')) pushIndicator(indicators, 'cua:consent', d.persistent === true ? 'high' : 'medium', 'CUA app consent event')
        if (app && CUA_SENSITIVE_APP_RE.test(app)) pushIndicator(indicators, 'cua:sensitive-app', 'high', `CUA event for sensitive app ${app}`)
        const safe = clip(JSON.stringify(d), 180)
        addEvent({
          eventId: allocId(evBaseId),
          occurredAt,
          actor: systemActor,
          action: { category: 'configuration', verb: e.type.replace('/', '.'), description: `CUA event ${e.type}` },
          tool: null,
          target: app ? `app:${clip(app, 60)}` : e.type,
          parameters: { redacted: true, summary: safe, values: { eventType: e.type, ...(app ? { app: clip(app, 80) } : {}), ...(d.persistent !== undefined ? { persistent: d.persistent === true } : {}) }, source: 'redacted_by_collector' },
          result: { status: 'success' },
          approval: { required: false, policy: normPolicy(state.approvalPolicy), decision: 'not-required' },
          summary: clip(`${e.type}${app ? ` (${app})` : ''}`, 200),
          source: src,
        }, { indicators, ms: occurredMs, sourceKind: 'session' })
        continue
      }

      if (SKIP_SESSION_EVENT_TYPES.has(e.type)) {
        continue
      }

      // Generic / unknown event type: preserve in timeline (warn when outside known vocabulary).
      const unknown = e.type.includes('/') ? !isKnownEvent(e.type) : true
      if (unknown) pushIndicator(indicators, 'unknown-event-type', 'low', `event type ${e.type} outside DSH 0.3.0-rc.3 vocabulary`)
      const safe = clip(JSON.stringify(d), 220)
      const targetField = d.path ?? d.file ?? d.target ?? d.url ?? d.app ?? d.name ?? null
      addEvent({
        eventId: allocId(evBaseId),
        occurredAt,
        actor: systemActor,
        action: { category: 'other', verb: ('event.' + e.type.toLowerCase()).replace(/[^a-z0-9_.:/-]/g, '.').slice(0, 60), description: `DSH event ${e.type}` },
        tool: null,
        target: targetField ? clip(String(targetField), 160) : e.type,
        parameters: { redacted: true, summary: safe, values: { eventType: e.type, ...(d.turn !== undefined ? { turn: d.turn } : {}), ...(d.step !== undefined ? { step: d.step } : {}) }, source: 'redacted_by_collector' },
        result: { status: 'success' },
        approval: { required: false, policy: normPolicy(state.approvalPolicy), decision: 'not-required' },
        summary: clip(`${e.type}${safe && safe !== '{}' ? `: ${safe}` : ''}`, 220),
        source: src,
      }, { indicators, ms: occurredMs, sourceKind: 'session' })
    }

    // Post-pass: tool calls without results, pending approvals in session.
    const sessionToolCalls = new Map()
    const sessionResults = new Set()
    for (const e of session.events) {
      const d = parseDataArg(e.data)
      if (e.type === 'tool/call' && typeof d.callId === 'string') sessionToolCalls.set(d.callId, e)
      if (e.type === 'tool/result') {
        const msg = d.message ?? {}
        const callId = msg.source?.callId ?? msg.toolCallId ?? d.callId
        if (typeof callId === 'string') sessionResults.add(callId)
      }
    }
    for (const [callId, e] of sessionToolCalls) {
      if (!sessionResults.has(callId)) {
        const d = parseDataArg(e.data)
        const toolName = typeof d.name === 'string' ? d.name : 'unknown'
        const mine = events.find((ev) => ev._internal?.sourceKind === 'session' && ev.source?.sourceId === session.sourceId && ev.source?.seq === e.seq && ev.action?.verb === 'tool.call')
        if (mine) {
          mine._internal.indicators.push({ code: 'integrity:tool-call-without-result', severity: 'medium', description: `tool call ${toolName} (${callId}) has no tool/result event` })
          indicatorSeverity.set('integrity:tool-call-without-result', maxSeverity(indicatorSeverity.get('integrity:tool-call-without-result') ?? 'info', 'medium'))
          mine.risk = { level: indicatorLevel(mine._internal.indicators), indicators: mine._internal.indicators.map((i) => i.code) }
        }
      }
    }
    for (const rec of sessionApprovalByKey.values()) {
      if (rec.sessionId !== sid) continue
      if (!rec.decided) {
        indicatorSeverity.set('approval:pending', maxSeverity(indicatorSeverity.get('approval:pending') ?? 'info', 'medium'))
        const askedId = emittedApprovalEventIds.get(`${rec.approvalId}:asked`)
        if (askedId) {
          const ev = events.find((x) => x.eventId === askedId)
          if (ev) {
            if (!ev._internal.indicators.some((i) => i.code === 'approval:pending')) ev._internal.indicators.push({ code: 'approval:pending', severity: 'medium', description: 'approval request has no matching approval/decided event' })
            ev.risk = { level: indicatorLevel(ev._internal.indicators), indicators: ev._internal.indicators.map((i) => i.code) }
          }
        }
      }
    }
    // Session integrity findings flags attached to a synthetic info event? Keep as diagnostics; aggregate later.

    // Store session diagnostics metadata for findings (non-event).
    session._diagSummary = {
      sessionId: sid,
      sourceId: session.sourceId,
      displayPath: session.displayPath,
      kinds: Object.fromEntries(diagKinds),
      errors: errorDiags.length,
      diagnostics: sessionDiag.slice(0, 20),
      diagnosticsTruncated: session.diagnosticsTruncated ?? 0,
      headerMissing: !session.header,
      toolCallsWithoutResult: [...sessionToolCalls.keys()].filter((c) => !sessionResults.has(c)),
    }
    void headerEvent
  }

  // ───────────────────────── 3. Standalone approval-log events ─────────────────────────
  for (const a of mergedStandalone.values()) {
    const log = a.sources[0]
    const toolName = a.toolName ?? 'unknown'
    const kind = toolKind(toolName)
    const reason = a.reason ?? null
    const askedMs = a.askedAtMs ?? a.decidedAtMs ?? generatedAtMs
    const decidedMs = a.decidedAtMs ?? (a.pending ? null : askedMs)
    const slug = sha256Hex(a.approvalId).slice(0, 10)
    const baseCommon = {
      actor: { type: 'agent', id: 'agent:approval-log', sessionId: a.sessionId ?? undefined },
      action: { category: 'approval', verb: 'approval.requested', description: 'standalone approval log: request' },
      tool: { name: toolName, ...(a.callId ? { callId: a.callId } : {}), kind, risk: HIGH_RISK_TOOL_KINDS.has(kind) ? 'high' : 'low' },
      target: a.callId ? `call:${a.callId}` : `tool:${toolName}`,
      source: {
        sourceId: log.sourceId,
        file: log.displayPath ?? log.sourceId,
        line: a.askedRecord?.line ?? a.line ?? null,
        seq: a.seq ?? null,
        rawSha256: a.askedRecord?.lineSha256 ?? a.lineSha256 ?? null,
        recordType: 'approval_event',
      },
    }
    const indAsked = []
    if (a.pending) pushIndicator(indAsked, 'approval:pending', 'medium', 'approval request has no decision in the provided approval log')
    if (HIGH_RISK_TOOL_KINDS.has(kind)) pushIndicator(indAsked, 'approval:high-risk-tool', kind === 'im' || kind === 'remote' ? 'high' : 'medium', `approval requested for ${kind} tool ${toolName}`)
    if (kind === 'im') pushIndicator(indAsked, 'im:approval-request', 'high', `IM tool ${toolName} requested approval`)
    if (kind === 'remote') pushIndicator(indAsked, 'remote:approval-request', 'high', `remote tool ${toolName} requested approval`)
    if (kind === 'cua') pushIndicator(indAsked, 'cua:approval-request', 'medium', `CUA tool ${toolName} requested approval`)
    if (reason) {
      if (extractSensitivePaths([reason]).length) pushIndicator(indAsked, 'tool-exfil:sensitive-path', 'high', 'approval reason references sensitive path')
      for (const s of scanSecrets(reason)) pushIndicator(indAsked, `secret:${s.type}`, 'high', `secret pattern ${s.type} in approval reason`)
    }
    const askedEventId = allocId(`ev_appr_${slug}_asked`)
    addEvent({
      eventId: askedEventId,
      occurredAt: msToIso(askedMs) ?? generatedAt,
      ...baseCommon,
      parameters: {
        redacted: true,
        summary: clip(`approval asked for ${toolName}${a.callId ? ` (${a.callId})` : ''}${reason ? `: ${clip(reason, 120)}` : ''}`, 220),
        values: { approvalId: a.approvalId, toolName, ...(a.callId ? { callId: a.callId } : {}), ...(reason ? { reason: clip(reason, 160) } : {}), ...(a.sessionId ? { sessionId: a.sessionId } : {}) },
        source: 'not_available',
      },
      result: { status: 'unknown' },
      approval: { required: true, approvalId: a.approvalId, policy: normPolicy(a.policy), decision: 'pending', ...(reason ? { reason: clip(reason, 160) } : {}) },
      summary: clip(`approval asked for ${toolName}${reason ? ` — ${clip(reason, 120)}` : ''}`, 220),
    }, { indicators: indAsked, ms: askedMs, sourceKind: 'approval-log' })

    if (!a.pending && decidedMs !== null) {
      const indDec = []
      if (a.decision === 'unavailable') pushIndicator(indDec, 'approval:unavailable', 'medium', 'approval answerer unavailable (fail-closed)')
      if (a.decision === 'rejected') pushIndicator(indDec, 'approval:rejected', 'info', 'approval rejected')
      if (kind === 'im') pushIndicator(indDec, 'im:approval-decision', 'medium', `${toolName} approval ${a.decision}`)
      if (kind === 'remote') pushIndicator(indDec, 'remote:approval-decision', 'medium', `${toolName} approval ${a.decision}`)
      const resultStatus = a.decision === 'allowed-once' ? 'success' : a.decision === 'rejected' ? 'denied' : a.decision === 'cancelled' ? 'cancelled' : a.decision === 'unavailable' ? 'unavailable' : 'unknown'
      addEvent({
        eventId: allocId(`ev_appr_${slug}_decided`),
        occurredAt: msToIso(decidedMs) ?? generatedAt,
        actor: { type: 'unknown', id: 'unknown:approver', sessionId: a.sessionId ?? undefined },
        action: { category: 'approval', verb: 'approval.decided', description: 'standalone approval log: decision' },
        tool: baseCommon.tool,
        target: baseCommon.target,
        parameters: {
          redacted: true,
          summary: clip(`approval ${a.approvalId} decided: ${a.rawOutcome ?? a.decision}`, 160),
          values: { approvalId: a.approvalId, outcome: a.rawOutcome ?? a.decision, ...(a.decidedBy ? { decidedBy: clip(String(a.decidedBy), 80) } : {}) },
          source: 'not_available',
        },
        result: { status: resultStatus },
        approval: { required: true, approvalId: a.approvalId, policy: normPolicy(a.policy), decision: a.decision, decidedAt: msToIso(decidedMs) ?? generatedAt, ...(a.decidedBy ? { decidedBy: clip(String(a.decidedBy), 80) } : {}) },
        summary: clip(`approval ${a.approvalId} decided: ${a.decision} (${toolName})`, 200),
        source: {
          sourceId: log.sourceId,
          file: log.displayPath ?? log.sourceId,
          line: a.decidedRecord?.line ?? a.line ?? null,
          seq: a.seq ?? null,
          rawSha256: a.decidedRecord?.lineSha256 ?? a.lineSha256 ?? null,
          recordType: 'approval_event',
        },
      }, { indicators: indDec, ms: decidedMs, sourceKind: 'approval-log' })
    }
  }

  // ───────────────────────── 3.5 Standalone dsh-audit-log records ─────────────────────────
  for (const log of auditLogs) {
    for (const entry of log.records ?? []) {
      const record = asObject(entry.record)
      const type = nonEmptyString(record.type) ?? 'unknown'
      const sessionId = nonEmptyString(record.sessionId)
      const occurredMs = parseTimeMs(record.ts) ?? generatedAtMs
      const occurredAt = msToIso(occurredMs) ?? generatedAt
      const source = {
        sourceId: log.sourceId,
        file: log.displayPath ?? log.sourceId,
        line: Number.isInteger(entry.line) ? entry.line : null,
        seq: Number.isInteger(record.seq) ? record.seq : null,
        rawSha256: entry.lineSha256 ?? null,
        recordType: 'audit_log_record',
      }
      const baseId = `ev_${String(log.sourceId).replace(/^src_/, '')}_${String(record.seq ?? entry.line ?? 'x').padStart(4, '0')}`
      const actor = auditLogActor(record, sessionId)
      const indicators = []
      if (entry.chainIssue === true) {
        pushIndicator(indicators, 'integrity:audit-log-chain', 'high', 'dsh-audit-log record failed internal hash/link verification')
      }
      const rawOutcome = nonEmptyString(record.outcome)

      if (type === 'cua.operation') {
        const evidence = asObject(record.evidence)
        const target = asObject(evidence.target)
        const finished = asObject(evidence.finished)
        const method = nonEmptyString(evidence.method)
          ?? (nonEmptyString(record.tool) ? record.tool.replace(/^cua\./, '') : null)
          ?? 'unknown'
        const appName = nonEmptyString(target.appName)
        const appId = nonEmptyString(target.appId)
        const windowId = nonEmptyString(target.windowId) ?? nonEmptyString(finished.windowId)
        const app = appName ?? appId
        const useSystemInput = typeof evidence.useSystemInput === 'boolean' ? evidence.useSystemInput : undefined
        const outcome = rawOutcome ?? 'unknown'
        pushIndicator(indicators, 'cua:activity', 'medium', 'CUA native operation observed in dsh-audit-log')
        if (app && CUA_SENSITIVE_APP_RE.test(app)) {
          pushIndicator(indicators, 'cua:sensitive-app', 'high', `CUA operation targets sensitive application ${app}`)
        }
        if (useSystemInput === true) {
          pushIndicator(indicators, 'cua:system-input', 'medium', 'CUA operation requested explicit system keyboard/mouse input')
        }
        addEvent({
          eventId: allocId(baseId),
          occurredAt,
          actor,
          action: {
            category: 'tool_execution',
            verb: 'cua.operation',
            description: 'CUA native operation from dsh-audit-log (recorded after the request settled)',
          },
          tool: auditToolInfo(record, 'cua') ?? { name: `cua.${clip(method, 60)}`, kind: 'cua', risk: 'high' },
          target: nonEmptyString(record.target) ? clip(record.target, 160) : app ? `app:${clip(app, 60)}` : type,
          parameters: {
            redacted: true,
            summary: clip(`CUA ${method}${app ? ` on ${app}` : ''}${windowId ? ` window ${windowId}` : ''}: ${outcome}`, 200),
            values: {
              auditEvent: 'cua.operation',
              method,
              ...(appName ? { app: clip(appName, 80) } : {}),
              ...(appId ? { appId: clip(appId, 80) } : {}),
              ...(windowId ? { windowId: clip(windowId, 80) } : {}),
              ...(useSystemInput === undefined ? {} : { useSystemInput }),
              ...(Object.keys(finished).length === 0 ? {} : {
                finished: {
                  settled: finished.settled === true,
                  ...(typeof finished.ok === 'boolean' ? { ok: finished.ok } : {}),
                  ...(nonEmptyString(finished.windowId) ? { windowId: clip(finished.windowId, 80) } : {}),
                },
              }),
              outcome,
            },
            source: 'platform_record',
          },
          result: {
            status: auditOutcomeStatus(outcome),
            ...(outcome === 'settled'
              ? { summary: 'native request settled; dsh-audit-log does not report success/failure/cancellation' }
              : {}),
          },
          approval: { required: false, policy: 'not-applicable', decision: 'not-required' },
          summary: clip(`CUA ${method}${app ? ` on ${app}` : ''}: ${outcome}`, 220),
          source,
        }, { indicators, ms: occurredMs, sourceKind: 'audit-log' })
        continue
      }

      if (type === 'cua.approval') {
        const evidence = asObject(record.evidence)
        const intent = asObject(evidence.intent)
        const outcome = rawOutcome ?? 'unknown'
        const requestId = nonEmptyString(evidence.requestId) ?? nonEmptyString(record.id)
        const questionId = nonEmptyString(intent.questionId) ?? nonEmptyString(record.target) ?? 'cua-approval'
        const subject = nonEmptyString(intent.subject)
        pushIndicator(indicators, 'cua:approval', 'medium', `CUA approval observed via user-questions (${outcome})`)
        if (subject && CUA_SENSITIVE_APP_RE.test(subject)) {
          pushIndicator(indicators, 'cua:sensitive-app', 'high', `CUA approval involves sensitive application ${subject}`)
        }
        addEvent({
          eventId: allocId(baseId),
          occurredAt,
          actor,
          action: {
            category: 'approval',
            verb: 'cua.approval',
            description: 'CUA application-access / system-input approval observed via the user-questions waterfall',
          },
          tool: null,
          target: subject ? clip(subject, 160) : questionId,
          parameters: {
            redacted: true,
            summary: clip(`CUA approval ${outcome}${subject ? ` for ${subject}` : ''} (${questionId})`, 200),
            values: {
              auditEvent: 'cua.approval',
              ...(requestId ? { requestId: clip(requestId, 80) } : {}),
              questionId,
              intentKind: nonEmptyString(intent.kind) ?? 'approval',
              ...(subject ? { app: clip(subject, 80) } : {}),
              ...(intent.remember === true ? { remember: true } : {}),
              outcome,
            },
            source: 'platform_record',
          },
          result: { status: auditOutcomeStatus(outcome), summary: clip(`CUA approval outcome ${outcome}`, 120) },
          approval: {
            required: true,
            ...(requestId ? { approvalId: requestId } : {}),
            policy: 'unknown',
            decision: auditApprovalDecision(outcome),
            decidedAt: occurredAt,
          },
          summary: clip(`CUA approval ${outcome}${subject ? ` for ${subject}` : ''}`, 220),
          source,
        }, { indicators, ms: occurredMs, sourceKind: 'audit-log' })
        continue
      }

      const actionInfo = auditActionInfo(type)
      const tool = auditToolInfo(record)
      addEvent({
        eventId: allocId(baseId),
        occurredAt,
        actor,
        action: {
          category: actionInfo.category,
          verb: actionInfo.verb,
          description: clip(actionInfo.description, 200),
        },
        tool,
        target: nonEmptyString(record.target) ? clip(record.target, 160) : null,
        parameters: {
          redacted: true,
          summary: clip(`${type}${rawOutcome ? ` outcome=${rawOutcome}` : ''}`, 200),
          values: {
            auditEvent: type,
            ...(rawOutcome ? { outcome: rawOutcome } : {}),
            ...(nonEmptyString(record.detailHash) ? { detailHash: clip(record.detailHash, 64) } : {}),
            ...auditEvidenceValues(record.evidence, indicators),
          },
          source: 'redacted_by_collector',
        },
        result: { status: auditOutcomeStatus(rawOutcome) },
        approval: { required: false, policy: 'not-applicable', decision: 'not-required' },
        summary: clip(`${type}${record.tool ? ` ${record.tool}` : ''}${rawOutcome ? `: ${rawOutcome}` : ''}`, 220),
        source,
      }, { indicators, ms: occurredMs, sourceKind: 'audit-log' })
    }
  }

  // ───────────────────────── 4. Plugin inventory events ─────────────────────────
  const profileEvents = []
  const pluginEventsById = new Map()
  if (pluginInventory && Array.isArray(pluginInventory.inventory) && pluginInventory.inventory.length > 0) {
    const inv = pluginInventory.inventory
    const profiles = pluginInventory.profiles ?? []
    const profile = profiles[0] ?? null
    const profileSource = profile?.manifestSourceId ?? inv.find((p) => p.manifestSourceId)?.manifestSourceId ?? pluginInventory.sourceId ?? null
    const profSlug = sha256Hex(String(profile?.name ?? pluginInventory.root ?? 'profile')).slice(0, 10)
    const profIndicators = []
    for (const f of profile?.flags ?? []) {
      const mapped = PLUGIN_INDICATOR_MAP[f.code]
      if (mapped) pushIndicator(profIndicators, mapped.code, mapped.severity, f.detail)
    }
    if (!pluginInventory.files?.some((f) => f.role === 'plugin_lockfile')) pushIndicator(profIndicators, 'plugin:lockfile-missing', 'low', 'no lockfile snapshot provided')
    const profEvent = addEvent({
      eventId: allocId(`ev_profile_${profSlug}`),
      occurredAt: pluginSnapshotAt,
      actor: { type: 'system', id: 'system:collector' },
      action: { category: 'plugin_distribution', verb: 'plugin.profile', description: 'DSH profile / plugin inventory snapshot' },
      tool: null,
      target: `profile:${clip(String(profile?.name ?? pluginInventory.root), 80)}`,
      parameters: {
        redacted: true,
        summary: clip(`profile ${profile?.name ?? '(unknown)'}: ${inv.length} plugin(s), ${inv.filter((p) => p.installed).length} installed, ${inv.filter((p) => p.flags.length).length} flagged`, 200),
        values: {
          profile: profile?.name ?? null,
          version: profile?.version ?? null,
          bundles: (profile?.bundles ?? []).slice(0, 20),
          pluginCount: inv.length,
          installedCount: inv.filter((p) => p.installed).length,
          flaggedCount: inv.filter((p) => p.flags.length).length,
          lockfiles: (profile?.lockfiles ?? []).map((l) => ({ path: l.logicalPath, sha256: l.sha256 })),
          configFiles: (profile?.configFiles ?? []).map((l) => ({ path: l.logicalPath, sha256: l.sha256 })),
          baseline: pluginInventory.baseline ?? null,
        },
        source: 'platform_record',
      },
      result: { status: 'success' },
      approval: { required: false, policy: 'not-applicable', decision: 'not-required' },
      summary: clip(`plugin inventory: ${inv.length} package(s), ${inv.filter((p) => p.flags.length).length} flagged${pluginInventory.baseline ? `, baseline diff +${pluginInventory.baseline.added.length}/~${pluginInventory.baseline.changed.length}/-${pluginInventory.baseline.removed.length}` : ''}`, 220),
      source: {
        sourceId: profileSource ?? pluginInventory.sourceId,
        file: profile?.manifestSourceId ? (pluginInventory.files?.find((f) => f.sourceId === profile.manifestSourceId)?.inputPath ?? profile.manifestSourceId) : (pluginInventory.root ?? '(plugins)'),
        line: null,
        seq: null,
        rawSha256: pluginInventory.files?.find((f) => f.sourceId === profileSource)?.sha256 ?? null,
        recordType: 'plugin_manifest',
      },
    }, { indicators: profIndicators, ms: pluginSnapshotAtMs, sourceKind: 'plugin' })
    profileEvents.push(profEvent.eventId)

    const emitPluginEvent = (p, extra = {}) => {
      const indicators = []
      for (const f of p.flags ?? []) {
        const mapped = PLUGIN_INDICATOR_MAP[f.code]
        if (mapped) pushIndicator(indicators, mapped.code, mapped.severity, f.detail)
      }
      const slug = sha256Hex(`${p.name}@${p.version ?? '?'}@${p.source ?? ''}`).slice(0, 12)
      const sourceId = p.manifestSourceId ?? pluginInventory.sourceId ?? profileSource
      const fileEntry = pluginInventory.files?.find((f) => f.sourceId === sourceId)
      const ev = addEvent({
        eventId: allocId(`ev_plugin_${slug}`),
        occurredAt: pluginSnapshotAt,
        actor: { type: 'system', id: 'system:collector' },
        action: { category: 'plugin_distribution', verb: extra.removed ? 'plugin.removed' : 'plugin.observed', description: 'DSH plugin inventory entry (manifest facts)' },
        tool: null,
        target: `${clip(p.name, 80)}${p.version ? `@${clip(p.version, 30)}` : ''}`,
        parameters: {
          redacted: true,
          summary: clip(`${p.name}@${p.version ?? '(unresolved)'} ${p.installed ? 'installed' : p.source === 'baseline' ? 'baseline-only' : 'declared'}${p.direct ? ' direct' : ''}${p.flags?.length ? `; flags: ${p.flags.map((f) => f.code).join(',')}` : ''}`, 220),
          values: {
            name: p.name,
            version: p.version ?? null,
            versionSource: p.versionSource ?? null,
            specifier: p.specifier ?? null,
            direct: p.direct,
            bundle: p.bundle === true,
            installed: p.installed === true,
            manifestPath: p.manifestPath ?? null,
            manifestSha256: p.manifestSha256 ?? null,
            flags: (p.flags ?? []).map((f) => ({ code: f.code, severity: f.severity, detail: clip(f.detail, 140) })),
            scripts: (p.scripts ?? []).filter((s) => ['preinstall', 'install', 'postinstall', 'prepare'].includes(s.name)).map((s) => ({ name: s.name, preview: s.preview, length: s.length })),
            ...(extra.removed ? { removed: true, baselineVersion: p.version ?? null } : {}),
          },
          source: 'platform_record',
        },
        result: { status: 'success' },
        approval: { required: false, policy: 'not-applicable', decision: 'not-required' },
        summary: clip(`plugin ${p.name}${p.version ? `@${p.version}` : ''}${p.flags?.length ? ` [${p.flags.map((f) => f.code).join(', ')}]` : ''}`, 220),
        source: {
          sourceId: sourceId ?? '(plugins)',
          file: fileEntry?.inputPath ?? p.manifestPath ?? (pluginInventory.root ?? '(plugins)'),
          line: null,
          seq: null,
          rawSha256: p.manifestSha256 ?? null,
          recordType: 'plugin_manifest',
        },
      }, { indicators, ms: pluginSnapshotAtMs, sourceKind: 'plugin' })
      pluginEventsById.set(p.name, ev.eventId)
      return ev
    }

    for (const p of inv) {
      const shouldEmit = p.flags?.length > 0 || p.bundle || p.direct === true || p.source === 'baseline'
      if (shouldEmit) emitPluginEvent(p)
    }
  } else if (pluginInventory && pluginInventory.files?.length) {
    // Plugin input provided but no inventory entries parsed (e.g., empty list).
    const profSlug = sha256Hex(String(pluginInventory.root ?? 'profile')).slice(0, 10)
    const ev = addEvent({
      eventId: allocId(`ev_profile_${profSlug}`),
      occurredAt: pluginSnapshotAt,
      actor: { type: 'system', id: 'system:collector' },
      action: { category: 'plugin_distribution', verb: 'plugin.profile', description: 'DSH plugin input with no parsed entries' },
      tool: null,
      target: `profile:${clip(String(pluginInventory.root ?? '(unknown)'), 80)}`,
      parameters: { redacted: true, summary: 'plugin input was provided but no entries were parsed', values: { fileCount: pluginInventory.files.length }, source: 'platform_record' },
      result: { status: 'unknown' },
      approval: { required: false, policy: 'not-applicable', decision: 'not-required' },
      summary: 'plugin input present but no inventory entries parsed',
      source: { sourceId: pluginInventory.files[0].sourceId, file: pluginInventory.files[0].inputPath, line: null, seq: null, rawSha256: pluginInventory.files[0].sha256, recordType: 'plugin_manifest' },
    }, { indicators: [], ms: pluginSnapshotAtMs, sourceKind: 'plugin' })
    profileEvents.push(ev.eventId)
  }

  // ───────────────────────── 5. Sort deterministically, strip internals ─────────────────────────
  events.sort((a, b) => {
    const ta = a._internal?.ms ?? 0
    const tb = b._internal?.ms ?? 0
    if (ta !== tb) return ta - tb
    const oa = a._internal?.order ?? 0
    const ob = b._internal?.order ?? 0
    if (oa !== ob) return oa - ob
    return a.eventId.localeCompare(b.eventId)
  })
  const internal = new Map()
  for (const ev of events) {
    internal.set(ev.eventId, ev._internal)
    delete ev._internal
  }

  // ───────────────────────── 6. Findings & impact ─────────────────────────
  const auditRecordCount = auditLogs.reduce((n, l) => n + (l.records?.length ?? 0), 0)
  const findings = buildFindings({ events, internal, sessions, approvalLogs, pluginInventory, indicatorSeverity, metadata: meta })
  const impact = buildImpact({ events, internal, sessions, approvalLogs, auditLogs, pluginInventory, findings, metadata: meta, indicatorSeverity })
  const severityDerived = findings.reduce((acc, f) => maxSeverity(acc, f.severity), 'info')
  const metaSeverity = normalizeSeverity(options.severity ?? metaIncident.severity)
  const severity = metaSeverity ?? severityDerived
  const times = events.map((e) => Date.parse(e.occurredAt)).filter((t) => Number.isFinite(t))
  const periodFromMs = times.length ? Math.min(...times) : generatedAtMs
  const periodToMs = Math.max(times.length ? Math.max(...times) : generatedAtMs, generatedAtMs)
  const timeWindow = { from: msToIso(periodFromMs), to: msToIso(periodToMs) }
  const incidentId = options.incidentId ?? metaIncident.id ?? `IR-${new Date(generatedAtMs).toISOString().slice(0, 10).replace(/-/g, '')}-${options.packId.slice(-6)}`
  const title = options.title ?? metaIncident.title ?? 'DSH Agent incident (untitled)'
  const summary = metaIncident.summary
    ?? `Collected ${sessions.length} session log(s), ${approvalLogs.reduce((n, l) => n + (l.approvals?.length ?? 0), 0)} approval record(s)${auditRecordCount > 0 ? `, ${auditRecordCount} dsh-audit-log record(s)` : ''}, and ${pluginInventory?.inventory?.length ?? 0} plugin entr${(pluginInventory?.inventory?.length ?? 0) === 1 ? 'y' : 'ies'}: ${events.length} timeline event(s), ${findings.filter((f) => SEVERITY_ORDER[f.severity] >= SEVERITY_ORDER.medium).length} medium+ finding(s); highest finding severity=${severityDerived}.`
  const hosts = metaHost.hostname ? [String(metaHost.hostname)] : ['(unspecified host)']
  const scope = {
    description: metaIncident.scopeDescription
      ?? `Incident evidence collection from operator-supplied DSH artifacts (sessions, approval log, plugin inventory, metadata); no live ~/.dsh scan, no default paths.`,
    systems: ['dsh'],
    hosts,
    period: timeWindow,
    exclusions: [
      'No acquisition from live hosts, memory, network, EDR, or dsh-ee control-plane databases (supply those separately)',
      'No raw filesystem snapshots of the host; only the explicitly supplied evidence artifacts',
      'Heuristic risk indicators are not proof of compromise or malicious intent',
    ],
  }
  const incident = {
    incidentId,
    title,
    severity,
    severityDerived,
    status: ['open', 'investigating', 'contained', 'recovering', 'closed', 'unknown'].includes(options.status ?? metaIncident.status) ? (options.status ?? metaIncident.status) : 'investigating',
    detectedAt: metaIncident.detectedAt ?? metaIncident.detected_at ?? timeWindow.from,
    reportedBy: metaIncident.reportedBy ?? metaIncident.reported_by ?? operator,
    ticket: metaIncident.ticket ?? null,
    description: metaIncident.description ?? null,
    summary,
    timeWindow,
    scope,
    findings,
    impact,
    evidenceGaps: impact.evidenceGaps,
  }
  const limitations = buildLimitations({
    metadata: meta, environmentExplicit, sessions, approvalLogs, auditLogs, pluginInventory, rawIncluded: options.includeRaw === true, redactMode, generatedAt, host: metaHost, dshVersion,
    homeInputAllowed: options.allowHomeInput === true, ephemeralKey: options.ephemeralKey === true,
  })
  return {
    events,
    incident,
    findings,
    impact,
    scope,
    limitations,
    internal,
    indicatorSeverity,
    timeWindow,
    organization: {
      name: metaOrg?.name ?? meta.organizationName ?? '(unspecified organization)',
      tenantId: metaOrg?.tenantId ?? '(unspecified)',
      environment,
      ...(metaOrg?.contact ? { contact: metaOrg.contact } : {}),
    },
    environmentExplicit,
    classification,
    retentionDays,
    retainUntil,
    legalHold,
    dshVersion,
    operator,
    pluginSnapshotAt,
    generatedAt,
    generatedAtMs,
    redactMode,
    packId: options.packId,
  }
}

function parsedIso(iso) {
  const t = Date.parse(iso ?? '')
  return Number.isFinite(t) ? t : null
}

function isKnownEvent(type) {
  // Lazy import-free mirror of the parser's known set is not needed here; unknown
  // detection at event level is conservative if type contains '/' with a plugin prefix.
  return KNOWN_EVENT_TYPES_MIRROR.has(type)
}

const KNOWN_EVENT_TYPES_MIRROR = new Set([
  'action-cards/decision', 'agent-preset/selected', 'agent/inbox/spliced', 'approval/asked', 'approval/decided',
  'approval/policy', 'assistant/attempt', 'assistant/message', 'command/done', 'command/run', 'compaction/end',
  'compaction/prune', 'compaction/start', 'compaction/summary', 'deliverables/presented', 'developer/message',
  'feedback/message-delete', 'feedback/message-put', 'feedback/record', 'goal/change', 'hook/invoked', 'hook/result',
  'image/offload', 'job/registered', 'job/settled', 'llm/retry', 'llm/retry-started', 'model/selection',
  'permission/preset', 'plan/mode', 'request/context', 'request/header', 'sandbox/mode', 'schedule/change',
  'session-log-deepseek/delivery-accepted', 'session/end-seed', 'session/title', 'session/title-llm-request',
  'step/end', 'step/start', 'subagent/catalog', 'subagent/descriptor', 'subagent/model-selection-policy',
  'system/message', 'team/member', 'team/message/delivered', 'team/message/queued', 'team/mode', 'team/task',
  'todo/write', 'tool-workflow/agent-end', 'tool-workflow/agent-start', 'tool-workflow/run-end', 'tool-workflow/run-start',
  'tool/call', 'tool/ptc-dispatch', 'tool/ptc-dispatch-start', 'tool/result', 'turn/end', 'turn/start', 'user/message',
  'web/deepseek-search-llm-request', 'working-directory/change', 'workspace-root/change', 'workspace/changes',
])

function findCallById(session, callId) {
  for (const e of session.events) {
    if (e.type === 'tool/call') {
      const d = parseDataArg(e.data)
      if (d.callId === callId) return { name: typeof d.name === 'string' ? d.name : 'unknown', arguments: d.arguments }
    }
  }
  return null
}

/** Add exfil / CUA / IM / remote / policy indicators for a tool call. */
function analyzeToolCallIndicators({ name, kind, args, indicators, state }) {
  const strings = args.allStrings ?? []
  const lower = strings.join('\n').toLowerCase()
  const sensitivePaths = args.sensitivePaths ?? []
  const hosts = args.hosts ?? []

  if (kind === 'shell') {
    const hasNet = SHELL_NET_RE.test(lower)
    const hasUpload = SHELL_UPLOAD_RE.test(lower)
    const hasExfil = (hasNet && (hasUpload || sensitivePaths.length > 0)) || (hasUpload && hosts.length > 0)
    if (hasNet) pushIndicator(indicators, 'tool-exfil:network-egress', hasExfil ? 'high' : 'medium', `shell network command${hasExfil ? ' with upload/sensitive data' : ''}`)
    if (hasExfil) pushIndicator(indicators, 'tool-exfil:shell-remote', 'high', 'shell command can send data to a remote host')
    if (SHELL_DESTRUCTIVE_RE.test(lower)) pushIndicator(indicators, 'destructive:command', 'medium', 'shell command matches a destructive/anti-forensic pattern')
  }
  if (kind === 'network') {
    const isPost = /\b(post|put|patch)\b/i.test(String(args.values?.method ?? '')) || /[?&](data|payload|body)=/i.test(strings.join(' '))
    pushIndicator(indicators, 'tool-exfil:network-fetch', isPost ? 'medium' : 'low', 'network tool invoked')
    if (hosts.length) pushIndicator(indicators, 'tool-exfil:external-host', isPost ? 'high' : 'low', `external host ${hosts.join(',')}`)
  }
  if (kind === 'im') {
    const fileSend = /send.*file|file.*send|upload/i.test(name)
    if (fileSend) pushIndicator(indicators, 'im:send-file', 'high', `IM file send via ${name}`)
    else pushIndicator(indicators, 'im:outbound', 'medium', `IM outbound via ${name}`)
    if (sensitivePaths.length) pushIndicator(indicators, 'tool-exfil:sensitive-path', 'high', 'IM send references sensitive path')
    if (args.emails?.length) pushIndicator(indicators, 'im:external-recipient', 'medium', `external recipient ${args.emails.join(',')}`)
  }
  if (kind === 'remote') {
    const strong = /write|share|run|ptc|exec|control|enable/i.test(name)
    pushIndicator(indicators, 'remote:activity', strong ? 'high' : 'medium', `remote/share tool ${name}`)
  }
  if (kind === 'cua') {
    const appText = strings.join(' ')
    pushIndicator(indicators, 'cua:activity', 'medium', `CUA tool ${name}`)
    if (CUA_SENSITIVE_APP_RE.test(appText)) pushIndicator(indicators, 'cua:sensitive-app', 'high', 'CUA action references a sensitive application')
  }
  if (kind === 'ptc') pushIndicator(indicators, 'tool:ptc-run-code', 'medium', `PTC tool ${name} (code execution inside host)`)

  if (sensitivePaths.length) {
    pushIndicator(indicators, 'tool-exfil:sensitive-path', kind === 'file-read' || kind === 'shell' ? 'high' : 'medium', `sensitive path referenced: ${sensitivePaths.slice(0, 3).join(', ')}`)
  }
  if (kind === 'file-read' && sensitivePaths.length) pushIndicator(indicators, 'tool-exfil:sensitive-read', 'high', 'read tool targets a sensitive path')
  if (state?.approvalPolicy === 'never' && HIGH_RISK_TOOL_KINDS.has(kind)) {
    pushIndicator(indicators, 'approval:not-required-high-risk', 'medium', `high-risk ${kind} tool executes while approval policy is never`)
  }
}

/** Build findings from indicator-bearing events + structural analysis. */
function buildFindings({ events, internal, sessions, approvalLogs, pluginInventory, indicatorSeverity, metadata }) {
  const findings = []
  const byCategory = new Map()
  const addInd = (category, eventId, code, severity, description) => {
    if (!byCategory.has(category)) byCategory.set(category, { events: new Set(), indicators: new Map(), refs: new Set() })
    const bucket = byCategory.get(category)
    bucket.events.add(eventId)
    const prev = bucket.indicators.get(code)
    if (!prev || SEVERITY_ORDER[severity] > SEVERITY_ORDER[prev.severity]) bucket.indicators.set(code, { severity, description })
    const ev = events.find((x) => x.eventId === eventId)
    if (ev?.source?.sourceId) bucket.refs.add(ev.source.sourceId)
  }
  const prefixes = [
    ['prompt_injection', ['prompt-injection:']],
    ['tool_exfiltration', ['tool-exfil:']],
    ['destructive_action', ['destructive:']],
    ['plugin_supply_chain', ['plugin:']],
    ['cua', ['cua:']],
    ['im', ['im:']],
    ['remote_sharing', ['remote:']],
    ['approval_anomaly', ['approval:pending', 'approval:unavailable', 'approval:not-required-high-risk', 'approval:orphan']],
    ['policy_weakening', ['policy:']],
    ['secret_exposure', ['secret:']],
    ['integrity_anomaly', ['integrity:']],
  ]
  for (const ev of events) {
    const ind = internal.get(ev.eventId)?.indicators ?? []
    for (const i of ind) {
      for (const [category, pres] of prefixes) {
        if (pres.some((p) => i.code.startsWith(p))) addInd(category, ev.eventId, i.code, i.severity, i.description)
      }
    }
  }
  // Structural / plugin / session-level findings that may not have event indicators.
  const addFinding = (category, severity, confidence, title, description, eventIds, evidenceRefs, recommendations, limitations) => {
    const uniqueIds = [...new Set(eventIds.filter(Boolean))]
    findings.push({ category, severity, confidence, title, description, eventIds: uniqueIds, evidenceRefs: [...new Set(evidenceRefs.filter(Boolean))], recommendations, limitations })
  }

  // Session-level diagnostics (computed before category findings so integrity findings can merge them).
  const diagEvents = []
  const diagRefs = []
  const diagParts = []
  for (const s of sessions) {
    const ds = s._diagSummary
    if (!ds) continue
    const serious = ['seq-gap', 'seq-duplicate', 'seq-out-of-order', 'malformed-line', 'header-missing', 'missing-type', 'duplicate-header']
    const hits = Object.entries(ds.kinds).filter(([k]) => serious.includes(k))
    const noResult = ds.toolCallsWithoutResult ?? []
    if (hits.length > 0 || noResult.length > 0) {
      diagRefs.push(ds.sourceId)
      diagParts.push(`${ds.sessionId}: ${hits.map(([k, n]) => `${k}×${n}`).join(', ')}${hits.length && noResult.length ? '; ' : ''}${noResult.length ? `tool-call-without-result×${noResult.length}` : ''}`)
      for (const ev of events) {
        if (ev.source?.sourceId === ds.sourceId && ev.risk?.indicators?.some((c) => c.startsWith('integrity:'))) diagEvents.push(ev.eventId)
      }
      const metaEv = events.find((ev) => ev.source?.sourceId === ds.sourceId && ev.action?.verb === 'session.metadata')
      if (metaEv) diagEvents.push(metaEv.eventId)
    }
  }

  for (const [category, bucket] of byCategory) {
    if (bucket.events.size === 0) continue
    const best = [...bucket.indicators.entries()].sort((a, b) => SEVERITY_ORDER[b[1].severity] - SEVERITY_ORDER[a[1].severity])
    const severity = best[0]?.[1].severity ?? 'low'
    const eventIds = [...bucket.events]
    const refs = [...bucket.refs]
    switch (category) {
      case 'prompt_injection':
        addFinding('prompt_injection', severity, 'medium', 'Untrusted content contains instruction-injection patterns',
          `Heuristic detection matched ${bucket.indicators.size} instruction-like pattern(s) in untrusted content (tool results or external/IM/context messages): ${best.map(([c]) => c).join(', ')}. In DSH, tool results and connector/IM content can enter the model context; check following tool calls for actions the operator did not intend.`,
          eventIds, refs,
          ['Preserve the raw content (it is evidence) and treat it as untrusted when re-running anything;', 'Review every tool call after each matched event; verify whether data left the host;', 'Do not re-inject the same content into a live agent session without sanitisation/allowlisting.'],
          ['Pattern matching is heuristic and can false-positive on security documentation or tests; review matched events manually.'])
        break
      case 'tool_exfiltration':
        addFinding('tool_exfiltration', severity, severity === 'high' ? 'high' : 'medium', 'Tool activity indicates possible data exfiltration / remote send',
          `Indicators: ${best.map(([c, v]) => `${c} (${v.severity})`).join(', ')}. This records observed tool arguments/results (attempted or completed); inspect the paired result events to determine whether the action succeeded.`,
          eventIds, refs,
          ['Check egress logs/firewall/proxy for the listed hosts and time window;', 'Rotate any credentials or files referenced by the tool calls;', 'Preserve raw evidence before any host/network changes.'],
          ['Indicators are derived from logged arguments/results; an attempted send may have failed (see result.status).'])
        break
      case 'destructive_action':
        addFinding('destructive_action', severity, 'medium', 'Potential destructive or anti-forensic command pattern observed',
          `Indicators: ${best.map(([c, v]) => `${c} (${v.severity})`).join(', ')}. The command pattern may delete or overwrite data; confirm whether it executed and whether backups/snapshots exist before any recovery step.`,
          eventIds, refs,
          ['Preserve evidence before touching the host; do not run cleanup commands;', 'Check backups and whether the command succeeded;', 'Review whether the command was authorised or injected.'],
          ['Pattern matching can false-positive on legitimate cleanup/automation; confirm against the paired result.'])
        break
      case 'plugin_supply_chain':
        if (!bucket.indicators.has('plugin:install-script') && !bucket.indicators.has('plugin:non-registry-source') && ![...bucket.indicators.keys()].some((c) => c.startsWith('plugin:baseline-'))) break
        addFinding('plugin_supply_chain', severity, 'high', 'Plugin inventory contains supply-chain risk indicators',
          `Supply-chain indicators observed in profile/plugin manifests: ${best.map(([c, v]) => `${c} (${v.severity})`).join(', ')}. DSH install scripts run outside the file sandbox and plugins operate with host permissions.`,
          eventIds, refs,
          ['Snapshot the profile directory, lockfile and node_modules before any change;', 'Review install script source and package provenance; pin versions;', 'If compromise is suspected, disable the profile on a copy and rotate credentials reachable by the plugin.'],
          ['Manifest flags are not proof of malice; legitimate plugins may use install scripts or local paths.'])
        break
      case 'cua':
        addFinding('cua', severity, 'medium', 'Computer Use (CUA) activity observed',
          `CUA-related events/tools were observed (${best.map(([c]) => c).join(', ')}). DSH CUA consent is keyed by bundle ID / normalized executable path and does not verify publisher identity; a CUA session can operate sensitive apps.`,
          eventIds, refs,
          ['List granted app consents and revoke anything not required;', 'Review the CUA action sequence and screenshots/logs;', 'Check whether untrusted content in the same session could have steered CUA actions.'],
          ['CUA activity may be legitimate; this finding only flags exposure and sensitive-app references.'])
        break
      case 'im':
        addFinding('im', severity, 'medium', 'IM / connector activity observed',
          `IM-related tools or inbound/outbound messages were observed (${best.map(([c]) => c).join(', ')}). DSH IM outbound paths include file send (im_send_file) which can read host-readable files; inbound content is untrusted.`,
          eventIds, refs,
          ['Review the IM channel/recipient allowlist and bot secrets;', 'Verify whether any file/message was actually delivered;', 'Preserve IM channel export if available and rotate bot credentials.'],
          ['IM events may be legitimate business messages; inspect targets and file paths.'])
        break
      case 'remote_sharing':
        addFinding('remote_sharing', severity, 'medium', 'Remote sharing / remote device activity observed',
          `Remote/liveshare/device-related actions were observed (${best.map(([c]) => c).join(', ')}). DSH remote sharing and remote-device pairings can expose or drive sessions; review permissions and active devices.`,
          eventIds, refs,
          ['List active shares and remote devices; revoke anything unexpected;', 'Check session audit for actions performed by viewers/remote devices;', 'Rotate pairing/login secrets if exposure is suspected.'],
          ['Remote activity may be legitimate; revoke only after preserving evidence and confirming with the owner.'])
        break
      case 'approval_anomaly':
        addFinding('approval_anomaly', severity, 'high', 'Approval anomalies (pending / never / high-risk requests)',
          `Approval indicators: ${best.map(([c, v]) => `${c} (${v.severity})`).join(', ')}. DSH approval records are log-only, per-session, allowed-once; a missing decision, unavailable outcome, or policy never changes the control story.`,
          eventIds, refs,
          ['Reconcile each approval/asked with its approval/decided; check pending requests;', 'Review why approval policy is never or high-risk tools lack approval;', 'Preserve session logs before changing profile policy.'],
          ['DSH does not record who answered an approval request; decidedBy may be unknown; pending may also mean a crash/truncation.'])
        break
      case 'policy_weakening':
        addFinding('policy_weakening', severity, 'high', 'Tool policy weakened or insecure baseline (danger-full-access / approval never)',
          `Policy indicators: ${best.map(([c, v]) => `${c} (${v.severity})`).join(', ')}. Full filesystem access and disabled approvals remove the main guardrails around tool execution.`,
          eventIds, refs,
          ['Confirm the change was authorised; restore a restrictive sandbox/approval policy after evidence preservation;', 'Review all tool calls made under the weakened policy;', 'Check whether the change correlates with untrusted content or a plugin/hook.'],
          ['Policy changes can be legitimate operator actions; correlation is temporal, not causal.'])
        break
      case 'secret_exposure':
        addFinding('secret_exposure', severity, 'medium', 'Secret-like values detected in logs/tool activity',
          `Secret patterns matched in evidence: ${best.map(([c]) => c).join(', ')}. Values are masked in this pack; raw snapshots (if included) still contain them.`,
          eventIds, refs,
          ['Treat matched secrets as compromised until proven otherwise; rotate them;', 'Check whether the secret appeared in outbound tool arguments/results;', 'Restrict distribution of this pack and raw snapshots.'],
          ['Pattern matching can flag synthetic/test values; confirm before rotation.'])
        break
      case 'integrity_anomaly': {
        const mergedIds = [...new Set([...eventIds, ...diagEvents])]
        const mergedRefs = [...new Set([...refs, ...diagRefs])]
        addFinding('integrity_anomaly', severity, 'high', 'Session log integrity anomalies or missing tool results',
          `Integrity indicators: ${best.map(([c, v]) => `${c} (${v.severity})`).join(', ')}.${diagParts.length ? ` Session diagnostics: ${diagParts.join(' | ')}.` : ''} Source logs are application-level JSONL, not tamper-proof; gaps/truncation may indicate crash, concurrent write, or tampering.`,
          mergedIds, mergedRefs,
          ['Compare the raw log hash with the original export/host copy;', 'Check whether the session continued after the gap;', 'Do not rewrite the original session log; preserve it and record the anomaly.'],
          ['Seq gaps can also result from non-contiguous exports or future DSH versions; review raw line numbers.'])
        break
      }
      default:
        break
    }
  }

  if (diagParts.length > 0 && !byCategory.has('integrity_anomaly')) {
    addFinding('integrity_anomaly', 'medium', 'high', 'Source log diagnostics (gaps / malformed / missing results)',
      `Session diagnostics: ${diagParts.join(' | ')}. Raw logs were not modified; see evidence-index.json for per-source diagnostics.`,
      [...new Set(diagEvents)], [...new Set(diagRefs)],
      ['Compare against original export; review lines around gaps in the raw snapshot;', 'Check crash/truncation/concurrent-write hypotheses before concluding tampering.'],
      ['Seq gaps/malformed lines can arise from export tooling or crashes; this is a signal to verify, not a conclusion.'])
  }

  // Plugin inventory summary (info) so the pack always records plugin coverage.
  if (pluginInventory?.inventory?.length) {
    const inv = pluginInventory.inventory
    const flagged = inv.filter((p) => p.flags?.length)
    const evIds = events.filter((e) => e.action?.verb === 'plugin.profile' || e.action?.verb === 'plugin.observed' || e.action?.verb === 'plugin.removed').map((e) => e.eventId)
    const refs = [...new Set(inv.map((p) => p.manifestSourceId).filter(Boolean))]
    addFinding('plugin_supply_chain', 'info', 'high', 'Plugin inventory snapshot recorded',
      `Recorded ${inv.length} plugin entr${inv.length === 1 ? 'y' : 'ies'} (${inv.filter((p) => p.installed).length} installed, ${flagged.length} flagged). Baseline diff: ${pluginInventory.baseline ? `+${pluginInventory.baseline.added.length} added, ~${pluginInventory.baseline.changed.length} version-changed, -${pluginInventory.baseline.removed.length} removed` : 'not supplied'}.`,
      evIds, refs,
      ['Reconcile inventory against your approved plugin allowlist;', 'Diff against a known-good baseline if available (--baseline-plugins).'],
      ['Inventory covers only the supplied profile/node_modules; global or other profiles may differ.'])
  }

  // Always add a low-severity context finding when no findings at all? Not needed; keep empty allowed.
  findings.sort((a, b) => {
    const s = SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity]
    if (s !== 0) return s
    return a.category.localeCompare(b.category)
  })
  findings.forEach((f, i) => {
    f.findingId = `F-${String(i + 1).padStart(2, '0')}`
  })
  // Reorder keys for stable schema shape.
  return findings.map((f) => ({
    findingId: f.findingId,
    category: f.category,
    title: f.title,
    severity: f.severity,
    confidence: f.confidence,
    description: f.description,
    eventIds: f.eventIds,
    evidenceRefs: f.evidenceRefs,
    recommendations: f.recommendations,
    limitations: f.limitations,
  }))
}

/** Build impact assessment. */
function buildImpact({ events, internal, sessions, approvalLogs, auditLogs = [], pluginInventory, findings, metadata, indicatorSeverity }) {
  const toolCounts = new Map()
  const hosts = new Set()
  const sensitivePaths = new Set()
  const emails = new Set()
  const cuaApps = new Set()
  const imTargets = new Set()
  const remoteTargets = new Set()
  const tools = []
  for (const ev of events) {
    if (ev.tool?.name) {
      const cur = toolCounts.get(ev.tool.name) ?? { name: ev.tool.name, kind: ev.tool.kind ?? 'other', count: 0, risk: ev.tool.risk ?? 'unknown' }
      cur.count += 1
      toolCounts.set(ev.tool.name, cur)
    }
    const vals = ev.parameters?.values ?? {}
    const valStrings = flattenStrings(vals).filter((s) => typeof s === 'string' && !s.includes('…'))
    // Hosts from any URL in values (url/command/message/...) and summary.
    for (const s of [...valStrings, ...(ev.summary ? [ev.summary] : [])]) {
      for (const m of s.matchAll(URL_RE)) {
        try { const u = new URL(m[0]); if (u.hostname) hosts.add(u.hostname.toLowerCase()) } catch { /* ignore */ }
      }
    }
    // Sensitive paths from unclipped values only.
    for (const p of extractSensitivePaths(valStrings)) sensitivePaths.add(p)
    for (const s of valStrings) for (const m of s.matchAll(EMAIL_RE)) emails.add(m[0].toLowerCase())
    // CUA apps.
    if (ev.tool?.kind === 'cua' || ev.action?.verb?.startsWith('cua.')) {
      for (const k of ['app', 'application', 'app_name', 'bundleId', 'bundle_id']) if (typeof vals[k] === 'string') cuaApps.add(clip(vals[k], 60))
      if (ev.target?.startsWith('app:')) cuaApps.add(clip(ev.target.slice(4), 60))
    }
    // Remote targets: tool + mode/scope, never call ids.
    if (ev.tool?.kind === 'remote' || ev.action?.verb?.startsWith('remote.')) {
      const parts = [ev.tool?.name ?? ev.action?.verb?.replace(/^remote\./, 'remote')]
      if (typeof vals.mode === 'string') parts.push(vals.mode)
      if (typeof vals.scope === 'string') parts.push(vals.scope)
      remoteTargets.add(clip(parts.filter(Boolean).join(':'), 100))
    }
    // IM targets: explicit recipients/channels/emails, never file paths/call ids.
    if (ev.tool?.kind === 'im' || ev.action?.verb?.startsWith('im.')) {
      for (const k of ['to', 'recipient', 'recipients', 'chat_id', 'channel', 'email']) {
        const v = vals[k]
        if (typeof v === 'string') imTargets.add(clip(v, 100))
        else if (Array.isArray(v)) for (const x of v) if (typeof x === 'string') imTargets.add(clip(x, 100))
      }
    }
    // Secret scanning of unclipped values was already handled per event; no secrets stored here.
  }
  for (const e of [...emails]) {
    if (e.includes('@') && !e.endsWith('example.invalid')) imTargets.add(clip(e, 100))
  }
  tools.push(...[...toolCounts.values()].sort((a, b) => b.count - a.count || a.name.localeCompare(b.name)))

  const asked = events.filter((e) => e.action?.verb === 'approval.requested').length
  const decidedEvents = events.filter((e) => e.action?.verb === 'approval.decided')
  const decisions = {}
  for (const e of decidedEvents) decisions[e.approval?.decision ?? 'unknown'] = (decisions[e.approval?.decision ?? 'unknown'] ?? 0) + 1
  const decidedIds = new Set(decidedEvents.map((e) => e.approval?.approvalId).filter(Boolean))
  const askedIds = [...new Set(events.filter((e) => e.action?.verb === 'approval.requested').map((e) => e.approval?.approvalId).filter(Boolean))]
  const pendingIds = askedIds.filter((id) => !decidedIds.has(id))
  const pending = pendingIds.length
  const policies = {
    sandboxModes: [...new Set(events.filter((e) => e.action?.verb === 'policy.sandbox_mode').map((e) => e.target?.split(':').slice(1).join(':') ?? null).filter(Boolean))],
    permissionPresets: [...new Set(events.filter((e) => e.action?.verb === 'policy.permission_preset').map((e) => e.target?.split(':').slice(1).join(':') ?? null).filter(Boolean))],
    approvalPolicies: [...new Set(events.filter((e) => e.action?.verb === 'policy.approval_policy').map((e) => e.target?.split(':').slice(1).join(':') ?? null).filter(Boolean))],
    dangerFullAccessObserved: events.some((e) => e.risk?.indicators?.some((c) => c === 'policy:full-access' || c === 'policy:insecure-baseline' || c === 'policy:weakening') && (e.target ?? '').includes('danger-full-access')),
    approvalNeverObserved: events.some((e) => (e.target ?? '').includes('approval/policy:never') || e.risk?.indicators?.includes('policy:approvals-disabled')),
  }
  const inv = pluginInventory?.inventory ?? []
  const pluginImpact = {
    count: inv.length,
    installed: inv.filter((p) => p.installed).length,
    flagged: inv.filter((p) => p.flags?.length).length,
    installScripts: inv.filter((p) => p.flags?.some((f) => f.code === 'install-script')).length,
    nonRegistry: inv.filter((p) => p.flags?.some((f) => f.code === 'non-registry-source')).length,
    baseline: pluginInventory?.baseline ? { added: pluginInventory.baseline.added.length, changed: pluginInventory.baseline.changed.length, removed: pluginInventory.baseline.removed.length } : null,
    flaggedPlugins: inv.filter((p) => p.flags?.length).map((p) => ({ name: p.name, version: p.version ?? null, risk: p.risk, flags: p.flags.map((f) => f.code) })),
  }
  const indicatorCounts = {}
  for (const [code, sev] of indicatorSeverity.entries()) indicatorCounts[code] = sev
  const evidenceGaps = []
  if (!sessions.length) evidenceGaps.push('No session logs supplied; timeline lacks host-side tool/approval events.')
  if (!approvalLogs.length) evidenceGaps.push('No standalone approval log supplied; approvals derive only from session logs.')
  if (auditLogs.length > 0) {
    const auditTypes = new Set()
    let chainFailures = 0
    for (const log of auditLogs) {
      if (log.chain?.verified === false) chainFailures += 1
      for (const entry of log.records ?? []) {
        if (typeof entry.record?.type === 'string') auditTypes.add(entry.record.type)
      }
    }
    if (!auditTypes.has('cua.operation') && !auditTypes.has('cua.approval')) {
      evidenceGaps.push('A dsh-audit-log was supplied but contains no cua.operation/cua.approval records; CUA activity may predate the evidence bridge, be disabled, or have occurred outside the observed host events.')
    }
    if (chainFailures > 0) {
      evidenceGaps.push(`dsh-audit-log internal hash-chain verification failed for ${chainFailures} file(s); treat its records as potentially altered and compare with the original/exported copy.`)
    }
  }
  if (!inv.length) evidenceGaps.push('No plugin inventory supplied; plugin supply-chain coverage is absent.')
  if (!metadata || !metadata.incident) evidenceGaps.push('Metadata incomplete (organization/host/incident identifiers may be placeholders).')
  const diagCounts = sessions.reduce((acc, s) => { for (const d of s.diagnostics ?? []) acc[d.kind] = (acc[d.kind] ?? 0) + 1; return acc }, {})
  if (Object.keys(diagCounts).length) evidenceGaps.push(`Session diagnostics recorded (${Object.entries(diagCounts).map(([k, n]) => `${k}×${n}`).join(', ')}); verify against original export.`)
  if (pluginInventory && pluginInventory.baseline === null) evidenceGaps.push('No plugin baseline supplied; added/removed/version-changed plugins cannot be determined.')
  evidenceGaps.push('No host/network/EDR/dsh-ee control-plane telemetry included; corroborate egress and authentication separately.')

  return {
    highestFindingSeverity: findings.reduce((acc, f) => maxSeverity(acc, f.severity), 'info'),
    sessions: {
      count: sessions.length,
      ids: sessions.map((s) => s.header?.id ?? s.sessionId ?? s.sourceId),
      sources: sessions.map((s) => ({ sourceId: s.sourceId, displayPath: s.displayPath, sessionId: s.header?.id ?? null, events: s.stats?.events ?? 0, timeWindow: { from: s.stats?.minTimeIso ?? null, to: s.stats?.maxTimeIso ?? null } })),
    },
    eventCount: events.length,
    tools,
    approvals: { asked, decided: decidedEvents.length, pending, pendingIds, decisions },
    policies,
    sensitivePaths: [...sensitivePaths].sort().slice(0, 50),
    networkHosts: [...hosts].sort().slice(0, 50),
    imTargets: [...imTargets].sort().slice(0, 30),
    cuaApps: [...cuaApps].sort().slice(0, 30),
    remoteTargets: [...remoteTargets].sort().slice(0, 30),
    plugins: pluginImpact,
    indicatorCounts,
    evidenceGaps,
  }
}

function buildLimitations({ metadata, environmentExplicit, sessions, approvalLogs, auditLogs = [], pluginInventory, rawIncluded, redactMode, generatedAt, host, dshVersion, homeInputAllowed, ephemeralKey }) {
  const out = [
    'NOT A CERTIFICATION AND NOT LEGAL EVIDENCE: this incident pack is an incident-response support artifact; it is not an audit opinion, 等保/ISO/SOC 2 certification, forensic lab report, or legal evidence. Chain-of-custody, admissibility and retention must be confirmed with your legal/compliance team.',
    'COLLECTION-TIME INTEGRITY ONLY: the SHA-256 chain and Ed25519 signature are computed at collection time. They prove the pack has not changed since collection/signing; they do NOT prove the source logs were authentic, complete, or unmodified before collection. Anchor the head hash and verification receipt in a separate WORM/ticketing system.',
    'EXPLICIT INPUTS ONLY: the collector read only the paths supplied on the command line; it never scans ~/.dsh or other default locations. Evidence completeness is limited to the supplied artifacts.',
    'DSH LOGS ARE APPLICATION-LEVEL: session JSONL is append-oriented but not cryptographically protected on the host; a host administrator or process can alter or truncate it. Seq gaps, malformed lines and unknown event types are reported, not silently repaired.',
    'HEURISTIC RISK INDICATORS: prompt-injection, exfiltration, supply-chain, CUA/IM/remote and secret indicators are deterministic heuristics over logged arguments/results. They can false-positive (tests, documentation, security tooling) and false-negative (obfuscation, missing events). They are not proof of compromise or malicious intent.',
    'APPROVAL LIMITS: DSH approval/asked and approval/decided are log-only, per-session, allowed-once events; the actor who answered is not recorded (decidedBy is usually unknown). Pending approvals can also mean crash/truncation. Approval policy never and danger-full-access are reported as observed.',
    'REDACTION LIMITS: timeline outputs mask known secret patterns and truncate excerpts; redaction is best-effort and cannot catch every sensitive datum (PII, proprietary content, novel credential formats). Strict mode omits previews; full mode lengthens previews but still masks detected secrets.',
    rawIncluded
      ? 'RAW SNAPSHOTS INCLUDED: evidence/snapshot/** contains byte-exact copies of the supplied inputs and is NOT redacted. The pack must be handled as confidential/restricted; secrets present in the inputs remain in those files.'
      : 'NO RAW SNAPSHOTS INCLUDED: raw inputs were hashed and referenced by input path; only the timeline/derived files are in the pack. Preserve the originals separately and verify their SHA-256 against evidence-index.json.',
    'SIGNING KEY: if an ephemeral key was used, the public key is embedded and only proves the pack was not changed after signing; production verifiers must pin the public key out of band and protect the private key (HSM/offline custody).',
    'CLOCK TRUST: timestamps come from source logs (epoch ms) and the collector clock; clock skew/NTP issues are not detected or corrected. Cross-source correlation relies on timestamps and identifiers.',
    'SCOPE EXCLUSIONS: no memory, disk image, network capture, EDR, dsh-ee control-plane audit export, or host registry/service state is collected. DSH version compatibility of parsed events is based on 0.3.0-rc.3 known event vocabulary; other versions may add events.',
    'NO AUTOMATED CONTAINMENT: the tool never deletes, quarantines, disables, or bans anything. All containment/recovery actions in PLAYBOOK.md are advisory and require human authorisation.',
    `COLLECTOR: dsh-ir v0.2.2 ran at ${generatedAt}; redaction profile=${redactMode}; dshVersion=${dshVersion}; sessions=${sessions.length}; approvalLogs=${approvalLogs.length}; ${auditLogs.length > 0 ? `auditLogs=${auditLogs.length}; ` : ''}pluginInputs=${pluginInventory ? 1 : 0}.`,
  ]
  if (auditLogs.length > 0) {
    out.push('DSH-AUDIT-LOG INTERNAL CHAIN: the supplied JSONL was re-verified only for each record hash and adjacent prev/seq links. The sibling .state.json anchor is not read, so deletion of a prefix and a fully rewritten self-consistent chain cannot be detected here; compare the head hash with the audit log state/anchor or an external WORM copy.')
    const auditTypes = new Set()
    for (const log of auditLogs) for (const entry of log.records ?? []) if (typeof entry.record?.type === 'string') auditTypes.add(entry.record.type)
    if (auditTypes.has('cua.operation')) {
      out.push('CUA OPERATION OUTCOME: cua.operation records state that the native request settled. The host cua/operation-submit event does not expose success/failure/cancellation, so result.status is unknown for settled records and must be correlated with session tool results for the actual outcome.')
    }
    if (auditTypes.has('cua.approval')) {
      out.push('CUA APPROVAL OBSERVATION: cua.approval records come from a best-effort, pass-through user-questions waterfall observer, not a native durable CUA approval event. Requests that completed before the plugin loaded, pending requests at crash time, or approvals handled outside that waterfall are not covered; the actor field identifies the source (dsh-cua), not the human decider.')
    }
  }
  if (!environmentExplicit) out.push('METADATA DEFAULT: environment was not supplied and defaulted to "production"; organization/host identifiers may be placeholders.')
  if (homeInputAllowed) out.push('HOME-DIRECTORY INPUT: --allow-home-input was used; inputs came from the operator home directory. Confirm you collected from an authorised snapshot, not a live profile.')
  if (ephemeralKey) out.push('EPHEMERAL SIGNING KEY: this pack was signed with a freshly generated ephemeral Ed25519 key whose private key was discarded.')
  return out
}
