/**
 * Read-only parser for approval logs.
 *
 * Accepted JSONL records (one per line):
 *  1. Raw DSH approval audit events, optionally exported standalone:
 *       {"type":"approval/asked","id":"apr-1","toolName":"bash","callId":"call-1","reason":"...","sessionId":"...","seq":12,"time":<ms>}
 *       {"type":"approval/decided","id":"apr-1","outcome":"allowed-once","sessionId":"...","seq":13,"time":<ms>}
 *     `data` may wrap the fields as in the session log:
 *       {"type":"approval/asked","data":{"id":"apr-1","toolName":"bash"},...}
 *  2. Compact approval records (single line for a full or pending request):
 *       {"approvalId":"apr-2","sessionId":"...","toolName":"im_send_file","callId":"call-2",
 *        "reason":"...","requestedAt":"2026-12-10T09:15:00Z","decidedAt":"2026-12-10T09:15:30Z",
 *        "outcome":"rejected","decidedBy":"user:alice","policy":"ask"}
 *     `requestedAt`/`askedAt`/`createdAt`, `decidedAt`/`decided_at`, `outcome`/`decision` accept
 *     ISO-8601 strings or epoch milliseconds. Missing outcome => pending.
 *
 * DSH itself only writes approval/asked + approval/decided into the session log (log-only,
 * per-session, pair by `id`). This module also accepts a standalone export in either shape.
 */

import { sha256Hex } from './integrity.mjs'

export const APPROVAL_OUTCOMES = ['allowed-once', 'rejected', 'cancelled', 'unavailable']

export function parseTimeMs(value) {
  if (value === null || value === undefined || value === '') return null
  if (typeof value === 'number' && Number.isFinite(value)) {
    if (value <= 0) return null
    return value < 1e11 ? Math.round(value * 1000) : Math.round(value)
  }
  if (typeof value === 'string') {
    const trimmed = value.trim()
    if (/^\d+$/.test(trimmed)) {
      const n = Number(trimmed)
      return n < 1e11 ? n * 1000 : n
    }
    const ms = Date.parse(trimmed)
    return Number.isNaN(ms) ? null : ms
  }
  return null
}

export function msToIso(ms) {
  if (!Number.isFinite(ms)) return null
  return new Date(ms).toISOString()
}

export function normalizeDecision(raw) {
  if (raw === null || raw === undefined || raw === '') return { decision: 'pending', rawOutcome: null }
  const s = String(raw).trim().toLowerCase()
  const map = {
    'allowed-once': 'allowed-once',
    allowed_once: 'allowed-once',
    allow: 'allowed-once',
    allowed: 'allowed-once',
    approved: 'allowed-once',
    approve: 'allowed-once',
    ok: 'allowed-once',
    rejected: 'rejected',
    reject: 'rejected',
    denied: 'rejected',
    deny: 'rejected',
    cancelled: 'cancelled',
    canceled: 'cancelled',
    unavailable: 'unavailable',
    pending: 'pending',
    requested: 'pending',
  }
  return { decision: map[s] ?? 'pending', rawOutcome: String(raw) }
}

function pickApprovalData(parsed) {
  const d = parsed.data && typeof parsed.data === 'object' && !Array.isArray(parsed.data) ? parsed.data : {}
  return { ...parsed, ...d }
}

function rawApprovalRecord(parsed, lineNo, line, kind) {
  const r = pickApprovalData(parsed)
  const approvalId = r.id ?? r.approvalId ?? parsed.id ?? null
  const toolName = r.toolName ?? r.tool ?? null
  const callId = r.callId ?? r.call_id ?? null
  const reason = typeof r.reason === 'string' ? r.reason : null
  const sessionId = r.sessionId ?? r.session_id ?? (typeof parsed.sessionId === 'string' ? parsed.sessionId : null)
  const seq = Number.isSafeInteger(parsed.seq) ? parsed.seq : Number.isSafeInteger(r.seq) ? r.seq : null
  const timeMs = parseTimeMs(parsed.time ?? r.time ?? r.requestedAt ?? r.requested_at ?? r.decidedAt ?? r.decided_at)
  const outcome = kind === 'decided' ? (r.outcome ?? r.decision ?? null) : null
  return {
    kind,
    sourceType: kind === 'decided' ? 'approval/decided' : 'approval/asked',
    approvalId: approvalId === null || approvalId === undefined ? null : String(approvalId),
    toolName: typeof toolName === 'string' ? toolName : null,
    callId: typeof callId === 'string' ? callId : null,
    reason,
    sessionId: typeof sessionId === 'string' ? sessionId : null,
    seq,
    timeMs,
    outcome,
    decidedBy: r.decidedBy ?? r.decided_by ?? null,
    policy: r.policy ?? null,
    line: lineNo,
    lineSha256: sha256Hex(line),
  }
}

function compactRecord(parsed, lineNo, line) {
  const approvalId = parsed.approvalId ?? parsed.id ?? null
  if (approvalId === null || approvalId === undefined) return null
  const toolName = parsed.toolName ?? parsed.tool ?? parsed.tool_name ?? null
  const rawOutcome = parsed.outcome ?? parsed.decision ?? parsed.result ?? null
  const requestedAtMs = parseTimeMs(parsed.requestedAt ?? parsed.askedAt ?? parsed.createdAt ?? parsed.created_at ?? parsed.asked_at)
  const decidedAtMs = parseTimeMs(parsed.decidedAt ?? parsed.decided_at ?? parsed.updatedAt ?? parsed.resolvedAt)
  const outcome = rawOutcome === null || rawOutcome === undefined ? null : rawOutcome
  return {
    kind: 'compact',
    sourceType: 'approval-record',
    approvalId: String(approvalId),
    toolName: typeof toolName === 'string' ? toolName : null,
    callId: typeof (parsed.callId ?? parsed.call_id) === 'string' ? (parsed.callId ?? parsed.call_id) : null,
    reason: typeof parsed.reason === 'string' ? parsed.reason : null,
    sessionId: typeof (parsed.sessionId ?? parsed.session_id) === 'string' ? (parsed.sessionId ?? parsed.session_id) : null,
    seq: Number.isSafeInteger(parsed.seq) ? parsed.seq : null,
    requestedAtMs,
    decidedAtMs,
    outcome,
    decidedBy: parsed.decidedBy ?? parsed.decided_by ?? null,
    policy: parsed.policy ?? null,
    line: lineNo,
    lineSha256: sha256Hex(line),
  }
}

/**
 * Parse approval-log text into paired approval requests.
 * @param {string} text
 * @param {{sourceId?: string, displayPath?: string}} [opts]
 */
export function parseApprovalText(text, opts = {}) {
  const sourceId = opts.sourceId ?? 'src_approval'
  const displayPath = opts.displayPath ?? '(approval log)'
  const cleanText = text.charCodeAt(0) === 0xfeff ? text.slice(1) : text
  const rawLines = cleanText.replace(/\r\n?/g, '\n').split('\n')
  if (rawLines.length > 0 && rawLines[rawLines.length - 1] === '') rawLines.pop()

  const diagnostics = []
  const diag = (entry) => diagnostics.push(entry)
  /** @type {Map<string, any>} */
  const groups = new Map()
  let malformed = 0
  let skipped = 0
  let records = 0

  const ensureGroup = (id) => {
    if (!groups.has(id)) groups.set(id, { approvalId: id, asked: [], decided: [], compact: [] })
    return groups.get(id)
  }

  for (let idx = 0; idx < rawLines.length; idx += 1) {
    const lineNo = idx + 1
    const line = rawLines[idx]
    if (line.trim() === '') continue
    let parsed
    try {
      parsed = JSON.parse(line)
    } catch (err) {
      malformed += 1
      diag({ kind: 'malformed-line', line: lineNo, severity: 'error', message: `JSON parse failed: ${err.message}`, lineSha256: sha256Hex(line) })
      continue
    }
    if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
      malformed += 1
      diag({ kind: 'malformed-line', line: lineNo, severity: 'error', message: 'approval log record is not an object' })
      continue
    }
    if (parsed.type === 'approval/asked' || parsed.type === 'approval/decided') {
      const rec = rawApprovalRecord(parsed, lineNo, line, parsed.type === 'approval/decided' ? 'decided' : 'asked')
      if (!rec.approvalId) {
        diag({ kind: 'missing-approval-id', line: lineNo, severity: 'error', message: 'approval event has no id' })
        continue
      }
      records += 1
      const g = ensureGroup(rec.approvalId)
      if (rec.kind === 'decided') g.decided.push(rec)
      else g.asked.push(rec)
      continue
    }
    if (parsed.type === 'session' || typeof parsed.type === 'string') {
      // Session logs may be passed as approval-log input; only approval events are used.
      skipped += 1
      continue
    }
    // Compact record: needs an id-ish key and at least one approval field.
    const looksCompact = (parsed.approvalId !== undefined || parsed.id !== undefined)
      && (parsed.toolName !== undefined || parsed.outcome !== undefined || parsed.decision !== undefined || parsed.requestedAt !== undefined)
    if (looksCompact) {
      const rec = compactRecord(parsed, lineNo, line)
      if (!rec) {
        diag({ kind: 'missing-approval-id', line: lineNo, severity: 'error', message: 'compact record has no approvalId/id' })
        continue
      }
      records += 1
      ensureGroup(rec.approvalId).compact.push(rec)
      continue
    }
    skipped += 1
    diag({ kind: 'unsupported-record', line: lineNo, severity: 'info', message: 'record is neither a DSH approval event nor a compact approval record; skipped' })
  }

  const approvals = []
  for (const g of groups.values()) {
    const asked = g.asked[0] ?? null
    const decided = g.decided[0] ?? null
    const compact = g.compact[0] ?? null
    const duplicateCount = Math.max(0, g.asked.length - 1) + Math.max(0, g.decided.length - 1) + Math.max(0, g.compact.length - 1)
    if (duplicateCount > 0) diag({ kind: 'duplicate-records', approvalId: g.approvalId, severity: 'warning', message: `${duplicateCount} duplicate approval record(s) ignored after the first` })
    if (g.compact.length > 0 && (asked || decided)) {
      diag({ kind: 'mixed-record-shapes', approvalId: g.approvalId, severity: 'warning', message: 'approvalId appears in both raw and compact form; compact form ignored' })
    }
    const useCompact = !asked && !decided && compact
    const toolName = asked?.toolName ?? compact?.toolName ?? null
    const callId = asked?.callId ?? compact?.callId ?? null
    const reason = asked?.reason ?? compact?.reason ?? null
    const sessionId = asked?.sessionId ?? decided?.sessionId ?? compact?.sessionId ?? null
    const seq = asked?.seq ?? decided?.seq ?? compact?.seq ?? null
    const policy = asked?.policy ?? compact?.policy ?? null
    const rawOutcome = decided?.outcome ?? compact?.outcome ?? null
    const { decision, rawOutcome: rawOutcomeNorm } = normalizeDecision(rawOutcome)
    const isPending = decision === 'pending'
    if (rawOutcome !== null && rawOutcome !== undefined && rawOutcomeNorm && decision === 'pending') {
      diag({ kind: 'unknown-outcome', approvalId: g.approvalId, severity: 'warning', message: `unknown approval outcome "${rawOutcomeNorm}"; treated as pending` })
    }
    const askedAtMs = useCompact
      ? (compact.requestedAtMs ?? compact.decidedAtMs ?? null)
      : (asked?.timeMs ?? null)
    const decidedAtMs = useCompact
      ? (isPending ? null : (compact.decidedAtMs ?? compact.requestedAtMs ?? null))
      : (decided?.timeMs ?? null)
    if (!useCompact && asked && decided && asked.timeMs !== null && decided.timeMs !== null && decided.timeMs < asked.timeMs) {
      diag({ kind: 'decided-before-asked', approvalId: g.approvalId, severity: 'warning', message: 'approval/decided time precedes approval/asked time' })
    }
    if (askedAtMs === null && decidedAtMs === null) {
      diag({ kind: 'missing-time', approvalId: g.approvalId, severity: 'warning', message: 'approval has no timestamp; collector will fall back to collection time' })
    }
    const recordsUsed = [asked, decided, compact].filter(Boolean)
    approvals.push({
      approvalId: g.approvalId,
      toolName,
      callId,
      reason,
      sessionId,
      seq,
      policy,
      decision,
      rawOutcome,
      decidedBy: decided?.decidedBy ?? compact?.decidedBy ?? null,
      askedAtMs,
      askedAtIso: msToIso(askedAtMs),
      decidedAtMs,
      decidedAtIso: msToIso(decidedAtMs),
      pending: isPending,
      sourceTypes: [...new Set(recordsUsed.map((r) => r.sourceType))],
      askedRecord: asked ?? (useCompact ? compact : null),
      decidedRecord: decided ?? (useCompact && rawOutcome !== null && rawOutcome !== undefined ? compact : null),
      line: recordsUsed[0]?.line ?? null,
      lineSha256: recordsUsed[0]?.lineSha256 ?? null,
      sourceId,
      displayPath,
    })
  }
  approvals.sort((a, b) => {
    const ta = a.askedAtMs ?? a.decidedAtMs ?? Number.MAX_SAFE_INTEGER
    const tb = b.askedAtMs ?? b.decidedAtMs ?? Number.MAX_SAFE_INTEGER
    if (ta !== tb) return ta - tb
    return a.approvalId.localeCompare(b.approvalId)
  })

  return {
    sourceId,
    displayPath,
    approvals,
    diagnostics,
    stats: {
      lines: rawLines.length,
      records,
      approvals: approvals.length,
      pending: approvals.filter((a) => a.pending).length,
      malformed,
      skipped,
    },
  }
}


