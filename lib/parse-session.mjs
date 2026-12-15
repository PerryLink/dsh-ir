/**
 * Read-only parser for DSH session logs.
 *
 * Supported physical encodings:
 *   - plain JSONL (`.jsonl`)
 *   - DSH's Zstandard frame log (`.jsonl.zstd`, concatenated zstd frames; requires
 *     Node's built-in zstd, tested on Node 24.22; Node >= 22.19)
 *
 * Wire format (DSH v4, observed in dsh 0.3.0-rc.2):
 *   line 1: {"type":"session","version":4,"id":"...","createdAt":<epoch ms>,
 *            "cwd":"...","isSeeded":false,"delegationDepth":0, ...}
 *   line N: {"type":"<known event>","seq":<0-based>, "time":<epoch ms>, "data":{...}}
 *           optionally "ignorable": true for unknown event types
 *
 * The parser is deliberately tolerant: corrupt/truncated logs are evidence too.
 * Malformed lines, seq gaps/duplicates and unknown event types are recorded as
 * diagnostics instead of aborting. Raw files are never modified.
 */

import { zstdDecompressSync } from 'node:zlib'
import { IrError } from './fs-util.mjs'
import { sha256Hex } from './integrity.mjs'

/** Known session event types from deepseek-harness 0.3.0-rc.2 (known-event-types.ts). */
export const KNOWN_SESSION_EVENT_TYPES = new Set([
  'action-cards/decision',
  'agent-preset/selected',
  'agent/inbox/spliced',
  'approval/asked',
  'approval/decided',
  'approval/policy',
  'assistant/attempt',
  'assistant/message',
  'command/done',
  'command/run',
  'compaction/end',
  'compaction/prune',
  'compaction/start',
  'compaction/summary',
  'deliverables/presented',
  'developer/message',
  'feedback/message-delete',
  'feedback/message-put',
  'feedback/record',
  'goal/change',
  'hook/invoked',
  'hook/result',
  'image/offload',
  'job/registered',
  'job/settled',
  'llm/retry',
  'llm/retry-started',
  'model/selection',
  'permission/preset',
  'plan/mode',
  'request/context',
  'request/header',
  'sandbox/mode',
  'schedule/change',
  'session-log-deepseek/delivery-accepted',
  'session/end-seed',
  'session/title',
  'session/title-llm-request',
  'step/end',
  'step/start',
  'subagent/catalog',
  'subagent/descriptor',
  'subagent/model-selection-policy',
  'system/message',
  'team/member',
  'team/message/delivered',
  'team/message/queued',
  'team/mode',
  'team/task',
  'todo/write',
  'tool-workflow/agent-end',
  'tool-workflow/agent-start',
  'tool-workflow/run-end',
  'tool-workflow/run-start',
  'tool/call',
  'tool/ptc-dispatch',
  'tool/ptc-dispatch-start',
  'tool/result',
  'turn/end',
  'turn/start',
  'user/message',
  'web/deepseek-search-llm-request',
  'working-directory/change',
  'workspace-root/change',
  'workspace/changes',
])

export const ZSTD_MAGIC = Buffer.from([0x28, 0xb5, 0x2f, 0xfd])
export const MAX_DECODED_BYTES_DEFAULT = 128 * 1024 * 1024

function asFiniteNumber(v) {
  return typeof v === 'number' && Number.isFinite(v) ? v : null
}

function epochMsToIso(ms) {
  if (!Number.isFinite(ms)) return null
  try {
    return new Date(ms).toISOString()
  } catch {
    return null
  }
}

function isZstdBuffer(buffer) {
  return buffer.length >= 4 && buffer.subarray(0, 4).equals(ZSTD_MAGIC)
}

/**
 * Decode a physical session log buffer (plain JSONL or zstd frames) to UTF-8 text.
 * @param {Buffer} buffer
 * @param {{maxDecodedBytes?: number}} [opts]
 */
export function decodeLogBuffer(buffer, opts = {}) {
  const maxDecodedBytes = opts.maxDecodedBytes ?? MAX_DECODED_BYTES_DEFAULT
  const compressed = isZstdBuffer(buffer)
  let text
  let notes = []
  if (compressed) {
    if (typeof zstdDecompressSync !== 'function') {
      throw new IrError(
        'this Node.js lacks built-in zstd; use Node >= 22.19 or decompress the .jsonl.zstd file first (e.g. `zstd -d`)',
        'ZSTD_UNSUPPORTED',
        2,
      )
    }
    let decoded
    try {
      decoded = zstdDecompressSync(buffer, { maxOutputLength: maxDecodedBytes })
    } catch (err) {
      if (err?.code === 'ERR_BUFFER_TOO_LARGE') {
        throw new IrError(`decompressed session log exceeds ${maxDecodedBytes} bytes`, 'DECODED_TOO_LARGE', 2)
      }
      throw new IrError(`zstd decode failed: ${err.message}`, 'ZSTD_DECODE_FAILED', 2)
    }
    try {
      text = new TextDecoder('utf-8', { fatal: true }).decode(decoded)
    } catch {
      text = decoded.toString('utf8')
      notes.push('UTF-8 decoding was not strict; invalid byte sequences were replaced')
    }
    return {
      text,
      compression: 'zstd',
      decodedBytes: decoded.length,
      decodedSha256: sha256Hex(decoded),
      notes,
    }
  }
  try {
    text = new TextDecoder('utf-8', { fatal: true }).decode(buffer)
  } catch {
    text = buffer.toString('utf8')
    notes.push('UTF-8 decoding was not strict; invalid byte sequences were replaced')
  }
  return {
    text,
    compression: 'none',
    decodedBytes: buffer.length,
    decodedSha256: sha256Hex(buffer),
    notes,
  }
}

/**
 * Parse a decoded DSH session log.
 * @param {string} text
 * @param {{sourceId?: string, displayPath?: string, maxDiagnostics?: number}} [opts]
 */
export function parseSessionText(text, opts = {}) {
  const sourceId = opts.sourceId ?? 'src_session'
  const displayPath = opts.displayPath ?? '(session log)'
  const maxDiagnostics = opts.maxDiagnostics ?? 200
  const cleanText = text.charCodeAt(0) === 0xfeff ? text.slice(1) : text
  const rawLines = cleanText.replace(/\r\n?/g, '\n').split('\n')
  // A trailing newline produces one empty final element; ignore only that.
  if (rawLines.length > 0 && rawLines[rawLines.length - 1] === '') rawLines.pop()

  const diagnostics = []
  let diagnosticsTruncated = 0
  const diag = (entry) => {
    if (diagnostics.length < maxDiagnostics) diagnostics.push(entry)
    else diagnosticsTruncated += 1
  }

  let header = null
  let headerLine = null
  let firstRecordSeen = false
  const events = []
  const seenSeq = new Set()
  let maxSeq = -1
  let seqValid = true
  let malformed = 0
  let irregular = 0
  const typeCounts = {}
  let unknownTypeCount = 0

  for (let idx = 0; idx < rawLines.length; idx += 1) {
    const lineNo = idx + 1
    const line = rawLines[idx]
    if (line.trim() === '') {
      diag({ kind: 'blank-line', line: lineNo, severity: 'info', message: 'empty line in JSONL' })
      continue
    }
    let parsed
    try {
      parsed = JSON.parse(line)
    } catch (err) {
      malformed += 1
      diag({ kind: 'malformed-line', line: lineNo, severity: 'error', message: `JSON parse failed: ${err.message}`, bytes: Buffer.byteLength(line, 'utf8'), lineSha256: sha256Hex(line) })
      continue
    }
    if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
      malformed += 1
      diag({ kind: 'malformed-line', line: lineNo, severity: 'error', message: 'JSONL record is not an object', bytes: Buffer.byteLength(line, 'utf8'), lineSha256: sha256Hex(line) })
      continue
    }

    // The physical header is the first non-empty record: {"type":"session",...}
    const isFirstRecord = !firstRecordSeen
    firstRecordSeen = true
    if (isFirstRecord && parsed.type === 'session') {
      const problems = []
      if (!Number.isFinite(parsed.version)) problems.push('version is not a number')
      if (typeof parsed.id !== 'string' || parsed.id === '') problems.push('id is missing')
      if (!Number.isFinite(parsed.createdAt)) problems.push('createdAt is not epoch ms')
      if (typeof parsed.isSeeded !== 'boolean') problems.push('isSeeded is not boolean')
      if (typeof parsed.delegationDepth !== 'number') problems.push('delegationDepth is not a number')
      for (const p of problems) {
        seqValid = false
        diag({ kind: 'header-field', line: lineNo, severity: 'warning', message: p })
      }
      header = {
        id: typeof parsed.id === 'string' && parsed.id !== '' ? parsed.id : null,
        version: Number.isFinite(parsed.version) ? parsed.version : null,
        createdAtMs: asFiniteNumber(parsed.createdAt),
        createdAt: epochMsToIso(asFiniteNumber(parsed.createdAt)),
        cwd: typeof parsed.cwd === 'string' ? parsed.cwd : null,
        parentSession: typeof parsed.parentSession === 'string' ? parsed.parentSession : null,
        origin: typeof parsed.origin === 'string' ? parsed.origin : null,
        agentPreset: typeof parsed.agentPreset === 'string' ? parsed.agentPreset : null,
        isSeeded: typeof parsed.isSeeded === 'boolean' ? parsed.isSeeded : null,
        delegationDepth: typeof parsed.delegationDepth === 'number' ? parsed.delegationDepth : null,
        rawKeys: Object.keys(parsed).sort(),
        problems,
      }
      headerLine = lineNo
      header.rawSha256 = sha256Hex(line)
      continue
    }

    // Any later line without a type, or a second session header, is irregular.
    if (typeof parsed.type !== 'string' || parsed.type === '') {
      irregular += 1
      diag({ kind: 'missing-type', line: lineNo, severity: 'error', message: 'record has no string type', lineSha256: sha256Hex(line) })
      continue
    }
    if (parsed.type === 'session') {
      irregular += 1
      diag({ kind: 'duplicate-header', line: lineNo, severity: 'error', message: 'unexpected session header record after body started', lineSha256: sha256Hex(line) })
      continue
    }

    const type = parsed.type
    const seq = Number.isSafeInteger(parsed.seq) && parsed.seq >= 0 ? parsed.seq : null
    const time = asFiniteNumber(parsed.time)
    const data = parsed.data && typeof parsed.data === 'object' && !Array.isArray(parsed.data) ? parsed.data : parsed.data ?? null
    const ignorable = parsed.ignorable === true

    if (seq === null) {
      seqValid = false
      diag({ kind: 'seq-missing', line: lineNo, severity: 'warning', message: `event ${type} has no valid non-negative seq` })
    } else if (seenSeq.has(seq)) {
      seqValid = false
      diag({ kind: 'seq-duplicate', line: lineNo, seq, severity: 'error', message: `duplicate seq ${seq}` })
    } else {
      if (seq > maxSeq + 1) {
        seqValid = false
        diag({ kind: 'seq-gap', line: lineNo, seq, severity: 'error', message: `seq gap: expected ${maxSeq + 1}, got ${seq}` })
      } else if (seq <= maxSeq) {
        seqValid = false
        diag({ kind: 'seq-out-of-order', line: lineNo, seq, severity: 'warning', message: `seq ${seq} appears after max seq ${maxSeq}` })
      }
      seenSeq.add(seq)
      if (seq > maxSeq) maxSeq = seq
    }
    if (time === null) {
      diag({ kind: 'time-missing', line: lineNo, seq, severity: 'warning', message: `event ${type} has no numeric epoch-ms time` })
    }
    typeCounts[type] = (typeCounts[type] ?? 0) + 1
    if (!KNOWN_SESSION_EVENT_TYPES.has(type)) {
      unknownTypeCount += 1
      diag({
        kind: 'unknown-event-type',
        line: lineNo,
        seq,
        type,
        ignorable,
        severity: ignorable ? 'info' : 'warning',
        message: `event type "${type}" is outside the DSH 0.3.0-rc.2 known vocabulary${ignorable ? ' (marked ignorable)' : ''}`,
      })
    }

    events.push({
      type,
      seq,
      time,
      data,
      ignorable,
      line: lineNo,
      lineSha256: sha256Hex(line),
    })
  }

  if (!header) {
    diag({
      kind: 'header-missing',
      line: 1,
      severity: 'error',
      message: 'no {"type":"session",...} header record found; session metadata may be incomplete',
    })
  }

  const times = events.map((e) => e.time).filter((t) => t !== null)
  if (header?.createdAtMs !== null && header?.createdAtMs !== undefined) times.push(header.createdAtMs)
  const minTime = times.length ? Math.min(...times) : null
  const maxTime = times.length ? Math.max(...times) : null

  return {
    format: header?.version === 4 ? 'dsh-session-v4-jsonl' : header ? `dsh-session-v${header.version ?? '?'}-jsonl` : 'dsh-session-jsonl-unknown',
    sourceId,
    displayPath,
    header,
    headerLine,
    events,
    diagnostics,
    diagnosticsTruncated,
    stats: {
      lines: rawLines.length,
      events: events.length,
      malformed,
      irregular,
      unknownTypeCount,
      seqValid,
      seqRange: events.length ? { min: Math.min(...events.map((e) => e.seq ?? 0)), max: maxSeq } : null,
      typeCounts,
      minTime,
      maxTime,
      minTimeIso: epochMsToIso(minTime),
      maxTimeIso: epochMsToIso(maxTime),
      headerPresent: Boolean(header),
      headerVersion: header?.version ?? null,
    },
  }
}

/** Convenience: decode + parse a buffer. */
export function parseSessionBuffer(buffer, opts = {}) {
  const decoded = decodeLogBuffer(buffer, { maxDecodedBytes: opts.maxDecodedBytes })
  const parsed = parseSessionText(decoded.text, opts)
  return {
    ...parsed,
    compression: decoded.compression,
    decodedBytes: decoded.decodedBytes,
    decodedSha256: decoded.decodedSha256,
    decodeNotes: decoded.notes,
  }
}

export { epochMsToIso }
