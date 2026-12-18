/**
 * Read-only parser and internal hash-chain verifier for dsh-audit-log JSONL.
 *
 * dsh-audit-log writes one JSON record per line and chains records with
 * `hash = sha256((prev ?? '') + '\n' + canonical(payload))`, where payload is
 * every field except `hash`. This module repeats that recipe to surface
 * tampering or corruption as diagnostics; it never rewrites the input.
 *
 * Limits: only the supplied file is read. The sibling `.state.json` anchor is
 * not opened, so a deleted prefix cannot be detected here; a rewritten
 * self-consistent prefix/suffix cannot be detected without an external
 * anchor. The audit-log record's own `ts` and `sessionId` are source claims,
 * not authenticated identity.
 */

import { canonicalJson, sha256Hex } from './integrity.mjs'
import { parseTimeMs } from './parse-approvals.mjs'

function isRecord(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
}

function isHexDigest(value) {
  return typeof value === 'string' && /^[0-9a-f]{64}$/.test(value)
}

/**
 * Parse one audit-log JSONL text and verify each record hash and the links
 * between adjacent records.
 *
 * @param {string} text
 * @param {{sourceId?: string, displayPath?: string}} [opts]
 * @returns {{records: object[], diagnostics: object[], stats: object, chain: object}}
 */
export function parseAuditLogText(text, opts = {}) {
  const lines = String(text ?? '').split(/\r?\n/)
  const records = []
  const diagnostics = []
  const stats = { lines: 0, malformed: 0, records: 0, chainChecked: 0, byType: Object.create(null) }
  const chain = {
    verified: true,
    checked: 0,
    records: 0,
    headSeq: null,
    headHash: null,
    hashMismatches: 0,
    linkMismatches: 0,
    firstBad: null,
  }
  let previous = null

  const diagnose = (entry) => {
    diagnostics.push(entry)
    if (entry.severity !== 'info' && entry.kind !== 'invalid-timestamp' && entry.kind !== 'missing-seq') {
      chain.verified = false
      if (chain.firstBad === null) {
        chain.firstBad = { line: entry.line ?? null, seq: entry.seq ?? null, reason: entry.kind }
      }
    }
  }

  for (let index = 0; index < lines.length; index += 1) {
    const raw = lines[index]
    if (raw.trim() === '') continue
    stats.lines += 1
    const line = index + 1
    const lineSha256 = sha256Hex(raw)
    let parsed
    try {
      parsed = JSON.parse(raw)
    } catch {
      stats.malformed += 1
      diagnostics.push({ kind: 'malformed-line', line, severity: 'error', message: 'JSON parse failed', lineSha256 })
      chain.verified = false
      if (chain.firstBad === null) chain.firstBad = { line, seq: null, reason: 'malformed-line' }
      continue
    }
    if (!isRecord(parsed) || typeof parsed.type !== 'string' || parsed.type === '') {
      stats.malformed += 1
      diagnostics.push({ kind: 'malformed-record', line, severity: 'error', message: 'audit record must be an object with a string type', lineSha256 })
      chain.verified = false
      if (chain.firstBad === null) chain.firstBad = { line, seq: null, reason: 'malformed-record' }
      continue
    }

    stats.records += 1
    stats.byType[parsed.type] = (stats.byType[parsed.type] ?? 0) + 1
    chain.records += 1
    const entry = { record: parsed, line, lineSha256, chainIssue: false }
    if (parseTimeMs(parsed.ts) === null) {
      diagnostics.push({ kind: 'invalid-timestamp', line, seq: Number.isInteger(parsed.seq) ? parsed.seq : null, severity: 'warning', message: 'record ts is not a valid ISO/epoch timestamp; timeline falls back to collection time', lineSha256 })
    }
    if (!Number.isInteger(parsed.seq) || parsed.seq < 1) {
      diagnostics.push({ kind: 'missing-seq', line, seq: null, severity: 'warning', message: 'record has no positive integer seq', lineSha256 })
    }

    if (!isHexDigest(parsed.hash)) {
      entry.chainIssue = true
      chain.hashMismatches += 1
      chain.headSeq = Number.isInteger(parsed.seq) ? parsed.seq : chain.headSeq
      chain.headHash = null
      diagnose({ kind: 'missing-hash', line, seq: Number.isInteger(parsed.seq) ? parsed.seq : null, severity: 'error', message: 'record has no 64-character sha256 hash', lineSha256 })
      previous = { seq: Number.isInteger(parsed.seq) ? parsed.seq : null, hash: null }
    } else {
      const payload = { ...parsed }
      delete payload.hash
      let expected = null
      try {
        expected = sha256Hex(`${parsed.prev ?? ''}\n${canonicalJson(payload)}`)
      } catch {
        expected = null
      }
      stats.chainChecked += 1
      chain.checked += 1
      if (expected !== parsed.hash) {
        entry.chainIssue = true
        chain.hashMismatches += 1
        diagnose({
          kind: 'hash-mismatch',
          line,
          seq: Number.isInteger(parsed.seq) ? parsed.seq : null,
          severity: 'error',
          message: 'record hash does not match sha256(prev + canonical(payload))',
          lineSha256,
        })
      }
      if (previous !== null) {
        if (previous.hash !== null && parsed.prev !== previous.hash) {
          entry.chainIssue = true
          chain.linkMismatches += 1
          diagnose({
            kind: 'prev-mismatch',
            line,
            seq: Number.isInteger(parsed.seq) ? parsed.seq : null,
            severity: 'error',
            message: 'record prev does not equal the previous record hash',
            lineSha256,
          })
        }
        if (previous.seq !== null && Number.isInteger(parsed.seq) && parsed.seq !== previous.seq + 1) {
          entry.chainIssue = true
          chain.linkMismatches += 1
          diagnose({
            kind: 'seq-mismatch',
            line,
            seq: Number.isInteger(parsed.seq) ? parsed.seq : null,
            severity: 'error',
            message: `record seq ${parsed.seq} does not follow previous seq ${previous.seq}`,
            lineSha256,
          })
        }
      }
      previous = { seq: Number.isInteger(parsed.seq) ? parsed.seq : null, hash: parsed.hash }
      chain.headSeq = Number.isInteger(parsed.seq) ? parsed.seq : chain.headSeq
      chain.headHash = parsed.hash
    }
    records.push(entry)
  }

  if (records.length > 0 && chain.checked !== records.length) chain.verified = false
  return { records, diagnostics, stats, chain }
}
