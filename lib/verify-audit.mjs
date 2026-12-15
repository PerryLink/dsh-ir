/**
 * Offline verifier for audit-evidence packs exported by `dsh-ir export-audit`.
 * Mirrors the checks of the sibling enterprise scripts/verify-pack.mjs so the
 * export can be validated without cross-project dependencies.
 *
 * It does NOT prove source-record authenticity or completeness.
 */

import { existsSync, readFileSync, writeFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  canonicalJson, parseSha256Sums, sha256File, verifyEventChain, verifyPackSignature,
} from './integrity.mjs'
import { validateSchema } from './json-schema-lite.mjs'
import { isSameOrInside } from './fs-util.mjs'

const SCHEMA_DIR = join(dirname(fileURLToPath(import.meta.url)), '..', 'schema')
const AUDIT_SCHEMA = join(SCHEMA_DIR, 'audit-evidence-pack.v0.1.0.schema.json')
const EVENT_ID_RE = /^ev_[a-z0-9][a-z0-9_-]{7,63}$/
const PACK_ID_RE = /^ep_[a-z0-9][a-z0-9_-]{7,63}$/
export const VALID_CONTROLS = {
  dengbao: new Set(['8.1.4.3 a)', '8.1.4.3 b)', '8.1.4.3 c)', '8.1.4.7 b)']),
  iso27001: new Set(['A.8.15', 'A.5.33']),
  soc2: new Set(['CC7.2', 'CC7.3']),
}

/**
 * @param {string} dirOrPack path to export directory or manifest.json
 * @param {{pubkeyPath?: string|null, receiptPath?: string|null}} [opts]
 */
export function verifyAuditEvidencePack(dirOrPack, opts = {}) {
  const absIn = resolve(dirOrPack)
  const packPath = absIn.endsWith('.json') ? absIn : join(absIn, 'manifest.json')
  const exportDir = dirname(packPath)
  const checks = {}
  const errors = []
  const warnings = []
  const summary = {}
  const check = (name, fn) => {
    const before = errors.length
    try {
      fn()
    } catch (err) {
      errors.push(`${name}: ${err.message}`)
    }
    checks[name] = errors.length === before
  }

  let manifest = null
  if (!existsSync(packPath)) return { ok: false, errors: [`manifest not found: ${packPath}`], warnings, checks, summary, receipt: null }
  try {
    manifest = JSON.parse(readFileSync(packPath, 'utf8'))
  } catch (err) {
    return { ok: false, errors: [`cannot read manifest JSON: ${err.message}`], warnings, checks, summary, receipt: null }
  }

  let pinnedPublicKeyPem = null
  if (opts.pubkeyPath) {
    try {
      pinnedPublicKeyPem = readFileSync(resolve(opts.pubkeyPath), 'utf8')
    } catch (err) {
      errors.push(`cannot read pinned public key: ${err.message}`)
    }
  }

  check('schema', () => {
    if (!existsSync(AUDIT_SCHEMA)) {
      errors.push(`audit schema missing: ${AUDIT_SCHEMA}`)
      return
    }
    const schema = JSON.parse(readFileSync(AUDIT_SCHEMA, 'utf8'))
    for (const e of validateSchema(schema, manifest)) errors.push(`schema: ${e}`)
  })

  check('chain', () => {
    if (!Array.isArray(manifest.events) || !manifest.integrity?.chain) {
      errors.push('events or integrity.chain missing')
      return
    }
    for (const e of verifyEventChain(manifest.events, manifest.integrity.chain)) errors.push(`chain: ${e}`)
  })

  check('signature', () => {
    for (const p of verifyPackSignature(manifest, { pinnedPublicKeyPem: pinnedPublicKeyPem ?? undefined })) errors.push(`signature: ${p}`)
    if (!opts.pubkeyPath) warnings.push('signature verified with embedded public key; pin the key out of band in production')
  })

  check('semantics', () => {
    const from = Date.parse(manifest.scope?.period?.from ?? '')
    const to = Date.parse(manifest.scope?.period?.to ?? '')
    if (!Number.isFinite(from) || !Number.isFinite(to)) errors.push('scope.period invalid')
    const ids = new Set()
    for (const [i, ev] of (manifest.events ?? []).entries()) {
      if (ids.has(ev.eventId)) errors.push(`events[${i}]: duplicate eventId ${ev.eventId}`)
      ids.add(ev.eventId)
      if (!EVENT_ID_RE.test(ev.eventId ?? '')) errors.push(`events[${i}]: eventId pattern invalid`)
      const t = Date.parse(ev.occurredAt ?? '')
      if (Number.isFinite(from) && Number.isFinite(to) && Number.isFinite(t) && (t < from || t > to)) errors.push(`events[${i}]: occurredAt outside scope period`)
      const ru = Date.parse(ev.retention?.retainUntil ?? '')
      if (Number.isFinite(ru) && Number.isFinite(to) && ru <= to) errors.push(`events[${i}]: retention.retainUntil not after period end`)
      if (ev.approval?.required === true && !ev.approval.approvalId) errors.push(`events[${i}]: approval.required=true without approvalId`)
      if (ev.action?.category === 'tool_execution' && !ev.tool) errors.push(`events[${i}]: tool_execution without tool object`)
    }
    if (manifest.retention && Number.isFinite(to)) {
      const ru = Date.parse(manifest.retention.retainUntil ?? '')
      if (Number.isFinite(ru) && ru <= to) errors.push('retention.retainUntil is not after scope.period.to')
    }
    if ((manifest.retention?.retentionDays ?? 0) < 180) errors.push('retention.retentionDays below 180-day floor')
  })

  check('controlCoverage', () => {
    const eventIds = new Set((manifest.events ?? []).map((e) => e.eventId))
    for (const [i, cov] of (manifest.controlCoverage ?? []).entries()) {
      const set = VALID_CONTROLS[cov.framework]
      if (!set) {
        errors.push(`controlCoverage[${i}]: unknown framework ${cov.framework}`)
        continue
      }
      if (!set.has(cov.controlId)) errors.push(`controlCoverage[${i}]: controlId "${cov.controlId}" not in supported mapping for ${cov.framework}`)
      const seen = new Set()
      for (const id of cov.eventIds ?? []) {
        if (!eventIds.has(id)) errors.push(`controlCoverage[${i}]: eventId "${id}" not present in events`)
        if (seen.has(id)) errors.push(`controlCoverage[${i}]: duplicate eventId "${id}"`)
        seen.add(id)
      }
      if (!cov.eventIds?.length) errors.push(`controlCoverage[${i}]: empty eventIds`)
    }
  })

  check('export', () => {
    const listed = Array.isArray(manifest.export?.files) ? manifest.export.files : []
    if (!listed.length) errors.push('export.files is empty')
    for (const f of listed) {
      const full = resolve(join(exportDir, ...f.path.split('/')))
      if (!isSameOrInside(exportDir, full)) {
        errors.push(`export file escapes package: ${f.path}`)
        continue
      }
      if (!existsSync(full)) {
        errors.push(`export file missing: ${f.path}`)
        continue
      }
      if (sha256File(full) !== f.sha256) errors.push(`export file hash mismatch: ${f.path}`)
      if (readFileSync(full).length !== f.bytes) errors.push(`export file size mismatch: ${f.path}`)
    }
    const eventsPath = join(exportDir, 'events.jsonl')
    if (!existsSync(eventsPath)) errors.push('events.jsonl missing')
    else {
      try {
        const parsed = readFileSync(eventsPath, 'utf8').split('\n').filter((l) => l.trim() !== '').map((l) => JSON.parse(l))
        if (canonicalJson(parsed) !== canonicalJson(manifest.events)) errors.push('events.jsonl does not match manifest.events')
      } catch (err) {
        errors.push(`events.jsonl invalid: ${err.message}`)
      }
    }
    const sumsPath = join(exportDir, 'SHA256SUMS')
    if (!existsSync(sumsPath)) errors.push('SHA256SUMS missing')
    else {
      const entries = parseSha256Sums(readFileSync(sumsPath, 'utf8'))
      const listedPaths = new Set()
      for (const e of entries) {
        listedPaths.add(e.path)
        const full = resolve(join(exportDir, ...e.path.split('/')))
        if (!existsSync(full)) errors.push(`SHA256SUMS lists missing file: ${e.path}`)
        else if (sha256File(full) !== e.sha256) errors.push(`SHA256SUMS hash mismatch: ${e.path}`)
      }
      if (!listedPaths.has('manifest.json')) errors.push('SHA256SUMS does not cover manifest.json')
      for (const f of listed) if (!listedPaths.has(f.path)) errors.push(`SHA256SUMS does not cover export file: ${f.path}`)
    }
  })

  check('metadata', () => {
    if (manifest.packType !== 'audit-evidence-pack') errors.push('packType must be audit-evidence-pack')
    if (manifest.schemaVersion !== '0.1.0') errors.push('schemaVersion must be 0.1.0')
    if (!PACK_ID_RE.test(manifest.packId ?? '')) errors.push('packId pattern invalid')
    if (!Array.isArray(manifest.limitations) || manifest.limitations.length < 3) errors.push('limitations missing/too short')
  })

  const ok = errors.length === 0
  summary.packId = manifest.packId
  summary.eventCount = manifest.events?.length ?? 0
  summary.headHash = manifest.integrity?.chain?.headHash ?? null
  summary.keyId = manifest.integrity?.signature?.keyId ?? null
  summary.exportDir = exportDir
  summary.controls = manifest.controlCoverage?.length ?? 0
  const receipt = {
    receiptVersion: '0.1.0',
    verifiedAt: new Date().toISOString(),
    packPath,
    exportDir,
    packId: summary.packId,
    headHash: summary.headHash,
    keyId: summary.keyId,
    eventCount: summary.eventCount,
    pinnedKey: Boolean(pinnedPublicKeyPem),
    checks,
    warnings,
    errors,
    ok,
  }
  if (opts.receiptPath) writeFileSync(resolve(opts.receiptPath), JSON.stringify(receipt, null, 2) + '\n', 'utf8')
  return { ok, errors, warnings, checks, summary, receipt }
}

export function formatAuditVerifyReport(result) {
  const lines = []
  for (const [name, ok] of Object.entries(result.checks)) lines.push(`${ok ? 'PASS' : 'FAIL'} ${name}`)
  for (const w of result.warnings) lines.push(`WARN ${w}`)
  for (const e of result.errors) lines.push(`ERROR ${e}`)
  if (result.summary?.packId) lines.push(`packId=${result.summary.packId} events=${result.summary.eventCount} controls=${result.summary.controls} headHash=${result.summary.headHash} keyId=${result.summary.keyId}`)
  lines.push(result.ok ? 'RESULT: VALID' : 'RESULT: INVALID')
  return lines.join('\n')
}
