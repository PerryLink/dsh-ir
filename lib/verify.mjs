/**
 * Offline verifier for dsh-ir incident packs.
 *
 * Verifies:
 *  - JSON Schemas (manifest, timeline events, evidence index);
 *  - timeline SHA-256 hash chain + timeline.jsonl consistency;
 *  - manifest Ed25519 signature (embedded key, or pinned --pubkey);
 *  - every manifest.files entry hash/size and path containment;
 *  - incident.json == manifest.incident;
 *  - evidence-index.json hash, input hashes (before==after), snapshot hashes, plugin/derived hashes;
 *  - SHA256SUMS coverage and content;
 *  - event/finding cross references and time/retention bounds.
 *
 * It does NOT prove source-record authenticity or completeness; the chain and signature
 * are computed at collection time.
 */

import { existsSync, readFileSync, readdirSync, statSync, writeFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { canonicalJson, parseSha256Sums, sha256File, verifyEventChain, verifyPackSignature } from './integrity.mjs'
import { validateSchema } from './json-schema-lite.mjs'
import { IrError, isSameOrInside, toPosix } from './fs-util.mjs'

export const PROJECT_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
export const SCHEMA_DIR = join(PROJECT_ROOT, 'schema')
const EVENT_ID_RE = /^ev_[a-z0-9][a-z0-9_-]{7,63}$/
const PACK_ID_RE = /^ip_[a-z0-9][a-z0-9_-]{7,63}$/
const MANDATORY_ROLES = ['timeline', 'timeline_markdown', 'incident', 'evidence_index', 'readme']

function readJson(path, errors, label) {
  try {
    return JSON.parse(readFileSync(path, 'utf8'))
  } catch (err) {
    errors.push(`cannot read ${label}: ${err.message}`)
    return null
  }
}

function loadSchema(name, errors) {
  const p = join(SCHEMA_DIR, name)
  if (!existsSync(p)) {
    errors.push(`schema file missing: ${name}`)
    return null
  }
  return readJson(p, errors, `schema ${name}`)
}

function checkPackRelativePath(p) {
  if (typeof p !== 'string' || p.length === 0) return 'empty path'
  if (p.startsWith('/') || /^[A-Za-z]:/.test(p) || p.includes('\\')) return 'path must be pack-relative POSIX'
  if (p.split('/').some((seg) => seg === '..' || seg === '.' || seg === '')) return 'path must not contain empty/./.. segments'
  return null
}

/**
 * @param {string} packDir
 * @param {{pubkeyPath?: string|null, receiptPath?: string|null}} [opts]
 */
export function verifyIncidentPack(packDir, opts = {}) {
  const abs = resolve(packDir)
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

  if (!existsSync(abs) || !statSync(abs).isDirectory()) {
    return { ok: false, errors: [`pack directory not found: ${packDir}`], warnings, checks: {}, summary, receipt: null }
  }
  const manifestPath = join(abs, 'manifest.json')
  const manifest = readJson(manifestPath, errors, 'manifest.json')
  if (!manifest) return { ok: false, errors, warnings, checks, summary, receipt: null }

  let pinnedPublicKeyPem = null
  if (opts.pubkeyPath) {
    try {
      pinnedPublicKeyPem = readFileSync(resolve(opts.pubkeyPath), 'utf8')
    } catch (err) {
      errors.push(`cannot read pinned public key: ${err.message}`)
    }
  }

  // 1) Manifest schema
  check('schema.manifest', () => {
    const schema = loadSchema('incident-pack.schema.json', errors)
    if (!schema) return
    for (const e of validateSchema(schema, manifest)) errors.push(`manifest schema: ${e}`)
  })

  // Helpers to read listed files safely.
  const fileEntry = (role) => (manifest.files ?? []).find((f) => f.role === role)
  const resolvePackPath = (p) => {
    const bad = checkPackRelativePath(p)
    if (bad) throw new IrError(`unsafe pack path ${p}: ${bad}`, 'UNSAFE_PATH', 1)
    const full = resolve(join(abs, ...p.split('/')))
    if (!isSameOrInside(abs, full)) throw new IrError(`pack path escapes pack root: ${p}`, 'UNSAFE_PATH', 1)
    return full
  }

  // 2) Files: hashes, sizes, required roles, path safety
  check('files.integrity', () => {
    const list = Array.isArray(manifest.files) ? manifest.files : []
    if (list.length === 0) {
      errors.push('manifest.files is empty')
      return
    }
    const seen = new Set()
    for (const f of list) {
      const bad = checkPackRelativePath(f.path)
      if (bad) {
        errors.push(`files: unsafe path ${f.path} (${bad})`)
        continue
      }
      if (seen.has(f.path)) errors.push(`files: duplicate path ${f.path}`)
      seen.add(f.path)
      const full = resolvePackPath(f.path)
      if (!existsSync(full) || !statSync(full).isFile()) {
        errors.push(`files: missing ${f.path}`)
        continue
      }
      if (f.path === 'manifest.json' || f.path === 'SHA256SUMS') errors.push(`files: ${f.path} must not list itself/checksums`)
      const actual = sha256File(full)
      const bytes = statSync(full).size
      if (actual !== f.sha256) errors.push(`files: hash mismatch for ${f.path}`)
      if (bytes !== f.bytes) errors.push(`files: size mismatch for ${f.path} (${bytes} != ${f.bytes})`)
    }
    for (const role of MANDATORY_ROLES) {
      if (!list.some((f) => f.role === role)) errors.push(`files: missing mandatory role ${role}`)
    }
  })

  // 3) Timeline file, schema, chain
  let timelineEvents = null
  check('timeline.chain', () => {
    const te = fileEntry('timeline')
    if (!te) return
    const timelinePath = resolvePackPath(te.path)
    const raw = readFileSync(timelinePath, 'utf8')
    const lines = raw.split('\n').filter((l) => l.trim() !== '')
    try {
      timelineEvents = lines.map((l) => JSON.parse(l))
    } catch (err) {
      errors.push(`timeline.jsonl is not valid JSONL: ${err.message}`)
      return
    }
    if (!manifest.timeline || typeof manifest.timeline !== 'object') errors.push('manifest.timeline descriptor missing')
    if (manifest.timeline?.file !== te.path) errors.push(`manifest.timeline.file (${manifest.timeline?.file}) != files timeline path (${te.path})`)
    if (manifest.timeline?.eventCount !== timelineEvents.length) errors.push(`timeline eventCount ${manifest.timeline?.eventCount} != ${timelineEvents.length}`)
    if (manifest.timeline?.headHash !== manifest.integrity?.chain?.headHash) errors.push('timeline.headHash != integrity.chain.headHash')
    const chain = manifest.integrity?.chain
    if (chain && timelineEvents.length > 0) {
      for (const e of verifyEventChain(timelineEvents, chain)) errors.push(`chain: ${e}`)
    } else if (timelineEvents.length === 0) {
      errors.push('timeline has zero events')
    }
    const schema = loadSchema('timeline-event.schema.json', errors)
    if (schema) {
      timelineEvents.forEach((ev, i) => {
        for (const e of validateSchema(schema, ev)) errors.push(`timeline schema [${i}]: ${e}`)
      })
    }
    const ids = new Set()
    let lastMs = -Infinity
    for (const [i, ev] of timelineEvents.entries()) {
      if (ids.has(ev.eventId)) errors.push(`timeline[${i}]: duplicate eventId ${ev.eventId}`)
      ids.add(ev.eventId)
      if (!EVENT_ID_RE.test(ev.eventId ?? '')) errors.push(`timeline[${i}]: eventId ${ev.eventId} outside enterprise-compatible pattern`)
      const ms = Date.parse(ev.occurredAt)
      if (!Number.isFinite(ms)) errors.push(`timeline[${i}]: invalid occurredAt ${ev.occurredAt}`)
      else if (ms < lastMs) errors.push(`timeline[${i}]: events not sorted by occurredAt`)
      else lastMs = ms
    }
  })

  // 4) Signature
  check('signature', () => {
    const sigProblems = verifyPackSignature(manifest, { pinnedPublicKeyPem: pinnedPublicKeyPem ?? undefined })
    for (const p of sigProblems) errors.push(`signature: ${p}`)
    if (!opts.pubkeyPath) warnings.push('signature verified with the embedded public key; pin the key out of band in production')
  })

  // 5) incident.json == manifest.incident
  check('incident.consistency', () => {
    const incEntry = fileEntry('incident')
    if (!incEntry) return
    const inc = readJson(resolvePackPath(incEntry.path), errors, 'incident.json')
    if (inc && canonicalJson(inc) !== canonicalJson(manifest.incident)) errors.push('incident.json does not match manifest.incident')
  })

  // 6) evidence-index
  let evidenceIndex = null
  check('evidence.index', () => {
    const eiEntry = fileEntry('evidence_index')
    if (!eiEntry) return
    const eiPath = resolvePackPath(eiEntry.path)
    evidenceIndex = readJson(eiPath, errors, 'evidence-index.json')
    if (!evidenceIndex) return
    const schema = loadSchema('evidence-index.schema.json', errors)
    if (schema) for (const e of validateSchema(schema, evidenceIndex)) errors.push(`evidence-index schema: ${e}`)
    if (evidenceIndex.packId !== manifest.packId) errors.push('evidence-index.packId != manifest.packId')
    const inputs = Array.isArray(evidenceIndex.inputs) ? evidenceIndex.inputs : []
    const inputIds = new Set()
    for (const inp of inputs) {
      if (inputIds.has(inp.sourceId)) errors.push(`evidence-index: duplicate sourceId ${inp.sourceId}`)
      inputIds.add(inp.sourceId)
      if (inp.sha256 !== inp.hashBefore || inp.sha256 !== inp.hashAfter) errors.push(`evidence-index: input ${inp.sourceId} hashBefore/hashAfter/sha256 mismatch`)
      if (inp.unchanged !== true) errors.push(`evidence-index: input ${inp.sourceId} was not reported unchanged`)
      if (inp.snapshot) {
        const full = resolvePackPath(inp.snapshot)
        if (!existsSync(full)) errors.push(`evidence-index: snapshot missing for ${inp.sourceId}: ${inp.snapshot}`)
        else {
          if (sha256File(full) !== inp.sha256) errors.push(`evidence-index: snapshot hash mismatch for ${inp.sourceId}`)
          if (!(manifest.files ?? []).some((f) => f.path === inp.snapshot && f.role === 'raw_evidence')) errors.push(`manifest.files does not list raw snapshot ${inp.snapshot}`)
        }
      } else if (manifest.redaction?.rawEvidenceIncluded === true) {
        errors.push(`evidence-index: raw evidence included but input ${inp.sourceId} has no snapshot`)
      }
    }
    // No unindexed snapshot files under evidence/snapshot.
    const snapRoot = join(abs, 'evidence', 'snapshot')
    if (existsSync(snapRoot)) {
      const listed = new Set(inputs.map((i) => i.snapshot).filter(Boolean))
      const walk = (dir) => {
        for (const ent of readdirSync(dir, { withFileTypes: true })) {
          const p = join(dir, ent.name)
          if (ent.isDirectory()) walk(p)
          else {
            const rel = toPosix(p.slice(abs.length + 1))
            if (!listed.has(rel)) errors.push(`evidence/snapshot contains unindexed file: ${rel}`)
          }
        }
      }
      walk(snapRoot)
    }
    for (const d of evidenceIndex.derivedFiles ?? []) {
      const full = resolvePackPath(d.path)
      if (!existsSync(full)) errors.push(`evidence-index: derived file missing ${d.path}`)
      else if (sha256File(full) !== d.sha256) errors.push(`evidence-index: derived file hash mismatch ${d.path}`)
      const mf = (manifest.files ?? []).find((f) => f.path === d.path)
      if (!mf) errors.push(`manifest.files missing derived file ${d.path}`)
    }
    // findings/event references
    if (timelineEvents) {
      const ids = new Set(timelineEvents.map((e) => e.eventId))
      for (const [i, f] of (manifest.incident?.findings ?? []).entries()) {
        for (const id of f.eventIds ?? []) if (!ids.has(id)) errors.push(`findings[${i}]: eventId ${id} not in timeline`)
        for (const ref of f.evidenceRefs ?? []) if (!inputIds.has(ref)) errors.push(`findings[${i}]: evidenceRef ${ref} not in evidence index`)
      }
      for (const [i, ev] of timelineEvents.entries()) {
        if (!inputIds.has(ev.source?.sourceId)) errors.push(`timeline[${i}]: sourceId ${ev.source?.sourceId} not in evidence index`)
      }
    }
  })

  // 7) Time & retention semantics
  check('semantics.time', () => {
    const from = Date.parse(manifest.scope?.period?.from ?? '')
    const to = Date.parse(manifest.scope?.period?.to ?? '')
    if (!Number.isFinite(from) || !Number.isFinite(to)) errors.push('scope.period.from/to invalid')
    else if (from > to) errors.push('scope.period.from > scope.period.to')
    if (timelineEvents) {
      for (const [i, ev] of timelineEvents.entries()) {
        const t = Date.parse(ev.occurredAt)
        if (Number.isFinite(from) && Number.isFinite(to) && Number.isFinite(t) && (t < from || t > to)) errors.push(`timeline[${i}]: occurredAt outside scope period`)
      }
    }
    const ru = Date.parse(manifest.retention?.retainUntil ?? '')
    if (Number.isFinite(ru) && Number.isFinite(to) && ru <= to) errors.push('retention.retainUntil is not after scope.period.to')
    if ((manifest.retention?.retentionDays ?? 0) < 180) errors.push('retention.retentionDays below 180-day floor')
  })

  // 8) SHA256SUMS
  check('checksums', () => {
    const sumsPath = join(abs, 'SHA256SUMS')
    if (!existsSync(sumsPath)) {
      errors.push('SHA256SUMS missing')
      return
    }
    let entries
    try {
      entries = parseSha256Sums(readFileSync(sumsPath, 'utf8'))
    } catch (err) {
      errors.push(`SHA256SUMS invalid: ${err.message}`)
      return
    }
    const listed = new Set()
    for (const e of entries) {
      if (listed.has(e.path)) errors.push(`SHA256SUMS: duplicate path ${e.path}`)
      listed.add(e.path)
      const full = resolvePackPath(e.path)
      if (!existsSync(full)) errors.push(`SHA256SUMS: lists missing file ${e.path}`)
      else if (sha256File(full) !== e.sha256) errors.push(`SHA256SUMS: hash mismatch ${e.path}`)
    }
    if (!listed.has('manifest.json')) errors.push('SHA256SUMS does not cover manifest.json')
    for (const f of manifest.files ?? []) if (!listed.has(f.path)) errors.push(`SHA256SUMS does not cover manifest file ${f.path}`)
    // Report unindexed extra files.
    const walk = (dir) => {
      for (const ent of readdirSync(dir, { withFileTypes: true })) {
        const p = join(dir, ent.name)
        if (ent.isDirectory()) walk(p)
        else {
          const rel = toPosix(p.slice(abs.length + 1))
          if (rel === 'SHA256SUMS' || rel === 'verify-receipt.json') continue
          if (!listed.has(rel)) warnings.push(`pack contains unindexed file (not covered by manifest/SHA256SUMS): ${rel}`)
        }
      }
    }
    walk(abs)
  })

  // 9) Redaction / raw consistency
  check('redaction.consistency', () => {
    const rawIncluded = manifest.redaction?.rawEvidenceIncluded === true
    const rawFiles = (manifest.files ?? []).filter((f) => f.role === 'raw_evidence')
    if (rawIncluded && rawFiles.length === 0) errors.push('rawEvidenceIncluded=true but no raw_evidence files listed')
    if (!rawIncluded && rawFiles.length > 0) errors.push('rawEvidenceIncluded=false but raw_evidence files listed')
    if (!manifest.integrity?.verification?.command) errors.push('integrity.verification.command missing')
    if (manifest.limitations?.some((l) => /NOT A CERTIFICATION/i.test(l)) !== true) errors.push('limitations must state non-certification caveat')
  })

  // 10) Pack metadata
  check('metadata', () => {
    if (!PACK_ID_RE.test(manifest.packId ?? '')) errors.push('packId pattern invalid')
    if (manifest.packType !== 'dsh-incident-pack') errors.push('packType must be dsh-incident-pack')
    if (manifest.schemaVersion !== '0.1.0') errors.push('schemaVersion must be 0.1.0')
    if (!Array.isArray(manifest.limitations) || manifest.limitations.length < 5) errors.push('limitations must list at least 5 caveats')
    if (manifest.incident?.findings?.some((f) => f.eventIds?.length === 0) && manifest.incident?.findings?.length > 0) warnings.push('some findings reference no events')
  })

  const ok = errors.length === 0
  summary.packId = manifest.packId
  summary.incidentId = manifest.incident?.incidentId
  summary.eventCount = timelineEvents?.length ?? manifest.timeline?.eventCount ?? 0
  summary.headHash = manifest.integrity?.chain?.headHash ?? null
  summary.keyId = manifest.integrity?.signature?.keyId ?? null
  summary.findings = manifest.incident?.findings?.length ?? 0
  summary.rawIncluded = manifest.redaction?.rawEvidenceIncluded === true
  const receipt = {
    receiptVersion: '0.1.0',
    verifiedAt: new Date().toISOString(),
    packDir: abs,
    packId: summary.packId,
    incidentId: summary.incidentId,
    eventCount: summary.eventCount,
    headHash: summary.headHash,
    keyId: summary.keyId,
    pinnedKey: Boolean(pinnedPublicKeyPem),
    checks,
    warnings,
    errors,
    ok,
  }
  if (opts.receiptPath) {
    // Keep the receipt out of the signed pack by default; caller controls path.
    writeFileSync(resolve(opts.receiptPath), JSON.stringify(receipt, null, 2) + '\n', 'utf8')
  }
  return { ok, errors, warnings, checks, summary, receipt }
}

export function formatVerifyReport(result) {
  const lines = []
  for (const [name, ok] of Object.entries(result.checks)) lines.push(`${ok ? 'PASS' : 'FAIL'} ${name}`)
  for (const w of result.warnings) lines.push(`WARN ${w}`)
  for (const e of result.errors) lines.push(`ERROR ${e}`)
  if (result.summary?.packId) {
    lines.push(`packId=${result.summary.packId} incident=${result.summary.incidentId} events=${result.summary.eventCount} findings=${result.summary.findings} headHash=${result.summary.headHash} keyId=${result.summary.keyId}`)
  }
  lines.push(result.ok ? 'RESULT: VALID' : 'RESULT: INVALID')
  return lines.join('\n')
}
