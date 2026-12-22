/**
 * Read-only incident collection and pack writer.
 *
 * Guarantees:
 *  - only operator-supplied paths are read; no default home/.dsh discovery;
 *  - inputs are hashed before and after collection; a changed input aborts
 *    before any pack is written;
 *  - inputs are never modified; output is a new/empty directory only;
 *  - raw snapshots are optional (--include-raw), byte-exact, and NOT redacted;
 *  - every pack is self-verified before returning.
 */

import { randomBytes } from 'node:crypto'
import { existsSync, statSync } from 'node:fs'
import { basename, join, relative, resolve } from 'node:path'
import {
  IrError, assertDirUsable, assertDisjointOut, assertInputPolicy, ensureDir, ensureEmptyDir, isSameOrInside,
  listFilesRecursive, packRel, readInputFile, safeBasename, toPosix, writeBinaryFile, writeTextFile,
} from './fs-util.mjs'
import { chainEvents, generateSigningKeyPair, loadPrivateKeyPem, sha256Hex, signPack } from './integrity.mjs'
import { decodeLogBuffer, parseSessionBuffer } from './parse-session.mjs'
import { parseApprovalText, parseTimeMs } from './parse-approvals.mjs'
import { parseAuditLogText } from './parse-audit.mjs'
import { applyBaselineToInventory, buildPluginInventory, discoverPluginFiles, loadBaselineInventory } from './parse-plugins.mjs'
import { buildIncidentModel } from './timeline.mjs'
import { renderPackReadme, renderTimelineMarkdown } from './render.mjs'
import { REDACTION_MODES, REDACTION_RULES } from './redact.mjs'
import { verifyIncidentPack } from './verify.mjs'

const TOOL_NAME = 'dsh-ir'
const TOOL_VERSION = '0.2.2'

function joinProvided(rootProvided, rel) {
  const root = String(rootProvided).replace(/[\\/]+$/, '')
  const r = toPosix(rel).replace(/^\/+/, '')
  if (!root || root === '.') return r
  if (r === '') return root
  return `${toPosix(root)}/${r}`
}

function isoNowOrValue(value) {
  if (!value) return new Date()
  const ms = parseTimeMs(value)
  if (ms === null) throw new IrError(`invalid --now timestamp: ${value}`, 'BAD_NOW', 2)
  return new Date(ms)
}

function inferRoleFromKind(kind) {
  return kind === 'profile-manifest' ? 'plugin_manifest'
    : kind === 'plugin-manifest' ? 'plugin_module_manifest'
      : kind === 'lockfile' ? 'plugin_lockfile'
        : kind === 'profile-config' ? 'plugin_profile_config'
          : 'plugin_list'
}

function capDiagnostics(diags, limit = 20) {
  const byKind = {}
  for (const d of diags) byKind[d.kind] = (byKind[d.kind] ?? 0) + 1
  return { total: diags.length, byKind, items: diags.slice(0, limit) }
}

/**
 * Collect an incident pack.
 * @param {object} opts
 */
export function collectIncident(opts) {
  const sessionsInput = opts.sessions ?? []
  const approvalsInput = opts.approvalLogs ?? []
  const pluginsInput = opts.plugins ?? []
  const auditLogsInput = opts.auditLogs ?? []
  if (sessionsInput.length + approvalsInput.length + auditLogsInput.length + pluginsInput.length === 0) {
    throw new IrError('nothing to collect: pass at least one of --sessions, --approval-log, --audit-log, --plugins', 'NO_INPUT', 2)
  }
  const redactMode = opts.redact ?? 'standard'
  if (!REDACTION_MODES.includes(redactMode)) throw new IrError(`invalid --redact value "${redactMode}" (expected ${REDACTION_MODES.join('|')})`, 'BAD_REDACT', 2)
  const includeRaw = opts.includeRaw === true
  const maxInputBytes = opts.maxInputBytes ?? 64 * 1024 * 1024
  const maxDecodedBytes = opts.maxDecodedBytes ?? 128 * 1024 * 1024
  const nowDate = isoNowOrValue(opts.now)
  const generatedAtMs = nowDate.getTime()
  const generatedAt = nowDate.toISOString()

  // Explicit-input policy + output guards.
  const allInputs = [
    ...sessionsInput, ...approvalsInput, ...auditLogsInput, ...pluginsInput,
    ...(opts.metadata ? [opts.metadata] : []),
    ...(opts.baseline ? [opts.baseline] : []),
  ]
  const policy = assertInputPolicy(allInputs, { allowHomeInput: opts.allowHomeInput === true })
  for (const w of policy.warnings) process.stderr.write(`[dsh-ir] WARN: ${w}\n`)
  const byProvided = new Map(policy.resolved.map((r) => [r.provided, r]))
  // Check output/input disjointness BEFORE creating the output directory, so a rejected
  // invocation cannot create anything inside the evidence tree.
  assertDisjointOut(policy.resolved, opts.out)
  assertDirUsable(opts.out) // fail fast, but do not create the output dir until inputs are read & verified

  // Pack ID.
  let packId = opts.packId
  if (packId) {
    if (!/^ip_[a-z0-9][a-z0-9_-]{7,63}$/.test(packId)) throw new IrError(`invalid --pack-id "${packId}" (must match ^ip_[a-z0-9][a-z0-9_-]{7,63}$)`, 'BAD_PACK_ID', 2)
  } else {
    const datePart = generatedAt.slice(0, 10).replace(/-/g, '')
    packId = `ip_${datePart}_${randomBytes(4).toString('hex')}`
  }

  // Source tracking.
  const inputRecords = [] // every read file: {sourceId, role, providedPath, logicalPath, absPath, bytes, sha256, mtime, snapshot, hashBefore, hashAfter, unchanged, buffer?}
  const counters = { session: 0, approval: 0, auditlog: 0, plugin: 0, metadata: 0, baseline: 0 }
  const nextId = (kind, pad = 3) => `src_${kind}_${String(++counters[kind]).padStart(pad, '0')}`
  const addInputRecord = (rec) => {
    inputRecords.push(rec)
    return rec
  }
  const planSnapshot = (sourceId, absPath) => {
    if (!includeRaw) return null
    return packRel('evidence', 'snapshot', sourceId, safeBasename(absPath))
  }

  // Metadata (optional).
  let metadata = {}
  let metadataRecord = null
  if (opts.metadata) {
    const r = byProvided.get(opts.metadata)
    const read = readInputFile(r.real, { maxBytes: maxInputBytes })
    let parsed
    try {
      parsed = JSON.parse(read.buffer.toString('utf8'))
    } catch (err) {
      throw new IrError(`metadata is not valid JSON (${opts.metadata}): ${err.message}`, 'BAD_METADATA', 2)
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new IrError(`metadata must be a JSON object (${opts.metadata})`, 'BAD_METADATA', 2)
    metadata = parsed
    const sourceId = nextId('metadata')
    metadataRecord = addInputRecord({
      sourceId, role: 'dsh_metadata', kind: 'metadata', providedPath: opts.metadata, logicalPath: safeBasename(r.real),
      absPath: r.real, bytes: read.bytes, sha256: read.sha256, mtime: read.mtime, buffer: read.buffer,
      snapshot: planSnapshot(sourceId, r.real), format: 'json', parse: { format: 'json', keys: Object.keys(parsed).sort().slice(0, 40) },
    })
  }
  const dshVersion = metadata.host?.dshVersion ?? metadata.dshVersion ?? 'unknown'

  // Sessions.
  const sessionRecords = []
  for (const provided of sessionsInput) {
    const r = byProvided.get(provided)
    const st = statSync(r.real)
    let files
    if (st.isDirectory()) {
      const found = listFilesRecursive(r.real, { match: (p, name) => /\.jsonl(\.zstd)?$/i.test(name) })
      if (found.length === 0) throw new IrError(`no session JSONL/.jsonl.zstd files found under: ${provided}`, 'NO_SESSION_FILES', 2)
      files = found.map((f) => ({ absPath: f, providedPath: joinProvided(provided, toPosix(relative(r.real, f))), logicalPath: toPosix(relative(r.real, f)) }))
    } else {
      files = [{ absPath: r.real, providedPath: provided, logicalPath: basename(r.real) }]
    }
    for (const f of files) {
      const sourceId = nextId('session')
      const read = readInputFile(f.absPath, { maxBytes: maxInputBytes })
      const snapshot = planSnapshot(sourceId, f.absPath)
      addInputRecord({
        sourceId, role: 'session_log', kind: 'session', providedPath: f.providedPath, logicalPath: f.logicalPath,
        absPath: f.absPath, bytes: read.bytes, sha256: read.sha256, mtime: read.mtime, buffer: read.buffer, snapshot,
      })
      let parsed
      try {
        parsed = parseSessionBuffer(read.buffer, { sourceId, displayPath: f.providedPath, maxDecodedBytes })
      } catch (err) {
        if (err instanceof IrError) throw err
        throw new IrError(`cannot parse session log ${f.providedPath}: ${err.message}`, 'SESSION_PARSE_FAILED', 2)
      }
      const displayPath = f.providedPath
      sessionRecords.push({
        sourceId, inputPath: displayPath, displayPath, absPath: f.absPath, bytes: read.bytes, sha256: read.sha256, mtime: read.mtime, snapshot,
        header: parsed.header, headerLine: parsed.headerLine, events: parsed.events, diagnostics: parsed.diagnostics,
        diagnosticsTruncated: parsed.diagnosticsTruncated, stats: parsed.stats, format: parsed.format,
        compression: parsed.compression, decodedBytes: parsed.decodedBytes, decodedSha256: parsed.decodedSha256,
      })
    }
  }

  // Approval logs.
  const approvalRecords = []
  for (const provided of approvalsInput) {
    const r = byProvided.get(provided)
    const st = statSync(r.real)
    let files
    if (st.isDirectory()) {
      const found = listFilesRecursive(r.real, { match: (p, name) => /\.(jsonl|ndjson|jsonl\.zstd)$/i.test(name) })
      if (found.length === 0) throw new IrError(`no approval JSONL files found under: ${provided}`, 'NO_APPROVAL_FILES', 2)
      files = found.map((f) => ({ absPath: f, providedPath: joinProvided(provided, toPosix(relative(r.real, f))), logicalPath: toPosix(relative(r.real, f)) }))
    } else {
      files = [{ absPath: r.real, providedPath: provided, logicalPath: basename(r.real) }]
    }
    for (const f of files) {
      const sourceId = nextId('approval')
      const read = readInputFile(f.absPath, { maxBytes: maxInputBytes })
      const snapshot = planSnapshot(sourceId, f.absPath)
      addInputRecord({
        sourceId, role: 'approval_log', kind: 'approval', providedPath: f.providedPath, logicalPath: f.logicalPath,
        absPath: f.absPath, bytes: read.bytes, sha256: read.sha256, mtime: read.mtime, buffer: read.buffer, snapshot,
      })
      let text
      if (f.absPath.toLowerCase().endsWith('.zstd') || (read.buffer[0] === 0x28 && read.buffer[1] === 0xb5 && read.buffer[2] === 0x2f && read.buffer[3] === 0xfd)) {
        text = decodeLogBuffer(read.buffer, { maxDecodedBytes }).text
      } else {
        text = read.buffer.toString('utf8')
      }
      const parsed = parseApprovalText(text, { sourceId, displayPath: f.providedPath })
      approvalRecords.push({
        sourceId, inputPath: f.providedPath, displayPath: f.providedPath, absPath: f.absPath, bytes: read.bytes, sha256: read.sha256, mtime: read.mtime, snapshot,
        approvals: parsed.approvals, diagnostics: parsed.diagnostics, stats: parsed.stats,
      })
    }
  }

  // dsh-audit-log JSONL (hash-chained records; read-only hash re-verification).
  const auditLogRecords = []
  for (const provided of auditLogsInput) {
    const r = byProvided.get(provided)
    const st = statSync(r.real)
    let files
    if (st.isDirectory()) {
      const found = listFilesRecursive(r.real, { match: (p, name) => /\.(jsonl|ndjson|jsonl\.zstd)$/i.test(name) })
      if (found.length === 0) throw new IrError(`no audit-log JSONL files found under: ${provided}`, 'NO_AUDIT_LOG_FILES', 2)
      files = found.map((f) => ({ absPath: f, providedPath: joinProvided(provided, toPosix(relative(r.real, f))), logicalPath: toPosix(relative(r.real, f)) }))
    } else {
      files = [{ absPath: r.real, providedPath: provided, logicalPath: basename(r.real) }]
    }
    for (const f of files) {
      const sourceId = nextId('auditlog')
      const read = readInputFile(f.absPath, { maxBytes: maxInputBytes })
      const snapshot = planSnapshot(sourceId, f.absPath)
      addInputRecord({
        sourceId, role: 'audit_log', kind: 'audit-log', providedPath: f.providedPath, logicalPath: f.logicalPath,
        absPath: f.absPath, bytes: read.bytes, sha256: read.sha256, mtime: read.mtime, buffer: read.buffer, snapshot,
      })
      let text
      if (f.absPath.toLowerCase().endsWith('.zstd') || (read.buffer[0] === 0x28 && read.buffer[1] === 0xb5 && read.buffer[2] === 0x2f && read.buffer[3] === 0xfd)) {
        text = decodeLogBuffer(read.buffer, { maxDecodedBytes }).text
      } else {
        text = read.buffer.toString('utf8')
      }
      const parsed = parseAuditLogText(text, { sourceId, displayPath: f.providedPath })
      auditLogRecords.push({
        sourceId, inputPath: f.providedPath, displayPath: f.providedPath, absPath: f.absPath, bytes: read.bytes, sha256: read.sha256,
        mtime: read.mtime, snapshot, records: parsed.records, diagnostics: parsed.diagnostics, stats: parsed.stats, chain: parsed.chain,
      })
    }
  }

  // Plugins.
  const pluginBuilds = []
  const pluginSourceMap = new Map()
  for (const provided of pluginsInput) {
    const r = byProvided.get(provided)
    const disc = discoverPluginFiles(provided, { provided })
    // Map real root to discovered files; ensure all discovered files resolve to real paths.
    const isSingleFile = statSync(r.real).isFile()
    const filesWithData = []
    for (const f of disc.files) {
      const sourceId = nextId('plugin')
      const read = readInputFile(f.absPath, { maxBytes: maxInputBytes })
      const snapshot = planSnapshot(sourceId, f.absPath)
      const providedPath = isSingleFile ? provided : joinProvided(provided, f.logicalPath)
      addInputRecord({
        sourceId, role: inferRoleFromKind(f.kind), kind: 'plugin', pluginKind: f.kind,
        providedPath, logicalPath: f.logicalPath, absPath: f.absPath,
        bytes: read.bytes, sha256: read.sha256, mtime: read.mtime, buffer: read.buffer, snapshot,
      })
      filesWithData.push({ ...f, sourceId, buffer: read.buffer, sha256: read.sha256, bytes: read.bytes, mtime: read.mtime, providedPath })
      pluginSourceMap.set(sourceId, { kind: f.kind, logicalPath: f.logicalPath })
    }
    const build = buildPluginInventory({ ...disc, files: filesWithData }, { dshVersion, baseline: null })
    pluginBuilds.push({ build, discovered: disc })
  }

  let pluginInventory = null
  let baselineRecord = null
  if (pluginBuilds.length > 0) {
    const mergedInv = new Map()
    const mergedProfiles = []
    const mergedFiles = []
    const mergedDiags = []
    for (const { build } of pluginBuilds) {
      mergedProfiles.push(...build.profiles)
      mergedFiles.push(...build.files)
      mergedDiags.push(...(build.diagnostics ?? []))
      for (const p of build.inventory) {
        const prev = mergedInv.get(p.name)
        if (!prev) {
          mergedInv.set(p.name, p)
        } else {
          const flags = [...prev.flags]
          for (const f of p.flags) if (!flags.some((x) => x.code === f.code && x.detail === f.detail)) flags.push(f)
          const preferInstalled = p.installed && !prev.installed
          mergedInv.set(p.name, {
            ...(preferInstalled ? p : prev),
            flags,
            risk: [...flags].some((f) => f.severity === 'high') ? 'high' : [...flags].some((f) => f.severity === 'medium') ? 'medium' : [...flags].some((f) => f.severity === 'low') ? 'low' : 'none',
          })
        }
      }
    }
    let inv = [...mergedInv.values()].sort((a, b) => a.name.localeCompare(b.name))
    let baselineDiff = null
    if (opts.baseline) {
      const br = byProvided.get(opts.baseline)
      const baselineIsDir = statSync(br.real).isDirectory()
      const baselineAbs = baselineIsDir ? join(br.real, 'evidence-index.json') : br.real
      const baselineProvided = baselineIsDir ? joinProvided(opts.baseline, 'evidence-index.json') : opts.baseline
      if (!existsSync(baselineAbs)) throw new IrError(`baseline pack directory has no evidence-index.json: ${opts.baseline}`, 'BAD_BASELINE', 2)
      const read = readInputFile(baselineAbs, { maxBytes: maxInputBytes })
      const baseline = loadBaselineInventory(baselineAbs)
      const sourceId = nextId('baseline')
      baselineRecord = addInputRecord({
        sourceId, role: 'plugin_baseline', kind: 'baseline', providedPath: baselineProvided, logicalPath: 'evidence-index.json',
        absPath: baselineAbs, bytes: read.bytes, sha256: read.sha256, mtime: read.mtime, buffer: read.buffer,
        snapshot: planSnapshot(sourceId, baselineAbs), format: 'json',
        parse: { format: 'json', entries: baseline.list.length, sourcePath: baselineProvided },
      })
      baselineDiff = applyBaselineToInventory(inv, baseline.list)
      inv = [...inv].sort((a, b) => a.name.localeCompare(b.name))
    }
    pluginInventory = {
      sourceId: pluginBuilds[0].build.sourceId,
      mode: pluginBuilds.length === 1 ? pluginBuilds[0].build.mode : 'multiple-inputs',
      root: pluginBuilds.map((b) => b.build.root).join(', '),
      files: mergedFiles,
      profiles: mergedProfiles,
      inventory: inv,
      baseline: baselineDiff,
      diagnostics: mergedDiags,
    }
  }

  // ── Read-only proof: re-hash every input file; abort before any pack write if changed. ──
  for (const rec of inputRecords) {
    const recheck = readInputFile(rec.absPath, { maxBytes: maxInputBytes })
    rec.hashBefore = rec.sha256
    rec.hashAfter = recheck.sha256
    rec.unchanged = recheck.sha256 === rec.sha256 && recheck.bytes === rec.bytes
  }
  const changed = inputRecords.filter((r) => !r.unchanged)
  if (changed.length > 0) {
    throw new IrError(
      `input file(s) changed during collection; snapshot the evidence first and re-run: ${changed.map((c) => `${c.providedPath} (${c.sourceId})`).join(', ')}`,
      'INPUT_CHANGED',
      2,
    )
  }
  for (const rec of inputRecords) delete rec.buffer // release memory after parsing; snapshots are written from a re-read below

  // All inputs parsed and proven unchanged: only now create the output directory.
  const outDir = ensureEmptyDir(opts.out)

  // Build model (deterministic timeline/findings/impact).
  const model = buildIncidentModel({
    sessions: sessionRecords.map((s) => ({ ...s })),
    approvals: approvalRecords.map((a) => ({ ...a })),
    auditLogs: auditLogRecords.map((a) => ({ ...a })),
    pluginInventory,
    metadata,
    options: {
      redact: redactMode,
      generatedAt,
      generatedAtMs,
      packId,
      includeRaw,
      allowHomeInput: opts.allowHomeInput === true,
      operator: opts.operator ?? metadata.operator ?? metadata.collector?.operator ?? 'unspecified',
      incidentId: opts.incidentId ?? null,
      title: opts.title ?? null,
      classification: opts.classification ?? null,
      retentionDays: opts.retentionDays ?? null,
      severity: opts.severity ?? null,
      status: opts.status ?? null,
      ephemeralKey: !opts.signingKey,
    },
  })

  // Chain timeline events.
  const chain = chainEvents(model.events, { chainId: `chain_${packId}` })
  const headHash = chain.headHash

  // Signing key (load now so README can name the key id/signed time).
  let privateKeyPem
  let keyId
  let ephemeralKey = false
  if (opts.signingKey) {
    privateKeyPem = loadPrivateKeyPem(resolve(opts.signingKey))
    keyId = opts.keyId ?? 'operator-key'
  } else {
    const kp = generateSigningKeyPair()
    privateKeyPem = kp.privateKeyPem
    keyId = opts.keyId ?? `ephemeral-${generatedAt.slice(0, 10).replace(/-/g, '')}`
    ephemeralKey = true
  }

  // Write raw snapshots (byte-exact; NOT redacted). Re-read inputs at this point.
  const snapshotWrites = []
  for (const rec of inputRecords) {
    if (!rec.snapshot) continue
    const full = resolve(join(outDir, ...rec.snapshot.split('/')))
    if (!isSameOrInside(outDir, full)) throw new IrError(`unsafe snapshot path ${rec.snapshot}`, 'UNSAFE_PATH', 1)
    ensureDir(join(outDir, 'evidence', 'snapshot', rec.sourceId))
    const read = readInputFile(rec.absPath, { maxBytes: maxInputBytes })
    if (read.sha256 !== rec.sha256) throw new IrError(`input changed before snapshot write: ${rec.providedPath}`, 'INPUT_CHANGED', 1)
    writeBinaryFile(full, read.buffer, { privateMode: true })
    snapshotWrites.push({ path: rec.snapshot, role: 'raw_evidence', sha256: read.sha256, bytes: read.bytes })
  }

  // Derived: timeline.jsonl, timeline.md, incident.json.
  const timelineJsonl = model.events.map((e) => JSON.stringify(e)).join('\n') + '\n'
  const timelineMd = renderTimelineMarkdown({ incident: model.incident, events: model.events, generatedAt, packId, redactMode })
  const incidentJson = JSON.stringify(model.incident, null, 2) + '\n'
  writeTextFile(join(outDir, 'timeline.jsonl'), timelineJsonl)
  writeTextFile(join(outDir, 'timeline.md'), timelineMd)
  writeTextFile(join(outDir, 'incident.json'), incidentJson)
  const timelineHash = sha256Hex(timelineJsonl)
  const timelineMdHash = sha256Hex(timelineMd)
  const incidentHash = sha256Hex(incidentJson)

  // README (does not depend on file hashes; lists planned paths).
  const baseFiles = [
    { path: 'timeline.jsonl', role: 'timeline', sha256: timelineHash, bytes: Buffer.byteLength(timelineJsonl, 'utf8') },
    { path: 'timeline.md', role: 'timeline_markdown', sha256: timelineMdHash, bytes: Buffer.byteLength(timelineMd, 'utf8') },
    { path: 'incident.json', role: 'incident', sha256: incidentHash, bytes: Buffer.byteLength(incidentJson, 'utf8') },
    { path: 'evidence-index.json', role: 'evidence_index' },
    { path: 'README.txt', role: 'readme' },
    ...snapshotWrites,
  ]
  const retention = {
    policyId: 'ret-incident-evidence-v1',
    class: 'incident-evidence',
    retentionDays: model.retentionDays,
    retainUntil: model.retainUntil,
    legalHold: model.legalHold,
    basis: [
      'PRC Cybersecurity Law (2025 amendment) Art. 23(3): retain related network logs for at least six months (180 days)',
      'Incident evidence packs are commonly retained for 3 years (1095 days) or longer to cover investigation, litigation and audit; adjust to legal/regulatory obligations',
      'Legal hold overrides scheduled disposal until released by authorised counsel; disposal requires an approved ticket and certificate',
    ],
    disposalMethod: 'After retainUntil and absent legal hold: approved disposal ticket, cryptographic erase of encrypted copies/media, certificate of destruction; do not delete raw logs or backup copies required by law/policy.',
  }
  const readmeStub = {
    packId,
    generatedAt,
    incident: model.incident,
    classification: model.classification,
    retention,
    integrity: { chain, signature: { keyId, signedAt: generatedAt } },
    limitations: model.limitations,
    files: baseFiles,
  }
  const readmeTxt = renderPackReadme({ manifest: readmeStub })
  writeTextFile(join(outDir, 'README.txt'), readmeTxt)
  const readmeHash = sha256Hex(readmeTxt)

  // Evidence index.
  const diagnosticsAll = []
  for (const s of sessionRecords) for (const d of s.diagnostics ?? []) diagnosticsAll.push({ sourceId: s.sourceId, ...d })
  for (const a of approvalRecords) for (const d of a.diagnostics ?? []) diagnosticsAll.push({ sourceId: a.sourceId, ...d })
  for (const a of auditLogRecords) for (const d of a.diagnostics ?? []) diagnosticsAll.push({ sourceId: a.sourceId, ...d })
  if (pluginInventory) for (const d of pluginInventory.diagnostics ?? []) diagnosticsAll.push({ sourceId: d.sourceId ?? pluginInventory.sourceId, ...d })
  const evidenceInputs = []
  for (const rec of inputRecords) {
    if (rec.kind === 'session') {
      const s = sessionRecords.find((x) => x.sourceId === rec.sourceId)
      evidenceInputs.push({
        sourceId: rec.sourceId,
        role: rec.role,
        inputPath: rec.providedPath,
        bytes: rec.bytes,
        mtime: rec.mtime,
        sha256: rec.sha256,
        hashBefore: rec.hashBefore,
        hashAfter: rec.hashAfter,
        unchanged: rec.unchanged,
        snapshot: rec.snapshot,
        format: s.format,
        parse: {
          format: s.format,
          compression: s.compression,
          decodedBytes: s.decodedBytes,
          decodedSha256: s.decodedSha256,
          sessionId: s.header?.id ?? null,
          header: s.header ? {
            id: s.header.id, version: s.header.version, createdAt: s.header.createdAt,
            cwd: s.header.cwd ?? null, parentSession: s.header.parentSession ?? null, origin: s.header.origin ?? null,
            agentPreset: s.header.agentPreset ?? null, isSeeded: s.header.isSeeded, delegationDepth: s.header.delegationDepth,
          } : null,
          lines: s.stats?.lines ?? null,
          events: s.events.length,
          malformed: s.stats?.malformed ?? 0,
          seqValid: s.stats?.seqValid ?? false,
          unknownEventTypes: s.stats?.unknownTypeCount ?? 0,
          typeCounts: s.stats?.typeCounts ?? {},
        },
        diagnostics: capDiagnostics(s.diagnostics ?? []),
      })
    } else if (rec.kind === 'approval') {
      const a = approvalRecords.find((x) => x.sourceId === rec.sourceId)
      evidenceInputs.push({
        sourceId: rec.sourceId, role: rec.role, inputPath: rec.providedPath, bytes: rec.bytes, mtime: rec.mtime, sha256: rec.sha256,
        hashBefore: rec.hashBefore, hashAfter: rec.hashAfter, unchanged: rec.unchanged, snapshot: rec.snapshot,
        format: 'approval-log-jsonl',
        parse: { approvals: a.approvals.length, pending: a.approvals.filter((x) => x.pending).length, malformed: a.stats?.malformed ?? 0, skipped: a.stats?.skipped ?? 0 },
        diagnostics: capDiagnostics(a.diagnostics ?? []),
      })
    } else if (rec.kind === 'audit-log') {
      const a = auditLogRecords.find((x) => x.sourceId === rec.sourceId)
      evidenceInputs.push({
        sourceId: rec.sourceId, role: rec.role, inputPath: rec.providedPath, bytes: rec.bytes, mtime: rec.mtime, sha256: rec.sha256,
        hashBefore: rec.hashBefore, hashAfter: rec.hashAfter, unchanged: rec.unchanged, snapshot: rec.snapshot,
        format: 'audit-log-jsonl',
        parse: {
          records: a.stats?.records ?? 0,
          byType: a.stats?.byType ?? {},
          malformed: a.stats?.malformed ?? 0,
          chain: a.chain ?? null,
        },
        diagnostics: capDiagnostics(a.diagnostics ?? []),
      })
    } else if (rec.kind === 'plugin') {
      const pKind = rec.pluginKind
      const info = pluginSourceMap.get(rec.sourceId) ?? {}
      let parseInfo = { kind: pKind }
      if (pKind === 'profile-manifest') {
        const prof = pluginInventory?.profiles?.find((p) => p.manifestSourceId === rec.sourceId)
        parseInfo = { kind: pKind, profile: prof?.name ?? null, bundles: prof?.bundles ?? [], declaredDependencies: prof?.declaredDependencies?.length ?? 0 }
      } else if (pKind === 'plugin-manifest') {
        const inst = pluginInventory?.inventory?.find((p) => p.manifestSourceId === rec.sourceId)
        parseInfo = { kind: pKind, package: inst?.name ?? null, version: inst?.version ?? null }
      }
      evidenceInputs.push({
        sourceId: rec.sourceId, role: rec.role, inputPath: rec.providedPath, bytes: rec.bytes, mtime: rec.mtime, sha256: rec.sha256,
        hashBefore: rec.hashBefore, hashAfter: rec.hashAfter, unchanged: rec.unchanged, snapshot: rec.snapshot,
        format: pKind === 'lockfile' ? 'lockfile' : pKind === 'profile-config' ? 'profile-config' : 'json',
        parse: parseInfo,
        diagnostics: { total: 0, byKind: {}, items: [] },
      })
    } else if (rec.kind === 'metadata') {
      evidenceInputs.push({
        sourceId: rec.sourceId, role: rec.role, inputPath: rec.providedPath, bytes: rec.bytes, mtime: rec.mtime, sha256: rec.sha256,
        hashBefore: rec.hashBefore, hashAfter: rec.hashAfter, unchanged: rec.unchanged, snapshot: rec.snapshot,
        format: 'json', parse: rec.parse, diagnostics: { total: 0, byKind: {}, items: [] },
      })
    } else if (rec.kind === 'baseline') {
      evidenceInputs.push({
        sourceId: rec.sourceId, role: rec.role, inputPath: rec.providedPath, bytes: rec.bytes, mtime: rec.mtime, sha256: rec.sha256,
        hashBefore: rec.hashBefore, hashAfter: rec.hashAfter, unchanged: rec.unchanged, snapshot: rec.snapshot,
        format: 'json', parse: rec.parse, diagnostics: { total: 0, byKind: {}, items: [] },
      })
    }
  }
  const evidenceIndex = {
    schemaVersion: '0.1.0',
    packId,
    generatedAt,
    redaction: { applied: true, profile: `${redactMode}-v1`, rawEvidenceIncluded: includeRaw },
    inputRoots: [...sessionsInput, ...approvalsInput, ...auditLogsInput, ...pluginsInput, ...(opts.metadata ? [opts.metadata] : []), ...(opts.baseline ? [opts.baseline] : [])],
    inputs: evidenceInputs,
    plugins: pluginInventory ? {
      profiles: pluginInventory.profiles,
      inventory: pluginInventory.inventory,
      baseline: pluginInventory.baseline,
      note: 'Full plugin inventory; timeline emits profile event, direct/bundle packages and flagged packages; all entries remain in this index.',
    } : null,
    derivedFiles: [
      { path: 'timeline.jsonl', role: 'timeline', sha256: timelineHash, bytes: Buffer.byteLength(timelineJsonl, 'utf8') },
      { path: 'timeline.md', role: 'timeline_markdown', sha256: timelineMdHash, bytes: Buffer.byteLength(timelineMd, 'utf8') },
      { path: 'incident.json', role: 'incident', sha256: incidentHash, bytes: Buffer.byteLength(incidentJson, 'utf8') },
      { path: 'README.txt', role: 'readme', sha256: readmeHash, bytes: Buffer.byteLength(readmeTxt, 'utf8') },
    ],
    diagnostics: {
      total: diagnosticsAll.length,
      byKind: diagnosticsAll.reduce((acc, d) => { acc[d.kind] = (acc[d.kind] ?? 0) + 1; return acc }, {}),
      items: diagnosticsAll.slice(0, 100),
      truncated: diagnosticsAll.length > 100,
    },
    hashManifest: 'SHA256SUMS',
  }
  const evidenceIndexJson = JSON.stringify(evidenceIndex, null, 2) + '\n'
  writeTextFile(join(outDir, 'evidence-index.json'), evidenceIndexJson)
  const evidenceIndexHash = sha256Hex(evidenceIndexJson)

  // Manifest.
  const files = [
    { path: 'timeline.jsonl', role: 'timeline', sha256: timelineHash, bytes: Buffer.byteLength(timelineJsonl, 'utf8') },
    { path: 'timeline.md', role: 'timeline_markdown', sha256: timelineMdHash, bytes: Buffer.byteLength(timelineMd, 'utf8') },
    { path: 'incident.json', role: 'incident', sha256: incidentHash, bytes: Buffer.byteLength(incidentJson, 'utf8') },
    { path: 'evidence-index.json', role: 'evidence_index', sha256: evidenceIndexHash, bytes: Buffer.byteLength(evidenceIndexJson, 'utf8') },
    { path: 'README.txt', role: 'readme', sha256: readmeHash, bytes: Buffer.byteLength(readmeTxt, 'utf8') },
    ...snapshotWrites,
  ]
  const manifestUnsigned = {
    schemaVersion: '0.1.0',
    packType: 'dsh-incident-pack',
    packId,
    generatedAt,
    generator: {
      name: TOOL_NAME,
      version: TOOL_VERSION,
      runId: packId,
      operator: model.operator,
      tool: 'bin/dsh-ir.mjs collect',
    },
    incident: model.incident,
    organization: model.organization,
    scope: model.scope,
    classification: model.classification,
    redaction: {
      applied: true,
      profile: `${redactMode}-v1`,
      rules: REDACTION_RULES,
      rawEvidenceIncluded: includeRaw,
      rawSnapshotDirectory: includeRaw ? 'evidence/snapshot' : null,
    },
    retention,
    sources: {
      inputRoots: evidenceIndex.inputRoots,
      inputCount: evidenceInputs.length,
      rawIncluded: includeRaw,
      evidenceIndex: 'evidence-index.json',
      evidenceIndexSha256: evidenceIndexHash,
      dshVersion: model.dshVersion,
    },
    timeline: {
      file: 'timeline.jsonl',
      markdownFile: 'timeline.md',
      eventCount: model.events.length,
      headHash,
    },
    files,
    integrity: {
      chain,
      signature: null,
      verification: {
        command: 'node bin/dsh-ir.mjs verify <pack-dir>',
        notes: 'Verifies schemas, timeline hash chain, Ed25519 signature, file hashes, SHA256SUMS, incident.json/manifest consistency, evidence-index and raw snapshot hashes. Does not prove source-record authenticity.',
      },
    },
    limitations: model.limitations,
  }
  const signed = signPack(manifestUnsigned, privateKeyPem, { keyId, signedAt: generatedAt })
  const manifestJson = JSON.stringify(signed, null, 2) + '\n'
  writeTextFile(join(outDir, 'manifest.json'), manifestJson)
  const manifestHash = sha256Hex(manifestJson)

  // SHA256SUMS: every file except SHA256SUMS itself.
  const sumEntries = [
    { path: 'manifest.json', sha256: manifestHash },
    ...files.map((f) => ({ path: f.path, sha256: f.sha256 })),
  ].sort((a, b) => a.path.localeCompare(b.path))
  const sumsTxt = sumEntries.map((e) => `${e.sha256}  ${e.path}`).join('\n') + '\n'
  writeTextFile(join(outDir, 'SHA256SUMS'), sumsTxt)

  // Self-verify.
  const verification = verifyIncidentPack(outDir)
  if (!verification.ok) {
    throw new IrError(`generated pack failed self-verification: ${verification.errors.join('; ')}`, 'SELF_VERIFY_FAILED', 1)
  }
  return {
    packDir: outDir,
    packId,
    manifest: signed,
    verification,
    ephemeralKey,
    summary: {
      packId,
      incidentId: model.incident.incidentId,
      events: model.events.length,
      findings: model.incident.findings.length,
      findingsBySeverity: model.incident.findings.reduce((acc, f) => { acc[f.severity] = (acc[f.severity] ?? 0) + 1; return acc }, {}),
      severity: model.incident.severity,
      headHash,
      keyId,
      inputFiles: inputRecords.length,
      rawIncluded: includeRaw,
      ephemeralKey,
    },
  }
}
