/**
 * Map a dsh-ir incident pack to the sibling dsh-ee-audit-evidence
 * "audit-evidence-pack" schema (v0.1.0), producing a pack that the enterprise
 * verifier (`../enterprise/scripts/verify-pack.mjs`) accepts.
 *
 * Mapping summary (details in schema/mapping-to-audit-evidence.md):
 *  - eventId is preserved (both schemas share the ev_* pattern);
 *  - actor -> principal; action category/verb preserved; tool/approval/result mapped;
 *  - parameters are always redacted; result.summary dropped (not in enterprise schema);
 *  - source: session events -> session_event; approval events -> approval_event;
 *    dsh-audit-log records -> audit_log (component dsh-audit-log); plugin/profile
 *    inventory -> export_artifact; system='dsh-host';
 *  - derived heuristic findings remain in the incident pack and are NOT emitted as audit events;
 *  - controlCoverage references AUD-01/AUD-02/AUD-03 control IDs from the sibling mapping:
 *    dengbao 8.1.4.3 a)/b)/c), iso27001 A.8.15/A.5.33, soc2 CC7.2/CC7.3.
 */

import { readFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import {
  IrError, ensureEmptyDir, isSameOrInside, writeTextFile,
} from './fs-util.mjs'
import { chainEvents, generateSigningKeyPair, loadPrivateKeyPem, sha256Hex, signPack } from './integrity.mjs'
import { parseTimeMs } from './parse-approvals.mjs'
import { REDACTION_RULES } from './redact.mjs'
import { renderAuditReadme } from './render.mjs'
import { verifyIncidentPack } from './verify.mjs'
import { verifyAuditEvidencePack } from './verify-audit.mjs'

const TOOL_VERSION = '0.2.2'
const VALID_CONTROLS = {
  dengbao: new Set(['8.1.4.3 a)', '8.1.4.3 b)', '8.1.4.3 c)', '8.1.4.7 b)']),
  iso27001: new Set(['A.8.15', 'A.5.33']),
  soc2: new Set(['CC7.2', 'CC7.3']),
}
export { VALID_CONTROLS }

function isoOrThrow(value, label) {
  const ms = parseTimeMs(value)
  if (ms === null) throw new IrError(`invalid ${label}: ${value}`, 'BAD_TIME', 2)
  return new Date(ms).toISOString()
}

function mapPolicy(v) {
  return ['ask', 'never', 'not-applicable', 'unknown'].includes(v) ? v : 'unknown'
}

function mapDecision(v) {
  return ['allowed-once', 'approved', 'rejected', 'cancelled', 'unavailable', 'pending', 'not-required', 'not-applicable'].includes(v) ? v : 'pending'
}

function mapSandbox(v) {
  return ['read-only', 'workspace-write', 'danger-full-access', 'not-applicable', 'unknown'].includes(v) ? v : 'unknown'
}

function safeClip(v, max = 200) {
  if (v === null || v === undefined) return undefined
  const s = String(v).replace(/\s+/g, ' ').trim()
  return s.length > max ? s.slice(0, max) + '…' : s
}

function mapEvent(ev, ctx) {
  const sessionId = ev.actor?.sessionId ?? ev.parameters?.values?.sessionId ?? null
  const recordTypeIn = ev.source?.recordType ?? 'session_event'
  const isAuditLog = recordTypeIn === 'audit_log_record'
  const isApproval = ev.action?.category === 'approval' || recordTypeIn === 'approval_event'
  const sourceRecordType = recordTypeIn === 'plugin_manifest' || recordTypeIn === 'host_metadata'
    ? 'export_artifact'
    : isAuditLog ? 'audit_log' : isApproval ? 'approval_event' : 'session_event'
  const component = sourceRecordType === 'export_artifact'
    ? 'dsh-profile-manifest'
    : isAuditLog
      ? 'dsh-audit-log'
      : sourceRecordType === 'approval_event'
        ? (ev.source?.file?.includes('sessions/') || ev.source?.seq !== null && ev.source?.seq !== undefined ? 'dsh-user-approval' : 'dsh-approval-log')
        : 'dsh-session'

  const recordId = (() => {
    if (sourceRecordType === 'export_artifact') {
      if (ev.target) return `artifact:${safeClip(ev.target, 120)}`
      return `artifact:${ev.eventId}`
    }
    if (sourceRecordType === 'approval_event') {
      const aid = ev.approval?.approvalId
      if (sessionId && ev.source?.seq !== null && ev.source?.seq !== undefined) return `${sessionId}#seq:${ev.source.seq}`
      if (aid && sessionId) return `${sessionId}#approval:${aid}`
      if (aid) return `approval:${aid}`
      return `${sessionId ?? ev.source?.file ?? 'approval'}#${ev.eventId}`
    }
    if (sessionId && ev.source?.seq !== null && ev.source?.seq !== undefined) return `${sessionId}#seq:${ev.source.seq}`
    if (ev.source?.line !== null && ev.source?.line !== undefined) return `${sessionId ?? ev.source?.file ?? 'session'}#line:${ev.source.line}`
    return `${sessionId ?? ev.source?.file ?? 'session'}#${ev.eventId}`
  })()

  const approvalRequired = ev.approval?.required === true
  const approvalId = ev.approval?.approvalId ?? (approvalRequired ? `approval:${ev.eventId}` : undefined)
  const approvalObj = {
    required: approvalRequired,
    ...(approvalId ? { approvalId } : {}),
    policy: mapPolicy(ev.approval?.policy),
    decision: mapDecision(ev.approval?.decision),
    ...(ev.approval?.decidedBy ? { decidedBy: safeClip(ev.approval.decidedBy, 120) } : {}),
    ...(ev.approval?.decidedAt ? { decidedAt: isoOrThrow(ev.approval.decidedAt, 'approval.decidedAt') } : {}),
    ...(ev.approval?.reason ? { reason: safeClip(ev.approval.reason, 300) } : {}),
  }

  const tool = ev.tool ? {
    name: ev.tool.name,
    ...(ev.tool.callId ? { callId: ev.tool.callId } : {}),
    sandboxMode: mapSandbox(ctx.sandboxMode),
    approvalPolicy: mapPolicy(ev.approval?.policy),
    ...(ev.target ? { target: safeClip(ev.target, 180) } : {}),
  } : null

  const params = {
    redacted: true,
    ...(ev.parameters?.summary ? { summary: safeClip(ev.parameters.summary, 400) } : { summary: '' }),
    ...(ev.parameters?.values && typeof ev.parameters.values === 'object' ? { values: ev.parameters.values } : {}),
    ...(ev.parameters?.sha256 ? { sha256: ev.parameters.sha256 } : {}),
    source: ['platform_record', 'correlated_tool_call', 'redacted_by_collector', 'not_available'].includes(ev.parameters?.source)
      ? ev.parameters.source : 'redacted_by_collector',
  }

  const result = {
    status: ['success', 'failure', 'denied', 'cancelled', 'unavailable', 'unknown'].includes(ev.result?.status) ? ev.result.status : 'unknown',
    ...(ev.result?.errorCode ? { errorCode: safeClip(ev.result.errorCode, 80) } : {}),
    ...(Number.isInteger(ev.result?.durationMs) && ev.result.durationMs >= 0 ? { durationMs: ev.result.durationMs } : {}),
  }

  const resource = ev.tool?.callId
    ? { type: 'tool-call', id: ev.tool.callId }
    : ev.target
      ? { type: sourceRecordType === 'export_artifact' ? 'package' : 'target', id: safeClip(ev.target, 200) }
      : { type: 'session', id: sessionId ?? ev.eventId }

  return {
    eventId: ev.eventId,
    occurredAt: isoOrThrow(ev.occurredAt, 'occurredAt'),
    recordedAt: isoOrThrow(ev.recordedAt ?? ctx.generatedAt, 'recordedAt'),
    principal: {
      type: ev.actor?.type ?? 'unknown',
      id: ev.actor?.id ?? 'unknown:actor',
      ...(ev.actor?.username ? { username: safeClip(ev.actor.username, 80) } : {}),
      ...(sessionId ? { sessionId: safeClip(sessionId, 120) } : {}),
    },
    action: {
      category: ev.action?.category ?? 'other',
      verb: ev.action?.verb ?? 'event.unknown',
      ...(ev.action?.description ? { description: safeClip(ev.action.description, 300) } : {}),
    },
    tool,
    parameters: params,
    result,
    approval: approvalObj,
    resource,
    source: {
      system: 'dsh-host',
      component,
      productVersion: ctx.dshVersion,
      recordType: sourceRecordType,
      recordId,
      ...(ev.source?.seq !== null && ev.source?.seq !== undefined ? { sourceSeq: ev.source.seq } : {}),
      collectedAt: isoOrThrow(ev.recordedAt ?? ctx.generatedAt, 'source.collectedAt'),
    },
    retention: { class: 'audit-evidence', retainUntil: ctx.retainUntil, legalHold: ctx.legalHold },
  }
}

/**
 * Export an incident pack to the enterprise audit-evidence schema.
 * @param {object} opts
 */
export function exportAuditEvidence(opts) {
  const packDir = resolve(opts.pack)
  const pre = verifyIncidentPack(packDir)
  if (!pre.ok) throw new IrError(`incident pack failed verification; refusing to export: ${pre.errors.join('; ')}`, 'PACK_INVALID', 2)
  const manifest = JSON.parse(readFileSync(join(packDir, 'manifest.json'), 'utf8'))
  const timelineEvents = readFileSync(join(packDir, 'timeline.jsonl'), 'utf8').split('\n').filter((l) => l.trim() !== '').map((l) => JSON.parse(l))

  let generatedAtMs
  if (opts.generatedAt) {
    const ms = parseTimeMs(opts.generatedAt)
    if (ms === null) throw new IrError(`invalid --generated-at: ${opts.generatedAt}`, 'BAD_TIME', 2)
    generatedAtMs = ms
  } else {
    generatedAtMs = Date.now()
  }
  const generatedAt = new Date(generatedAtMs).toISOString()
  if (isSameOrInside(packDir, resolve(opts.out))) throw new IrError('audit export output must not be inside the incident pack', 'OUT_INSIDE_PACK', 2)
  const outDir = ensureEmptyDir(opts.out)

  const eventTimes = timelineEvents.map((e) => Date.parse(e.occurredAt)).filter(Number.isFinite)
  const eventFrom = eventTimes.length ? Math.min(...eventTimes) : generatedAtMs
  const periodFromMs = Math.min(eventFrom, generatedAtMs)
  const periodToMs = Math.max(eventTimes.length ? Math.max(...eventTimes) : generatedAtMs, generatedAtMs)
  const retentionDays = Math.max(180, Number.isFinite(opts.retentionDays) ? opts.retentionDays : (manifest.retention?.retentionDays ?? 1095))
  const legalHold = opts.legalHold ?? manifest.retention?.legalHold ?? false
  const retainUntilMs = Math.max(generatedAtMs + retentionDays * 86400000, periodToMs + 86400000)
  const retainUntil = new Date(retainUntilMs).toISOString()

  let packId = opts.packId
  if (packId) {
    if (!/^ep_[a-z0-9][a-z0-9_-]{7,63}$/.test(packId)) throw new IrError(`invalid --pack-id "${packId}" (must match ^ep_[a-z0-9][a-z0-9_-]{7,63}$)`, 'BAD_PACK_ID', 2)
  } else {
    packId = `ep_${generatedAt.slice(0, 10).replace(/-/g, '')}_${sha256Hex(manifest.packId).slice(0, 10)}`
  }

  // Signing key.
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

  const ctx = {
    generatedAt,
    retainedUntil: retainUntil,
    retainUntil,
    legalHold,
    dshVersion: manifest.sources?.dshVersion ?? 'unknown',
    sandboxMode: 'unknown',
  }
  const mapped = []
  for (const ev of timelineEvents) {
    if (ev.action?.verb === 'policy.sandbox_mode') {
      const cur = ev.parameters?.values?.current
      if (typeof cur === 'string') ctx.sandboxMode = cur
    }
    mapped.push(mapEvent(ev, ctx))
  }
  const chain = chainEvents(mapped, { chainId: `audit_chain_${packId}` })

  const allIds = mapped.map((e) => e.eventId)
  const controlCoverage = [
    { framework: 'dengbao', controlId: '8.1.4.3 a)', eventIds: allIds, note: 'AUD-01 audit coverage: DSH host session/tool/approval/plugin events mapped from dsh-ir incident pack.' },
    { framework: 'dengbao', controlId: '8.1.4.3 b)', eventIds: allIds, note: 'AUD-02 field completeness: time/principal/action/outcome/source; DSH side only (dsh-ee control plane not included).' },
    { framework: 'dengbao', controlId: '8.1.4.3 c)', eventIds: allIds, note: 'AUD-03 integrity: export-time SHA-256 chain + Ed25519 signature; anchor headHash separately.' },
    { framework: 'iso27001', controlId: 'A.8.15', eventIds: allIds, note: 'Logging evidence from DSH session/approval/plugin manifests.' },
    { framework: 'iso27001', controlId: 'A.5.33', eventIds: allIds, note: 'Records protection: pack-level chain/signature; host-side WORM not implemented.' },
    { framework: 'soc2', controlId: 'CC7.2', eventIds: allIds, note: 'Monitoring/incident evidence derived from DSH host logs.' },
    { framework: 'soc2', controlId: 'CC7.3', eventIds: allIds, note: 'Incident evaluation evidence; derived heuristic findings stay in the incident pack.' },
  ]

  const orgIn = manifest.organization ?? {}
  const organization = {
    name: opts.organizationName ?? orgIn.name ?? '(unspecified organization)',
    tenantId: opts.tenantId ?? orgIn.tenantId ?? '(unspecified)',
    environment: ['production', 'staging', 'lab'].includes(opts.environment ?? orgIn.environment) ? (opts.environment ?? orgIn.environment) : 'production',
    ...((opts.contact ?? orgIn.contact) ? { contact: opts.contact ?? orgIn.contact } : {}),
  }

  const limitations = [
    'TEMPLATE / SUPPORT ARTIFACT: this audit-evidence pack is mapped from a dsh-ir incident pack; it is not an audit opinion, 等保/ISO/SOC 2 certification, forensic lab report, or legal evidence.',
    'EXPORT-TIME INTEGRITY ONLY: the SHA-256 chain and Ed25519 signature prove the pack has not changed since export; they do not prove source records were authentic, complete, or unmodified before collection.',
    'SOURCE SCOPE: only operator-supplied DSH host artifacts (session logs, approval logs, plugin inventory, metadata) were collected; dsh-ee control-plane audit_logs, host EDR/network telemetry, and memory/disk images are NOT included.',
    'DERIVED FINDINGS NOT EXPORTED: heuristic incident findings (prompt-injection, exfil indicators, supply-chain flags, impact assessment) remain in the signed incident pack; they are not audit events and not proof of compromise.',
    'DSH APPROVAL LIMITS: approval/asked and approval/decided are log-only, per-session, allowed-once events; the deciding actor is usually not recorded; pending approvals can also mean crash/truncation; tool arguments require callId correlation.',
    'DSH HOST GAPS: session JSONL is application-level and not tamper-proof on the host; dsh-ee audit writes fail open and dsh-ee local.call is a weak-reporting path; cross-system correlation is time+principal best-effort.',
    'PLUGIN INVENTORY: plugin/profile events reflect the supplied profile and node_modules snapshot only; install scripts are recorded from manifests, not executed or statically audited here; other profiles/global packages may differ.',
    'REDACTION: timeline/audit parameters are redacted/allowlisted; raw incident-pack snapshots (if any) are not included in this audit export and remain separately governed.',
    'CONTROL COVERAGE IS EVIDENCE AVAILABILITY, NOT A COMPLIANCE CONCLUSION: control IDs reference the sibling mapping/control-mapping.yaml (AUD-01/02/03); assess gaps and org controls separately.',
    'CLOCK TRUST: timestamps are taken from source logs/collector clock; skew is not detected. Retention: verify the 180-day statutory floor and legal hold against your obligations.',
    'SIGNING KEY: if ephemeral, the public key is embedded for offline verification; production verifiers must pin the key out of band and protect the private key.',
  ]
  if (ephemeralKey) limitations.push('EPHEMERAL SIGNING KEY: signed with a freshly generated key whose private key was discarded (synthetic examples only).')

  const eventsJsonl = mapped.map((e) => JSON.stringify(e)).join('\n') + '\n'
  const eventsHash = sha256Hex(eventsJsonl)
  const eventsBytes = Buffer.byteLength(eventsJsonl, 'utf8')

  const packStub = {
    packId,
    generatedAt,
    organization,
    eventsCount: mapped.length,
    scope: {
      period: { from: new Date(periodFromMs).toISOString(), to: new Date(periodToMs).toISOString() },
    },
    retention: { retentionDays, retainUntil, legalHold },
    integrity: { chain, signature: { keyId } },
    limitations,
  }
  const readmeTxt = renderAuditReadme({ pack: packStub, incidentPack: { manifest }, mappingDoc: 'schema/mapping-to-audit-evidence.md' })
  const readmeHash = sha256Hex(readmeTxt)
  const readmeBytes = Buffer.byteLength(readmeTxt, 'utf8')

  const packUnsigned = {
    schemaVersion: '0.1.0',
    packType: 'audit-evidence-pack',
    packId,
    generatedAt,
    generator: {
      name: 'dsh-ir',
      version: TOOL_VERSION,
      runId: manifest.packId,
      operator: opts.operator ?? manifest.generator?.operator ?? 'unspecified',
      tool: 'bin/dsh-ir.mjs export-audit',
    },
    organization,
    scope: {
      description: `Audit-evidence export mapped from dsh-ir incident pack ${manifest.packId} (incident ${manifest.incident.incidentId}). DSH host session/approval/plugin events only; no dsh-ee control-plane data.`,
      systems: ['dsh'],
      hosts: manifest.scope?.hosts?.length ? manifest.scope.hosts : ['(unspecified host)'],
      period: { from: new Date(periodFromMs).toISOString(), to: new Date(periodToMs).toISOString() },
      frameworks: ['GB/T 22239-2019 L3 (general requirements)', 'ISO/IEC 27001:2022 Annex A', 'SOC 2 TSC (2017, 2022 PoF)'],
      exclusions: [
        ...(manifest.scope?.exclusions ?? []),
        'Derived heuristic incident findings are not exported as audit events',
        'dsh-ee control-plane audit_logs, EDR, network capture and memory/disk images were not collected',
      ],
    },
    classification: manifest.classification ?? 'confidential',
    export: {
      format: 'jsonl+json',
      packageFormat: 'directory',
      encoding: 'UTF-8',
      compression: 'none',
      redaction: {
        applied: true,
        profile: `dsh-ir-${manifest.redaction?.profile ?? 'standard-v1'}`,
        rules: [...REDACTION_RULES],
      },
      files: [
        { path: 'events.jsonl', role: 'events', sha256: eventsHash, bytes: eventsBytes },
        { path: 'README.txt', role: 'readme', sha256: readmeHash, bytes: readmeBytes },
      ],
    },
    retention: {
      policyId: 'ret-audit-evidence-v1',
      class: 'audit-evidence',
      retentionDays,
      retainUntil,
      legalHold,
      basis: [
        'PRC Cybersecurity Law (2025 amendment) Art. 23(3): retain related network logs for at least six months (180 days)',
        'GB/T 22239-2019 8.1.4.3 c) / 8.1.5.4 d): protect audit records, back up, and retain per legal requirements',
        'Suggested enterprise evidence-pack retention: 3 years (1095 days); adjust to legal/regulatory obligations and legal hold',
      ],
      disposalMethod: 'After retainUntil and absent legal hold: approved disposal ticket, cryptographic erase of encrypted copies/media, certificate of destruction; underlying logs may require longer statutory retention.',
    },
    integrity: {
      chain,
      signature: null,
      verification: {
        command: 'node ../enterprise/scripts/verify-pack.mjs manifest.json  # or: node bin/dsh-ir.mjs verify-audit <audit-dir>',
        notes: 'Enterprise verify-pack.mjs re-validates schema, chain, Ed25519 signature, export hashes, SHA256SUMS and controlCoverage against mapping/control-mapping.yaml; it does not prove source authenticity.',
      },
    },
    events: mapped,
    controlCoverage,
    limitations,
  }
  const signed = signPack(packUnsigned, privateKeyPem, { keyId, signedAt: generatedAt })
  const manifestJson = JSON.stringify(signed, null, 2) + '\n'
  const manifestHash = sha256Hex(manifestJson)

  writeTextFile(join(outDir, 'manifest.json'), manifestJson)
  writeTextFile(join(outDir, 'events.jsonl'), eventsJsonl)
  writeTextFile(join(outDir, 'README.txt'), readmeTxt)
  const sums = [
    { path: 'manifest.json', sha256: manifestHash },
    { path: 'events.jsonl', sha256: eventsHash },
    { path: 'README.txt', sha256: readmeHash },
  ].sort((a, b) => a.path.localeCompare(b.path))
  writeTextFile(join(outDir, 'SHA256SUMS'), sums.map((e) => `${e.sha256}  ${e.path}`).join('\n') + '\n')

  const verification = verifyAuditEvidencePack(outDir)
  if (!verification.ok) throw new IrError(`generated audit-evidence pack failed self-verification: ${verification.errors.join('; ')}`, 'SELF_VERIFY_FAILED', 1)
  return {
    outDir,
    packId,
    manifest: signed,
    verification,
    ephemeralKey,
    summary: {
      packId,
      sourceIncidentPack: manifest.packId,
      events: mapped.length,
      headHash: chain.headHash,
      keyId,
      retentionDays,
      retainUntil,
      auditExportEphemeralKey: ephemeralKey,
    },
  }
}
