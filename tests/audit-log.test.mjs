import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { canonicalJson, sha256Hex } from '../lib/integrity.mjs'
import { parseAuditLogText } from '../lib/parse-audit.mjs'
import { mkTemp, parseTimeline, readJson, rmTemp, runCli } from './helpers.mjs'

const SECRET = 'ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'

/** Build a realistic dsh-audit-log hash chain for tests. */
function buildAuditLog(defs) {
  let prev = null
  return defs.map((def, index) => {
    const base = {
      v: 1,
      id: `rec-${index + 1}`,
      seq: index + 1,
      ts: `2026-12-18T10:00:0${index + 1}.000Z`,
      type: 'permission-rules.decision',
      actor: 'dsh-permission-rules',
      sessionId: 'sess-cua-001',
      tool: null,
      target: null,
      outcome: null,
      detailHash: null,
      evidence: null,
      ...def,
      prev,
    }
    const hash = sha256Hex(`${prev ?? ''}\n${canonicalJson(base)}`)
    prev = hash
    return { ...base, hash }
  })
}

function auditLogText(records) {
  return `${records.map((record) => JSON.stringify(record)).join('\n')}\n`
}

function cuaRecords() {
  return buildAuditLog([
    {
      type: 'cua.operation',
      actor: 'agent',
      tool: 'cua.typeText',
      target: '1Password@win-1',
      outcome: 'settled',
      evidence: {
        method: 'typeText',
        target: { appId: 'app-pw', appName: '1Password', windowId: 'win-1' },
        useSystemInput: false,
        finished: { settled: true, ok: true, windowId: 'win-1' },
      },
    },
    {
      type: 'cua.approval',
      actor: 'dsh-cua',
      target: '1Password',
      outcome: 'approved',
      evidence: {
        requestId: 'req-cua-1',
        intent: { kind: 'approval', questionId: 'cua-app-access', subject: '1Password', remember: true },
      },
    },
    {
      type: 'permission-rules.decision',
      actor: 'dsh-permission-rules',
      tool: 'bash',
      target: 'rule-1',
      outcome: 'ask',
      detailHash: 'a'.repeat(64),
    },
    {
      type: 'custom.audit-event',
      actor: 'service:test',
      target: 'sample',
      outcome: 'success',
      evidence: { note: `token ${SECRET}`, ok: true },
    },
  ])
}

test('audit-log parser verifies a valid chain and exposes the prefix-truncation limit', () => {
  const records = cuaRecords()
  const parsed = parseAuditLogText(auditLogText(records), { sourceId: 'src_auditlog_001' })
  assert.equal(parsed.records.length, 4)
  assert.equal(parsed.diagnostics.length, 0)
  assert.equal(parsed.stats.byType['cua.operation'], 1)
  assert.equal(parsed.chain.verified, true)
  assert.equal(parsed.chain.checked, 4)
  assert.equal(parsed.chain.headSeq, 4)
  assert.equal(parsed.chain.headHash, records[3].hash)
  assert.equal(parsed.records[0].line, 1)
  assert.equal(parsed.records[1].record.type, 'cua.approval')

  // The .state.json anchor is not supplied, so a deleted prefix is not detectable here.
  const truncated = parseAuditLogText(auditLogText(records.slice(1)))
  assert.equal(truncated.records.length, 3)
  assert.equal(truncated.chain.verified, true)
})

test('audit-log parser reports tampering, gaps, missing hashes and malformed lines', () => {
  const records = cuaRecords()
  const tampered = structuredClone(records)
  tampered[1].target = 'Not1Password'
  const hashBad = parseAuditLogText(auditLogText(tampered))
  assert.equal(hashBad.chain.verified, false)
  assert.equal(hashBad.chain.hashMismatches, 1)
  assert.equal(hashBad.chain.linkMismatches, 0)
  assert.ok(hashBad.diagnostics.some((d) => d.kind === 'hash-mismatch' && d.line === 2))
  assert.equal(hashBad.records[1].chainIssue, true)

  const deleted = parseAuditLogText(auditLogText([records[0], records[2]]))
  assert.equal(deleted.chain.verified, false)
  assert.ok(deleted.diagnostics.some((d) => d.kind === 'prev-mismatch' && d.line === 2))
  assert.ok(deleted.diagnostics.some((d) => d.kind === 'seq-mismatch' && d.line === 2))

  const malformed = parseAuditLogText(`not json\n{"foo":1}\n${JSON.stringify(records[0])}\n`)
  assert.equal(malformed.stats.malformed, 2)
  assert.equal(malformed.records.length, 1)
  assert.equal(malformed.chain.verified, false)
  assert.ok(malformed.diagnostics.some((d) => d.kind === 'malformed-line' && d.line === 1))
  assert.ok(malformed.diagnostics.some((d) => d.kind === 'malformed-record' && d.line === 2))

  const missingHash = parseAuditLogText(`${JSON.stringify({ type: 'cua.operation', ts: '2026-12-18T10:00:00Z' })}\n`)
  assert.equal(missingHash.records.length, 1)
  assert.equal(missingHash.chain.verified, false)
  assert.ok(missingHash.diagnostics.some((d) => d.kind === 'missing-hash'))
})

test('collect --audit-log puts CUA operations and approvals on the timeline and evidence index', (t) => {
  const work = mkTemp('audit-log')
  t.after(() => rmTemp(work))
  const auditLog = join(work, 'audit.jsonl')
  writeFileSync(auditLog, auditLogText(cuaRecords()))
  const out = join(work, 'pack')

  const res = runCli([
    'collect', '--audit-log', auditLog, '--out', out, '--now', '2026-12-18T10:05:00Z',
  ])
  assert.equal(res.status, 0, res.stderr + res.stdout)
  assert.match(res.stdout, /dsh-ir collect OK/)

  const manifest = readJson(join(out, 'manifest.json'))
  assert.equal(manifest.generator.version, '0.2.1')
  assert.equal(manifest.timeline.eventCount, 4)
  assert.match(manifest.generator.tool, /collect/)
  const gates = manifest.incident.impact.evidenceGaps.join('\n')
  assert.doesNotMatch(gates, /internal hash-chain verification failed/)
  assert.ok(manifest.incident.findings.some((f) => f.category === 'cua'))
  assert.ok(manifest.incident.findings.some((f) => f.category === 'secret_exposure'))
  assert.ok(manifest.limitations.some((l) => /DSH-AUDIT-LOG INTERNAL CHAIN/.test(l)))
  assert.ok(manifest.limitations.some((l) => /CUA OPERATION OUTCOME/.test(l)))
  assert.ok(manifest.limitations.some((l) => /CUA APPROVAL OBSERVATION/.test(l)))

  const index = readJson(join(out, 'evidence-index.json'))
  const input = index.inputs.find((entry) => entry.role === 'audit_log')
  assert.ok(input)
  assert.equal(input.format, 'audit-log-jsonl')
  assert.equal(input.unchanged, true)
  assert.equal(input.sha256, input.hashBefore)
  assert.equal(input.sha256, input.hashAfter)
  assert.equal(input.parse.records, 4)
  assert.equal(input.parse.chain.verified, true)
  assert.equal(input.parse.chain.checked, 4)
  assert.equal(input.parse.byType['cua.operation'], 1)
  assert.equal(input.parse.byType['cua.approval'], 1)
  assert.deepEqual(index.inputRoots, [auditLog])

  const events = parseTimeline(out)
  const operation = events.find((event) => event.action.verb === 'cua.operation')
  assert.ok(operation)
  assert.equal(operation.actor.type, 'agent')
  assert.equal(operation.actor.sessionId, 'sess-cua-001')
  assert.equal(operation.tool.name, 'cua.typeText')
  assert.equal(operation.tool.kind, 'cua')
  assert.equal(operation.target, '1Password@win-1')
  assert.equal(operation.result.status, 'unknown')
  assert.match(operation.result.summary, /does not report success\/failure\/cancellation/)
  assert.equal(operation.parameters.values.method, 'typeText')
  assert.equal(operation.parameters.values.app, '1Password')
  assert.equal(operation.parameters.values.windowId, 'win-1')
  assert.equal(operation.parameters.values.useSystemInput, false)
  assert.equal(operation.source.recordType, 'audit_log_record')
  assert.ok(operation.risk.indicators.includes('cua:activity'))
  assert.ok(operation.risk.indicators.includes('cua:sensitive-app'))
  assert.ok(manifest.incident.impact.cuaApps.includes('1Password'))

  const approval = events.find((event) => event.action.verb === 'cua.approval')
  assert.ok(approval)
  assert.equal(approval.action.category, 'approval')
  assert.equal(approval.approval.required, true)
  assert.equal(approval.approval.approvalId, 'req-cua-1')
  assert.equal(approval.approval.decision, 'approved')
  assert.equal(approval.result.status, 'success')
  assert.equal(approval.parameters.values.questionId, 'cua-app-access')
  assert.equal(approval.parameters.values.remember, true)
  assert.equal(approval.source.recordType, 'audit_log_record')
  assert.ok(approval.risk.indicators.includes('cua:approval'))

  const policyDecision = events.find((event) => event.action.verb === 'permission-rules.decision')
  assert.ok(policyDecision)
  assert.equal(policyDecision.action.category, 'authorization')
  assert.equal(policyDecision.source.recordType, 'audit_log_record')
  assert.equal(policyDecision.parameters.values.auditEvent, 'permission-rules.decision')

  const custom = events.find((event) => event.action.verb === 'audit.custom.audit-event')
  assert.ok(custom)
  assert.equal(custom.parameters.values.evidence.note, 'token [REDACTED:github-token]')
  assert.ok(custom.risk.indicators.includes('secret:github-token'))
  assert.equal(readFileSync(join(out, 'timeline.jsonl'), 'utf8').includes(SECRET), false)
  assert.equal(readFileSync(join(out, 'evidence-index.json'), 'utf8').includes(SECRET), false)
  assert.equal(readFileSync(auditLog, 'utf8').includes(SECRET), true, 'input must be read-only, not rewritten')

  // Exporting the pack keeps the audit-log source identity.
  const exportDir = join(work, 'audit-export')
  const exported = runCli(['export-audit', '--pack', out, '--out', exportDir, '--generated-at', '2026-12-18T10:10:00Z'])
  assert.equal(exported.status, 0, exported.stderr + exported.stdout)
  assert.equal(runCli(['verify-audit', exportDir]).status, 0)
  const exportedEvents = readFileSync(join(exportDir, 'events.jsonl'), 'utf8')
    .split('\n').filter(Boolean).map((line) => JSON.parse(line))
  for (const event of exportedEvents.filter((ev) => ev.source.component === 'dsh-audit-log')) {
    assert.equal(event.source.recordType, 'audit_log')
  }
  const exportedApproval = exportedEvents.find((event) => event.action.verb === 'cua.approval')
  assert.ok(exportedApproval)
  assert.equal(exportedApproval.source.component, 'dsh-audit-log')
  assert.equal(exportedApproval.approval.decision, 'approved')
})

test('tampered audit-log records surface as integrity findings without breaking pack verification', (t) => {
  const work = mkTemp('audit-log-tamper')
  t.after(() => rmTemp(work))
  const auditLog = join(work, 'audit.jsonl')
  const records = buildAuditLog([
    {
      type: 'cua.operation',
      actor: 'agent',
      tool: 'cua.click',
      target: 'Editor@win-1',
      outcome: 'settled',
      evidence: { method: 'click', target: { appName: 'Editor', windowId: 'win-1' } },
    },
    {
      type: 'cua.approval',
      actor: 'dsh-cua',
      target: 'Editor',
      outcome: 'approved',
      evidence: { requestId: 'req-2', intent: { kind: 'approval', questionId: 'cua-app-access', subject: 'Editor' } },
    },
  ])
  records[1].evidence.intent.subject = 'TamperedApp'
  writeFileSync(auditLog, auditLogText(records))
  const out = join(work, 'pack')

  const res = runCli(['collect', '--audit-log', auditLog, '--out', out, '--now', '2026-12-18T10:05:00Z'])
  assert.equal(res.status, 0, res.stderr + res.stdout)
  const manifest = readJson(join(out, 'manifest.json'))
  const index = readJson(join(out, 'evidence-index.json'))
  assert.equal(index.inputs.find((entry) => entry.role === 'audit_log').parse.chain.verified, false)
  assert.ok(manifest.incident.impact.evidenceGaps.some((gap) => /internal hash-chain verification failed/.test(gap)))
  assert.ok(manifest.incident.findings.some((finding) => finding.category === 'integrity_anomaly' && finding.description.includes('integrity:audit-log-chain')))
  const events = parseTimeline(out)
  assert.ok(events.some((event) => event.risk.indicators.includes('integrity:audit-log-chain')))
  // Pack integrity is still self-consistent; source tampering is reported, not hidden.
  assert.equal(runCli(['verify', out]).status, 0)
})
