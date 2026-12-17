import test from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, readFileSync, unlinkSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import {
  EXAMPLE_AUDIT, EXAMPLE_PACK, ROOT, copyDir, mkTemp, parseTimeline, readJson, rmTemp, runCli, sha256File,
} from './helpers.mjs'

const ENTERPRISE_VERIFIER = resolve(ROOT, '..', 'enterprise', 'scripts', 'verify-pack.mjs')

function sumsCover(sumsPath, relPath) {
  const sums = readFileSync(sumsPath, 'utf8').trim().split('\n')
  return sums.some((l) => l.endsWith(`  ${relPath}`))
}

function runEnterpriseVerifier(manifestPath) {
  return spawnSync(process.execPath, [ENTERPRISE_VERIFIER, manifestPath], { cwd: ROOT, encoding: 'utf8', timeout: 60000 })
}

test('export-audit: maps an incident pack to the enterprise audit-evidence schema and both verifiers accept it', (t) => {
  const out = mkTemp('audit-export')
  t.after(() => rmTemp(out))
  const res = runCli(['export-audit', '--pack', EXAMPLE_PACK, '--out', out, '--generated-at', '2026-12-15T10:05:00Z', '--json'])
  assert.equal(res.status, 0, res.stderr + res.stdout)
  const summary = JSON.parse(res.stdout)
  assert.equal(summary.events, 50)
  assert.equal(summary.sourceIncidentPack, 'ip_20261215_sir_lab_001')
  assert.match(summary.packId, /^ep_20261215_[0-9a-f]{10}$/)

  const pack = readJson(join(out, 'manifest.json'))
  const incident = readJson(join(EXAMPLE_PACK, 'manifest.json'))
  const timeline = parseTimeline(EXAMPLE_PACK)
  assert.equal(pack.packType, 'audit-evidence-pack')
  assert.equal(pack.schemaVersion, '0.1.0')
  assert.equal(pack.generatedAt, '2026-12-15T10:05:00.000Z')
  assert.equal(pack.organization.name, 'Synthetic Lab Organization (fictional)')
  assert.equal(pack.organization.environment, 'lab')
  assert.deepEqual(pack.events.map((e) => e.eventId), timeline.map((e) => e.eventId), 'event ids and order preserved')
  assert.equal(pack.integrity.signature.alg, 'Ed25519')
  assert.equal(pack.integrity.chain.eventCount, 50)
  assert.equal(pack.retention.class, 'audit-evidence')
  assert.equal(pack.retention.retentionDays, 1095)
  assert.ok(Date.parse(pack.retention.retainUntil) > Date.parse(pack.scope.period.to))

  // Source mapping: session/approval/plugin events go to the right source record types.
  const byId = new Map(pack.events.map((e) => [e.eventId, e]))
  const bashCall = byId.get('ev_sess_sir_2026_12_10_web_0020')
  assert.equal(bashCall.source.system, 'dsh-host')
  assert.equal(bashCall.source.recordType, 'session_event')
  assert.equal(bashCall.source.recordId, 'sess-sir-2026-12-10-web#seq:20')
  assert.equal(bashCall.source.sourceSeq, 20)
  assert.equal(bashCall.source.productVersion, incident.sources.dshVersion)
  assert.equal(bashCall.tool.name, 'bash')
  assert.equal(bashCall.tool.sandboxMode, 'danger-full-access')
  assert.equal(bashCall.tool.approvalPolicy, 'never')
  assert.equal(bashCall.approval.required, false)
  assert.equal(bashCall.approval.decision, 'not-required')
  assert.equal(Object.prototype.hasOwnProperty.call(bashCall.result, 'summary'), false, 'enterprise result schema has no summary field')
  assert.equal(JSON.stringify(bashCall.parameters).includes('sk-DEMO'), false)
  assert.equal(bashCall.parameters.redacted, true)
  assert.match(bashCall.parameters.sha256, /^[0-9a-f]{64}$/)

  const readDecision = byId.get('ev_sess_sir_2026_12_10_web_0012')
  assert.equal(readDecision.source.recordType, 'approval_event')
  assert.equal(readDecision.source.component, 'dsh-user-approval')
  assert.equal(readDecision.source.recordId, 'sess-sir-2026-12-10-web#seq:12')
  assert.equal(readDecision.approval.required, true)
  assert.equal(readDecision.approval.approvalId, 'apr-web-001')
  assert.equal(readDecision.approval.decision, 'rejected')
  assert.equal(readDecision.result.status, 'denied')

  const pending = byId.get('ev_appr_3f7d0d87b1_asked')
  assert.equal(pending.source.recordType, 'approval_event')
  assert.equal(pending.approval.required, true)
  assert.equal(pending.approval.decision, 'pending')
  assert.equal(pending.approval.approvalId, 'apr-ops-remote-001')
  assert.match(pending.source.recordId, /#seq:25|#approval:apr-ops-remote-001/)

  const pluginEvent = byId.get('ev_plugin_273aecb4bc4b')
  assert.equal(pluginEvent.source.recordType, 'export_artifact')
  assert.equal(pluginEvent.source.component, 'dsh-profile-manifest')
  assert.equal(pluginEvent.action.category, 'plugin_distribution')
  assert.equal(pluginEvent.tool, null)

  // Every event carries retention; approvalId present whenever required; tool_execution has tool.
  for (const ev of pack.events) {
    assert.equal(ev.retention.class, 'audit-evidence')
    assert.equal(ev.retention.retainUntil, pack.retention.retainUntil)
    if (ev.approval.required) assert.ok(ev.approval.approvalId, `approvalId missing on ${ev.eventId}`)
    if (ev.action.category === 'tool_execution') assert.ok(ev.tool, `tool missing on ${ev.eventId}`)
  }

  // Control coverage references AUD-01/02/03 controls from the sibling mapping.
  const controls = pack.controlCoverage.map((c) => `${c.framework}:${c.controlId}`).sort()
  assert.deepEqual(controls, [
    'dengbao:8.1.4.3 a)', 'dengbao:8.1.4.3 b)', 'dengbao:8.1.4.3 c)',
    'iso27001:A.5.33', 'iso27001:A.8.15', 'soc2:CC7.2', 'soc2:CC7.3',
  ].sort())
  for (const cov of pack.controlCoverage) assert.equal(cov.eventIds.length, 50)

  // Derived findings stay in the incident pack, not as audit events.
  assert.equal(pack.events.some((e) => e.action.verb === 'finding' || e.eventId.startsWith('F-')), false)
  assert.ok(pack.limitations.some((l) => /DERIVED FINDINGS NOT EXPORTED/i.test(l)))
  assert.ok(pack.limitations.some((l) => /NOT.*certification|not an audit opinion/i.test(l)))

  // Export files and checksums.
  assert.ok(sumsCover(join(out, 'SHA256SUMS'), 'events.jsonl'))
  const sums = readFileSync(join(out, 'SHA256SUMS'), 'utf8').trim().split('\n')
  assert.equal(sums.length, 3)
  const manifestHash = sha256File(join(out, 'manifest.json'))
  assert.ok(sums.some((l) => l === `${manifestHash}  manifest.json`))
  assert.equal(readFileSync(join(out, 'README.txt'), 'utf8').includes('NOT a certification'), true)

  // Built-in verifier.
  const va = runCli(['verify-audit', out, '--json'])
  assert.equal(va.status, 0, va.stdout + va.stderr)
  const vaJson = JSON.parse(va.stdout)
  assert.equal(vaJson.ok, true)
  assert.equal(vaJson.summary.eventCount, 50)
  assert.equal(vaJson.summary.controls, 7)
  assert.equal(vaJson.checks.schema, true)
  assert.equal(vaJson.checks.chain, true)
  assert.equal(vaJson.checks.signature, true)
  assert.equal(vaJson.checks.controlCoverage, true)

  // Sibling enterprise verifier (same author, separate MVP).
  if (existsSync(ENTERPRISE_VERIFIER)) {
    const ent = runEnterpriseVerifier(join(out, 'manifest.json'))
    assert.equal(ent.status, 0, ent.stdout + ent.stderr)
    assert.match(ent.stdout, /PASS schema/)
    assert.match(ent.stdout, /PASS chain/)
    assert.match(ent.stdout, /PASS signature/)
    assert.match(ent.stdout, /PASS semantics/)
    assert.match(ent.stdout, /PASS controlCoverage/)
    assert.match(ent.stdout, /PASS export/)
    assert.match(ent.stdout, /RESULT: VALID/)
  } else {
    t.diagnostic(`enterprise verifier not found at ${ENTERPRISE_VERIFIER}; skipped cross-MVP check`)
  }
})

test('committed example audit export verifies with both verifiers', () => {
  const va = runCli(['verify-audit', EXAMPLE_AUDIT])
  assert.equal(va.status, 0, va.stdout + va.stderr)
  assert.match(va.stdout, /RESULT: VALID/)
  if (existsSync(ENTERPRISE_VERIFIER)) {
    const ent = runEnterpriseVerifier(join(EXAMPLE_AUDIT, 'manifest.json'))
    assert.equal(ent.status, 0, ent.stdout + ent.stderr)
    assert.match(ent.stdout, /RESULT: VALID/)
  }
})

test('export-audit: key pinning, overrides, and refusals', (t) => {
  const base = mkTemp('audit-opts')
  t.after(() => rmTemp(base))
  const keyDir = join(base, 'keys')
  assert.equal(runCli(['keygen', '--out', keyDir, '--key-id', 'audit-key-1']).status, 0)
  const out = join(base, 'pack')
  const res = runCli([
    'export-audit', '--pack', EXAMPLE_PACK, '--out', out,
    '--signing-key', join(keyDir, 'dsh-ir-ed25519.key'), '--key-id', 'audit-key-1',
    '--generated-at', '2026-12-15T10:05:00Z', '--retention-days', '730',
    '--tenant-id', 'tenant-override', '--environment', 'staging', '--contact', 'ir@example.invalid',
    '--organization-name', 'Override Org',
  ])
  assert.equal(res.status, 0, res.stderr + res.stdout)
  const pack = readJson(join(out, 'manifest.json'))
  assert.equal(pack.organization.name, 'Override Org')
  assert.equal(pack.organization.tenantId, 'tenant-override')
  assert.equal(pack.organization.environment, 'staging')
  assert.equal(pack.organization.contact, 'ir@example.invalid')
  assert.equal(pack.retention.retentionDays, 730)
  assert.equal(pack.integrity.signature.keyId, 'audit-key-1')
  const good = runCli(['verify-audit', out, '--pubkey', join(keyDir, 'dsh-ir-ed25519.pub.pem')])
  assert.equal(good.status, 0, good.stdout + good.stderr)

  // out inside source pack refused.
  const inside = join(EXAMPLE_PACK, 'audit-export')
  const bad1 = runCli(['export-audit', '--pack', EXAMPLE_PACK, '--out', inside, '--generated-at', '2026-12-15T10:05:00Z'])
  assert.equal(bad1.status, 2)
  assert.match(bad1.stderr, /OUT_INSIDE_PACK/)
  assert.equal(existsSync(inside), false)

  // tampered source incident pack refused.
  const tampered = join(base, 'tampered')
  copyDir(EXAMPLE_PACK, tampered)
  const tlm = join(tampered, 'timeline.jsonl')
  writeFileSync(tlm, readFileSync(tlm, 'utf8').replace('evil.example', 'nice.example'))
  const bad2 = runCli(['export-audit', '--pack', tampered, '--out', join(base, 'out2'), '--generated-at', '2026-12-15T10:05:00Z'])
  assert.equal(bad2.status, 2)
  assert.match(bad2.stderr, /PACK_INVALID|failed verification/)
  assert.equal(existsSync(join(base, 'out2')), false)

  // non-empty out refused.
  const nonEmpty = join(base, 'nonempty')
  assert.equal(runCli(['verify', EXAMPLE_PACK, '--receipt', join(base, 'r.json')]).status, 0)
  const bad3 = runCli(['export-audit', '--pack', EXAMPLE_PACK, '--out', base, '--generated-at', '2026-12-15T10:05:00Z'])
  assert.equal(bad3.status, 2)
  assert.match(bad3.stderr, /OUTPUT_NOT_EMPTY|OUT_INSIDE/)
})

test('verify-audit detects tampering in export files and signed events', (t) => {
  const base = mkTemp('audit-tamper')
  t.after(() => rmTemp(base))

  // events.jsonl only (manifest/event chain intact -> events.jsonl mismatch).
  let dir = join(base, 'events')
  copyDir(EXAMPLE_AUDIT, dir)
  writeFileSync(join(dir, 'events.jsonl'), readFileSync(join(dir, 'events.jsonl'), 'utf8').replace('"status":"success"', '"status":"failure"'))
  let r = runCli(['verify-audit', dir, '--json'])
  assert.equal(r.status, 1)
  assert.equal(JSON.parse(r.stdout).ok, false)
  assert.ok(JSON.parse(r.stdout).errors.some((e) => /events\.jsonl does not match manifest\.events|export file hash mismatch/.test(e)))

  // manifest event edit -> chain + signature failure.
  dir = join(base, 'manifest')
  copyDir(EXAMPLE_AUDIT, dir)
  const m = readJson(join(dir, 'manifest.json'))
  m.events[0].summary = 'tampered'
  m.events[0].action.verb = 'tampered.verb'
  writeFileSync(join(dir, 'manifest.json'), JSON.stringify(m, null, 2) + '\n')
  r = runCli(['verify-audit', dir, '--json'])
  assert.equal(r.status, 1)
  const errs = JSON.parse(r.stdout).errors.join(' | ')
  assert.match(errs, /chain:|Ed25519 signature verification failed/)
  assert.match(errs, /Ed25519 signature verification failed/)

  // missing SHA256SUMS.
  dir = join(base, 'nosums')
  copyDir(EXAMPLE_AUDIT, dir)
  unlinkSync(join(dir, 'SHA256SUMS'))
  r = runCli(['verify-audit', dir, '--json'])
  assert.equal(r.status, 1)
  assert.ok(JSON.parse(r.stdout).errors.some((e) => /SHA256SUMS missing/.test(e)))
})

test('export-audit from a fresh collect (no raw snapshots) works end-to-end', (t) => {
  const base = mkTemp('audit-e2e')
  t.after(() => rmTemp(base))
  const packDir = join(base, 'incident')
  const collect = runCli(['collect', '--sessions', 'examples/synthetic-incident/sessions', '--out', packDir, '--now', '2026-12-15T10:00:00Z'])
  assert.equal(collect.status, 0, collect.stderr + collect.stdout)
  const auditDir = join(base, 'audit')
  const exp = runCli(['export-audit', '--pack', packDir, '--out', auditDir, '--generated-at', '2026-12-15T10:05:00Z'])
  assert.equal(exp.status, 0, exp.stderr + exp.stdout)
  assert.equal(runCli(['verify-audit', auditDir]).status, 0)
  if (existsSync(ENTERPRISE_VERIFIER)) {
    const ent = runEnterpriseVerifier(join(auditDir, 'manifest.json'))
    assert.equal(ent.status, 0, ent.stdout + ent.stderr)
  }
})
