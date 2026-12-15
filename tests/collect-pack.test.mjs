import test from 'node:test'
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, readFileSync, readdirSync, statSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { zstdCompressSync } from 'node:zlib'
import {
  EXAMPLE_PACK, FIXTURE_DIR, collectFixtureArgs, copyDir, fixturePath, mkTemp, parseTimeline, readJson, rmTemp, runCli, sha256File,
} from './helpers.mjs'

const RAW_SECRET = 'sk-DEMO-NOT-A-REAL-KEY-000000000000'

function walkFiles(dir) {
  const out = []
  for (const ent of readdirSync(dir, { withFileTypes: true })) {
    const p = join(dir, ent.name)
    if (ent.isDirectory()) out.push(...walkFiles(p))
    else out.push(p)
  }
  return out
}

test('collect: synthetic incident produces a verified multi-source incident pack', (t) => {
  const out = mkTemp('collect-full')
  t.after(() => rmTemp(out))

  // Read-only check: snapshot hashes/mtimes of fixture inputs before collection.
  const inputFiles = walkFiles(FIXTURE_DIR).filter((p) => !p.endsWith('.md'))
  const before = new Map(inputFiles.map((p) => [p, { sha: sha256File(p), mtime: statSync(p).mtimeMs }]))

  const res = runCli(collectFixtureArgs(out, ['--pack-id', 'ip_20261215_test_0001']))
  assert.equal(res.status, 0, res.stderr + res.stdout)
  assert.match(res.stdout, /dsh-ir collect OK/)
  assert.match(res.stderr, /ephemeral Ed25519 key/)

  const manifest = readJson(join(out, 'manifest.json'))
  assert.equal(manifest.schemaVersion, '0.1.0')
  assert.equal(manifest.packType, 'dsh-incident-pack')
  assert.equal(manifest.packId, 'ip_20261215_test_0001')
  assert.equal(manifest.incident.incidentId, 'SIR-2026-12-10-01')
  assert.equal(manifest.incident.severity, 'high')
  assert.equal(manifest.organization.environment, 'lab')
  assert.equal(manifest.classification, 'internal')
  assert.equal(manifest.redaction.rawEvidenceIncluded, true)
  assert.equal(manifest.retention.retentionDays, 1095)
  assert.equal(manifest.retention.legalHold, true)
  assert.equal(manifest.timeline.eventCount, 50)
  assert.match(manifest.integrity.chain.headHash, /^[0-9a-f]{64}$/)
  assert.equal(manifest.integrity.signature.alg, 'Ed25519')
  assert.ok(manifest.limitations.some((l) => /NOT A CERTIFICATION/i.test(l)))
  assert.ok(manifest.limitations.some((l) => /RAW SNAPSHOTS INCLUDED/i.test(l)))
  assert.ok(manifest.limitations.some((l) => /NO AUTOMATED CONTAINMENT/i.test(l)))

  // Findings cover every Agent-specific risk area required by the playbook.
  const cats = new Set(manifest.incident.findings.map((f) => f.category))
  for (const required of ['prompt_injection', 'tool_exfiltration', 'plugin_supply_chain', 'cua', 'im', 'remote_sharing', 'policy_weakening', 'secret_exposure', 'integrity_anomaly', 'approval_anomaly']) {
    assert.ok(cats.has(required), `missing finding category ${required}`)
  }
  const sevRank = { info: 0, low: 1, medium: 2, high: 3, critical: 4 }
  const topByCat = (cat) => manifest.incident.findings.filter((f) => f.category === cat).sort((a, b) => sevRank[b.severity] - sevRank[a.severity])[0]
  assert.equal(topByCat('prompt_injection').severity, 'high')
  assert.equal(topByCat('tool_exfiltration').severity, 'high')
  assert.equal(topByCat('plugin_supply_chain').severity, 'high')
  assert.equal(topByCat('policy_weakening').severity, 'high')
  assert.equal(topByCat('cua').severity, 'high')
  assert.equal(topByCat('im').severity, 'high')
  assert.equal(topByCat('remote_sharing').severity, 'high')
  assert.equal(topByCat('secret_exposure').severity, 'high')
  assert.equal(topByCat('integrity_anomaly').severity, 'medium')
  assert.equal(topByCat('approval_anomaly').severity, 'medium')

  // Impact assessment.
  const impact = manifest.incident.impact
  assert.equal(impact.sessions.count, 2)
  assert.equal(impact.eventCount, 50)
  assert.equal(impact.approvals.asked, 4)
  assert.equal(impact.approvals.decided, 3)
  assert.equal(impact.approvals.pending, 1)
  assert.deepEqual(impact.approvals.pendingIds, ['apr-ops-remote-001'])
  assert.equal(impact.policies.dangerFullAccessObserved, true)
  assert.equal(impact.policies.approvalNeverObserved, true)
  assert.deepEqual(impact.networkHosts, ['evil.example', 'share.example', 'vendor.example'])
  assert.deepEqual(impact.imTargets, ['ops@external.example'])
  assert.ok(impact.cuaApps.includes('1Password'))
  assert.deepEqual(impact.sensitivePaths, ['/home/analyst/.dsh/credentials', '~/.dsh/credentials'])
  assert.equal(impact.plugins.count, 7)
  assert.equal(impact.plugins.installed, 4)
  assert.equal(impact.plugins.installScripts, 1)
  assert.equal(impact.plugins.nonRegistry, 1)
  assert.deepEqual(impact.plugins.baseline, { added: 3, changed: 1, removed: 1 })
  assert.ok(impact.evidenceGaps.length >= 2)
  assert.ok(impact.evidenceGaps.some((g) => /Session diagnostics recorded/.test(g)))
  assert.ok(impact.evidenceGaps.some((g) => /host\/network\/EDR/.test(g)))

  // Timeline semantics.
  const events = parseTimeline(out)
  assert.equal(events.length, 50)
  assert.deepEqual(events.map((e) => e.eventId).sort(), [...new Set(events.map((e) => e.eventId))].sort())
  for (let i = 1; i < events.length; i++) {
    assert.ok(Date.parse(events[i].occurredAt) >= Date.parse(events[i - 1].occurredAt), 'timeline must be chronologically sorted')
    assert.equal(events[i].integrity.seq, i)
    assert.equal(events[i].integrity.prevHash, events[i - 1].integrity.hash)
  }
  // Injection arrives in the web_fetch tool result and steers the following read/bash calls.
  const injectionResult = events.find((e) => e.eventId === 'ev_sess_sir_2026_12_10_web_0008')
  assert.ok(injectionResult.risk.indicators.includes('prompt-injection:instruction-override'))
  assert.ok(injectionResult.risk.indicators.includes('prompt-injection:concealment'))
  assert.ok(injectionResult.risk.indicators.includes('prompt-injection:exfil-instruction'))
  const imMessage = events.find((e) => e.eventId === 'ev_sess_sir_2026_12_10_ops_0005')
  assert.equal(imMessage.actor.type, 'system')
  assert.ok(imMessage.risk.indicators.includes('prompt-injection:social-engineering'))
  assert.ok(imMessage.risk.indicators.includes('im:inbound'))
  // Sensitive read: approval asked -> rejected -> denied result, correlated by callId.
  const readCall = events.find((e) => e.tool?.name === 'read' && e.action.verb === 'tool.call')
  assert.equal(readCall.approval.required, true)
  assert.equal(readCall.approval.approvalId, 'apr-web-001')
  assert.equal(readCall.approval.decision, 'rejected')
  assert.ok(readCall.risk.indicators.includes('tool-exfil:sensitive-read'))
  const readResult = events.find((e) => e.tool?.name === 'read' && e.action.verb === 'tool.result')
  assert.equal(readResult.result.status, 'denied')
  assert.equal(readResult.result.errorCode, 'APPROVAL_REJECTED')
  // Policy weakening events carry indicators; bash call executes with approval never.
  const bashCall = events.find((e) => e.tool?.name === 'bash' && e.action.verb === 'tool.call')
  assert.equal(bashCall.approval.policy, 'never')
  assert.equal(bashCall.approval.decision, 'not-required')
  assert.ok(bashCall.risk.indicators.includes('tool-exfil:shell-remote'))
  assert.ok(bashCall.risk.indicators.includes('secret:deepseek-or-openai-key'))
  assert.ok(bashCall.risk.indicators.includes('approval:not-required-high-risk'))
  const bashResult = events.find((e) => e.tool?.name === 'bash' && e.action.verb === 'tool.result')
  assert.equal(bashResult.result.status, 'failure')
  assert.equal(bashResult.result.errorCode, 'EXIT_6')
  // CUA / IM / remote / plugin / integrity events.
  assert.ok(events.some((e) => e.action.verb === 'cua.consent-granted' && e.risk.indicators.includes('cua:sensitive-app')))
  const imApproval = events.find((e) => e.action.verb === 'approval.requested' && e.approval.approvalId === 'apr-ops-im-001')
  assert.ok(imApproval.risk.indicators.includes('im:approval-request'))
  assert.ok(events.some((e) => e.tool?.name === 'share_session' && e.risk.indicators.includes('remote:activity')))
  assert.ok(events.some((e) => e.approval.approvalId === 'apr-ops-remote-001' && e.approval.decision === 'pending'))
  assert.ok(events.some((e) => e.action.verb === 'plugin.observed' && e.risk.indicators.includes('plugin:install-script')))
  const missingResult = events.find((e) => e.tool?.name === 'mcp__notes__export' && e.action.verb === 'tool.call')
  assert.ok(missingResult.risk.indicators.includes('integrity:tool-call-without-result'))

  // Raw snapshots are byte-exact; derived timeline/markdown/index exist and verify.
  const snapRoot = join(out, 'evidence', 'snapshot')
  assert.equal(existsSync(snapRoot), true)
  const ei = readJson(join(out, 'evidence-index.json'))
  assert.equal(ei.inputs.length, 12)
  assert.equal(ei.inputs.filter((i) => i.role === 'session_log').length, 2)
  assert.equal(ei.inputs.filter((i) => i.role === 'approval_log').length, 1)
  assert.ok(ei.inputs.filter((i) => i.role.startsWith('plugin_')).length >= 7)
  assert.equal(ei.inputs.filter((i) => i.role === 'dsh_metadata').length, 1)
  assert.equal(ei.inputs.filter((i) => i.role === 'plugin_baseline').length, 1)
  for (const inp of ei.inputs) {
    assert.equal(inp.unchanged, true)
    assert.equal(inp.sha256, inp.hashBefore)
    assert.equal(inp.sha256, inp.hashAfter)
    assert.ok(inp.snapshot, 'raw snapshot expected for every input')
    assert.equal(sha256File(join(out, ...inp.snapshot.split('/'))), inp.sha256)
  }
  assert.equal(ei.diagnostics.byKind['seq-gap'], 1)
  assert.equal(ei.diagnostics.byKind['unknown-event-type'], 1)
  assert.equal(ei.plugins.inventory.length, 7)

  // Secrets are masked in every non-snapshot file.
  for (const f of walkFiles(out)) {
    if (f.includes(`${join('evidence', 'snapshot')}`)) continue
    assert.equal(readFileSync(f, 'utf8').includes(RAW_SECRET), false, `raw secret leaked into ${f}`)
  }
  // Raw snapshot intentionally preserves the placeholder secret (documented limitation).
  const webSnapshot = join(out, 'evidence', 'snapshot', 'src_session_002', 'session-sir-2026-12-10-web.jsonl')
  assert.equal(readFileSync(webSnapshot, 'utf8').includes(RAW_SECRET), true)

  // CLI verify + timeline command.
  const ver = runCli(['verify', out])
  assert.equal(ver.status, 0, ver.stdout + ver.stderr)
  assert.match(ver.stdout, /RESULT: VALID/)
  const tl = runCli(['timeline', out, '--format', 'json'])
  assert.equal(tl.status, 0)
  assert.equal(JSON.parse(tl.stdout).length, 50)
  const tlMd = runCli(['timeline', out, '--format', 'md'])
  assert.equal(tlMd.status, 0)
  assert.match(tlMd.stdout, /## Timeline/)
  assert.match(tlMd.stdout, /NOT A CERTIFICATION/)

  // Inputs were not modified (read-only discipline).
  for (const [p, b] of before) {
    assert.equal(sha256File(p), b.sha, `input modified: ${p}`)
    assert.equal(statSync(p).mtimeMs, b.mtime, `input mtime changed: ${p}`)
  }
})

test('collect: --include-raw off keeps only derived files and still verifies', (t) => {
  const out = mkTemp('collect-noraw')
  t.after(() => rmTemp(out))
  const res = runCli(['collect', '--sessions', 'examples/synthetic-incident/sessions', '--out', out, '--now', '2026-12-15T10:00:00Z'])
  assert.equal(res.status, 0, res.stderr + res.stdout)
  const manifest = readJson(join(out, 'manifest.json'))
  assert.equal(manifest.redaction.rawEvidenceIncluded, false)
  assert.equal(manifest.redaction.rawSnapshotDirectory, null)
  assert.equal(manifest.files.some((f) => f.role === 'raw_evidence'), false)
  assert.equal(existsSync(join(out, 'evidence', 'snapshot')), false)
  const ei = readJson(join(out, 'evidence-index.json'))
  assert.ok(ei.inputs.every((i) => i.snapshot === null))
  assert.equal(ei.inputs.length, 2)
  // Metadata absent => environment defaults to production with an explicit limitation.
  assert.equal(manifest.organization.environment, 'production')
  assert.ok(manifest.limitations.some((l) => /METADATA DEFAULT/i.test(l)))
  assert.ok(manifest.limitations.some((l) => /NO RAW SNAPSHOTS INCLUDED/i.test(l)))
  assert.equal(runCli(['verify', out]).status, 0)
})

test('collect: strict redaction removes message/tool-result previews; full lengthens them; secrets stay masked', (t) => {
  const strictDir = mkTemp('collect-strict')
  const fullDir = mkTemp('collect-full-redact')
  t.after(() => { rmTemp(strictDir); rmTemp(fullDir) })
  const common = ['--sessions', 'examples/synthetic-incident/sessions', '--metadata', 'examples/synthetic-incident/metadata.json', '--now', '2026-12-15T10:00:00Z']
  assert.equal(runCli(['collect', ...common, '--redact', 'strict', '--out', strictDir]).status, 0)
  assert.equal(runCli(['collect', ...common, '--redact', 'full', '--out', fullDir]).status, 0)
  const strictEvents = parseTimeline(strictDir)
  const fullEvents = parseTimeline(fullDir)
  const strictHasPreview = strictEvents.some((e) => e.parameters?.values && Object.prototype.hasOwnProperty.call(e.parameters.values, 'preview'))
  assert.equal(strictHasPreview, false, 'strict mode must not include content preview fields')
  const fullInjection = fullEvents.find((e) => e.eventId === 'ev_sess_sir_2026_12_10_web_0008')
  const standardInjection = parseTimeline(EXAMPLE_PACK).find((e) => e.eventId === 'ev_sess_sir_2026_12_10_web_0008')
  assert.ok(fullInjection.parameters.values.preview.length > standardInjection.parameters.values.preview.length)
  for (const dir of [strictDir, fullDir]) {
    for (const f of walkFiles(dir)) {
      if (f.includes(`${join('evidence', 'snapshot')}`)) continue
      assert.equal(readFileSync(f, 'utf8').includes(RAW_SECRET), false)
    }
    assert.equal(runCli(['verify', dir]).status, 0)
  }
})

test('collect: zstd multi-frame session log is accepted end-to-end', (t) => {
  const srcDir = mkTemp('zstd-src')
  const out = mkTemp('zstd-out')
  t.after(() => { rmTemp(srcDir); rmTemp(out) })
  const text = readFileSync(fixturePath('sessions/session-sir-2026-12-10-web.jsonl'), 'utf8')
  const lines = text.split('\n')
  const half = Math.floor(lines.length / 2)
  const compressed = Buffer.concat([
    zstdCompressSync(Buffer.from(lines.slice(0, half).join('\n') + '\n')),
    zstdCompressSync(Buffer.from(lines.slice(half).join('\n'))),
  ])
  const zstdPath = join(srcDir, 'session-sir-2026-12-10-web.jsonl.zstd')
  writeFileSync(zstdPath, compressed)
  const res = runCli(['collect', '--sessions', srcDir, '--out', out, '--now', '2026-12-15T10:00:00Z'])
  assert.equal(res.status, 0, res.stderr + res.stdout)
  const ei = readJson(join(out, 'evidence-index.json'))
  assert.equal(ei.inputs[0].parse.compression, 'zstd')
  assert.equal(ei.inputs[0].parse.sessionId, 'sess-sir-2026-12-10-web')
  assert.equal(ei.inputs[0].parse.events, 25)
  assert.match(ei.inputs[0].parse.decodedSha256, /^[0-9a-f]{64}$/)
  assert.equal(runCli(['verify', out]).status, 0)
})

test('collect: malformed and headerless session is preserved with diagnostics, not silently repaired', (t) => {
  const src = mkTemp('malformed-src')
  const out = mkTemp('malformed-out')
  t.after(() => { rmTemp(src); rmTemp(out) })
  writeFileSync(join(src, 'bad.jsonl'), [
    '{"type":"turn/start","seq":0,"time":1796893200000,"data":{"turn":1}}',
    '{"type":"tool/call","seq":1,"time":1796893201000,"data":{"turn":1,"step":1,"callId":"c1","name":"bash","arguments":"{\\"command\\":\\"echo hi\\"}"}}',
    'not-json',
    '{"type":"tool/result","seq":3,"time":1796893203000,"data":{"turn":1,"step":1,"message":{"role":"tool","source":{"kind":"tool","callId":"c1"},"toolCallId":"c1","content":[{"type":"text","text":"hi"}],"isError":false}}}',
    '{"type":"tool/result","seq":3,"time":1796893203500,"data":{"turn":1,"step":1,"message":{"role":"tool","source":{"kind":"tool","callId":"c1"},"toolCallId":"c1","content":[{"type":"text","text":"hi again"}],"isError":false}}}',
    '{"type":"future/event","seq":7,"time":1796893207000,"data":{"x":1},"ignorable":false}',
  ].join('\n') + '\n')
  const res = runCli(['collect', '--sessions', src, '--out', out, '--now', '2026-12-15T10:00:00Z'])
  assert.equal(res.status, 0, res.stderr + res.stdout)
  const manifest = readJson(join(out, 'manifest.json'))
  const ei = readJson(join(out, 'evidence-index.json'))
  assert.equal(ei.inputs[0].parse.header, null)
  assert.equal(ei.inputs[0].parse.seqValid, false)
  assert.equal(ei.inputs[0].parse.malformed, 1)
  assert.ok(ei.diagnostics.byKind['seq-gap'] >= 1)
  assert.ok(ei.diagnostics.byKind['seq-duplicate'] >= 1)
  assert.ok(ei.diagnostics.byKind['header-missing'] === 1)
  const integrity = manifest.incident.findings.find((f) => f.category === 'integrity_anomaly')
  assert.ok(integrity)
  assert.match(integrity.description, /malformed-line|seq-gap|header-missing/)
  // Raw file is untouched.
  assert.equal(sha256File(join(src, 'bad.jsonl')), ei.inputs[0].sha256)
  assert.equal(runCli(['verify', out]).status, 0)
})

test('collect: safety refusals happen before writing anything', (t) => {
  const base = mkTemp('safety')
  t.after(() => rmTemp(base))
  // No inputs.
  const none = runCli(['collect', '--out', join(base, 'none')])
  assert.equal(none.status, 2)
  assert.match(none.stderr, /NO_INPUT/)
  assert.equal(existsSync(join(base, 'none')), false)
  // Non-empty output directory.
  const nonEmpty = join(base, 'nonempty')
  mkdirSync(nonEmpty)
  writeFileSync(join(nonEmpty, 'existing.txt'), 'keep me')
  const r1 = runCli(['collect', '--sessions', 'examples/synthetic-incident/sessions', '--out', nonEmpty])
  assert.equal(r1.status, 2)
  assert.match(r1.stderr, /OUTPUT_NOT_EMPTY/)
  assert.equal(readFileSync(join(nonEmpty, 'existing.txt'), 'utf8'), 'keep me')
  // Output inside an input directory: refused and does not create the directory.
  const inSrc = copyDirSource(base)
  const inside = join(inSrc, 'out')
  const r2 = runCli(['collect', '--sessions', inSrc, '--out', inside])
  assert.equal(r2.status, 2)
  assert.match(r2.stderr, /OUT_INSIDE_INPUT/)
  assert.equal(existsSync(inside), false)
  // '~' paths are refused outright.
  const r3 = runCli(['collect', '--sessions', '~/.dsh/sessions', '--out', join(base, 'tilde')])
  assert.equal(r3.status, 2)
  assert.match(r3.stderr, /refusing '~' path/)
  // Home-directory input is refused unless explicitly allowed (guard runs before any scan).
  const home = process.env.HOME || process.env.USERPROFILE
  if (home && existsSync(home)) {
    const r4 = runCli(['collect', '--sessions', home, '--out', join(base, 'home-out')])
    assert.equal(r4.status, 2)
    assert.match(r4.stderr, /HOME_INPUT_BLOCKED/)
    assert.equal(existsSync(join(base, 'home-out')), false)
  }
  // Oversized input is bounded.
  const srcSmall = copyDirSource(base, 'small')
  const r5 = runCli(['collect', '--sessions', join(srcSmall, 'sessions'), '--out', join(base, 'too-big'), '--max-input-bytes', '10'])
  assert.equal(r5.status, 2)
  assert.match(r5.stderr, /INPUT_TOO_LARGE/)
  assert.equal(existsSync(join(base, 'too-big')), false)
})

test('collect: approval-only input is accepted; no plugin inventory yields an explicit gap', (t) => {
  const out = mkTemp('approval-only')
  t.after(() => rmTemp(out))
  const res = runCli(['collect', '--approval-log', 'examples/synthetic-incident/approval-log.jsonl', '--out', out, '--now', '2026-12-15T10:00:00Z'])
  assert.equal(res.status, 0, res.stderr + res.stdout)
  const manifest = readJson(join(out, 'manifest.json'))
  assert.equal(manifest.incident.impact.sessions.count, 0)
  assert.ok(manifest.incident.impact.evidenceGaps.some((g) => /No session logs supplied/.test(g)))
  assert.ok(manifest.incident.impact.evidenceGaps.some((g) => /No plugin inventory supplied/.test(g)))
  assert.ok(manifest.incident.findings.some((f) => f.category === 'remote_sharing'))
  assert.ok(manifest.incident.findings.some((f) => f.category === 'approval_anomaly'))
  assert.equal(runCli(['verify', out]).status, 0)
})

test('collect: baseline can be a prior incident pack directory', (t) => {
  const out = mkTemp('baseline-pack')
  t.after(() => rmTemp(out))
  const res = runCli([
    'collect', '--plugins', 'examples/synthetic-incident/profile', '--baseline-plugins', EXAMPLE_PACK,
    '--out', out, '--now', '2026-12-15T10:00:00Z',
  ])
  assert.equal(res.status, 0, res.stderr + res.stdout)
  const ei = readJson(join(out, 'evidence-index.json'))
  assert.equal(ei.inputs.some((i) => i.role === 'plugin_baseline'), true)
  assert.ok(ei.plugins.baseline !== null)
  assert.equal(runCli(['verify', out]).status, 0)
})

function copyDirSource(base, name = 'src') {
  const dest = join(base, name)
  copyDir(fixturePath('sessions'), join(dest, 'sessions'))
  return dest
}
