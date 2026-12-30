import test from 'node:test'
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { checkSchemaHygiene, validateSchema } from '../lib/json-schema-lite.mjs'
import { assertDirUsable, assertInputPolicy, ensureEmptyDir, IrError } from '../lib/fs-util.mjs'
import {
  EXAMPLE_AUDIT, EXAMPLE_PACK, FIXTURE_DIR, ROOT, mkTemp, readJson, rmTemp, runCli,
} from './helpers.mjs'

const read = (rel) => readFileSync(join(ROOT, rel), 'utf8')

test('README states non-certification/non-legal-evidence, no auto delete/ban, market verification, boundaries', () => {
  const md = read('README.md')
  for (const needle of [
    '非认证', '非法证', 'not a certification', 'not legal evidence',
    '不自动删除', '不自动封禁', '不自动隔离', '不碰真实 `~/.dsh`', '不发布/不 push',
    'MARKET-2026-12-15.md', 'PLAYBOOK.md', 'dsh-os-trace', 'dsh-blackbox', 'dsh-agent-forensics',
    '不再宣称「空白」', 'verify-pack.mjs', 'keygen', '--include-raw', 'mktemp',
  ]) {
    assert.ok(md.includes(needle), `README missing: ${needle}`)
  }
  assert.match(md, /RESULT: VALID/)
  assert.match(md, /不是等保|不是认证|不是.*认证/)
})

test('PLAYBOOK covers the seven phases, six Agent risk areas, and the no-delete/no-ban rules', () => {
  const md = read('PLAYBOOK.md')
  for (const needle of [
    '发现与分诊', '隔离与遏制', '采集与保全', '时间线与分析', '影响判定', '恢复', '复盘',
    'Prompt injection', '工具外发', '插件供应链', 'Computer Use', 'IM / 连接器', '远程共享',
    '不自动删除', '不自动封禁', '隔离 ≠ 删除', '先保全', '不删数据', 'legal hold', '桌面演练',
    '非认证', '不是法律意见', '证据缺口', '不自动处置',
  ]) {
    assert.ok(md.includes(needle), `PLAYBOOK missing: ${needle}`)
  }
  // Explicit prohibition block must exist for destructive cleanup.
  assert.match(md, /严禁[\s\S]{0,600}删除/)
  // No automatic destructive commands in the playbook.
  assert.doesNotMatch(md, /自动执行.*(删除|封禁|隔离)/)
})

test('MARKET records the actual 2026-12-15 scan and the strategy change (no longer blank)', () => {
  const md = read('MARKET-2026-12-15.md')
  for (const needle of [
    '2026-12-15', '不再是空白', '早期/碎片化', '956★', 'dsh-redteam-model', 'dsh-os-trace',
    'dsh-blackbox', 'dsh-agent-forensics', 'dsh-incident-timeline', 'dsh-incident-package',
    'dsh-ee-audit-evidence', '不宣称空白', '未搜到', '不等于', '策略调整',
  ]) {
    assert.ok(md.includes(needle), `MARKET missing: ${needle}`)
  }
  assert.match(md, /GitHub Search API|GitHub 查询/)
  assert.match(md, /npm/)
})

test('mapping doc documents field/source/control mapping and exclusions', () => {
  const md = read('schema/mapping-to-audit-evidence.md')
  for (const needle of [
    'eventId', 'principal', 'parameters.redacted', 'source.recordType', 'export_artifact',
    'approval_event', 'controlCoverage', 'AUD-01', 'AUD-02', 'AUD-03', '8.1.4.3 a)', 'A.8.15', 'CC7.2',
    '不导出', 'verify-pack.mjs', 'audit-evidence-pack.v0.1.0.schema.json', '差异',
  ]) {
    assert.ok(md.includes(needle), `mapping missing: ${needle}`)
  }
})

test('all schema files are valid JSON, hygienic, and validate the committed examples', () => {
  const schemaDir = join(ROOT, 'schema')
  const files = readdirSync(schemaDir).filter((f) => f.endsWith('.json')).sort()
  assert.ok(files.length >= 6)
  const schemas = {}
  for (const f of files) {
    const doc = JSON.parse(readFileSync(join(schemaDir, f), 'utf8'))
    assert.equal(typeof doc.$schema, 'string')
    const hygiene = checkSchemaHygiene(doc)
    assert.deepEqual(hygiene.problems, [], `${f}: ${hygiene.problems.join('; ')}`)
    schemas[f] = doc
  }
  const manifest = readJson(join(EXAMPLE_PACK, 'manifest.json'))
  assert.deepEqual(validateSchema(schemas['incident-pack.schema.json'], manifest), [])
  const timeline = readFileSync(join(EXAMPLE_PACK, 'timeline.jsonl'), 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l))
  for (const [i, ev] of timeline.entries()) {
    assert.deepEqual(validateSchema(schemas['timeline-event.schema.json'], ev), [], `timeline[${i}]`)
  }
  const ei = readJson(join(EXAMPLE_PACK, 'evidence-index.json'))
  assert.deepEqual(validateSchema(schemas['evidence-index.schema.json'], ei), [])
  const meta = readJson(join(FIXTURE_DIR, 'metadata.json'))
  assert.deepEqual(validateSchema(schemas['metadata.schema.json'], meta), [])
  const approvalLines = readFileSync(join(FIXTURE_DIR, 'approval-log.jsonl'), 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l))
  for (const [i, line] of approvalLines.entries()) {
    assert.deepEqual(validateSchema(schemas['approval-log.schema.json'], line), [], `approval[${i}]`)
  }
  const audit = readJson(join(EXAMPLE_AUDIT, 'manifest.json'))
  assert.deepEqual(validateSchema(schemas['audit-evidence-pack.v0.1.0.schema.json'], audit), [])
  // Negative: mutating a required field must fail schema validation.
  const bad = structuredClone(manifest)
  delete bad.incident
  assert.ok(validateSchema(schemas['incident-pack.schema.json'], bad).length > 0)
  const badTimeline = structuredClone(timeline[0])
  badTimeline.action.category = 'not-a-category'
  assert.ok(validateSchema(schemas['timeline-event.schema.json'], badTimeline).length > 0)
})

test('audit-evidence schema copy stays in sync with sibling enterprise MVP when present', () => {
  const sibling = join(ROOT, '..', 'enterprise', 'schema', 'audit-evidence-pack.schema.json')
  if (!existsSync(sibling)) return
  assert.equal(
    readFileSync(join(ROOT, 'schema', 'audit-evidence-pack.v0.1.0.schema.json'), 'utf8'),
    readFileSync(sibling, 'utf8'),
    'schema/audit-evidence-pack.v0.1.0.schema.json drifted from sibling enterprise copy; sync them',
  )
})

test('collector has no implicit home/default scan and enforces input/output policies', () => {
  const collectSrc = read('lib/collect.mjs')
  const binSrc = read('bin/dsh-ir.mjs')
  assert.doesNotMatch(collectSrc, /homedir\(|os\.homedir|process\.env\.HOME|USERPROFILE/, 'collect must not derive inputs from HOME')
  assert.doesNotMatch(collectSrc, /\.dsh\/sessions|\.dsh['"`]/, 'collect must not reference ~/.dsh as a default path')
  assert.match(collectSrc, /assertInputPolicy/)
  assert.match(binSrc, /allow-home-input/)
  assert.match(binSrc, /never scans ~\/\.dsh|never scans/)

  // Unit-level guard with a fake home (does not touch the real user home).
  const fakeHome = mkTemp('fakehome')
  const testDir = mkTemp('policy')
  try {
    const inside = join(fakeHome, 'secret-sample.jsonl')
    writeFileSync(inside, '{"type":"session"}\n')
    assert.throws(() => assertInputPolicy([inside], { homedir: fakeHome }), (err) => err instanceof IrError && err.code === 'HOME_INPUT_BLOCKED')
    const allowed = assertInputPolicy([inside], { homedir: fakeHome, allowHomeInput: true })
    assert.equal(allowed.resolved.length, 1)
    assert.ok(allowed.warnings.some((w) => /home directory/.test(w)))
    assert.throws(() => assertInputPolicy(['~/.dsh/sessions'], { homedir: fakeHome }), /refusing '~' path/)
    const outside = join(testDir, 'sample.jsonl')
    writeFileSync(outside, '{}\n')
    assert.equal(assertInputPolicy([outside], { homedir: fakeHome }).resolved.length, 1)
    // Output dir policy helpers.
    assert.equal(assertDirUsable(join(testDir, 'fresh-out')), join(testDir, 'fresh-out'))
    mkdirSync(join(testDir, 'nonempty'))
    writeFileSync(join(testDir, 'nonempty', 'x'), 'x')
    assert.throws(() => assertDirUsable(join(testDir, 'nonempty')), /not empty/)
    assert.throws(() => ensureEmptyDir(join(testDir, 'nonempty')), (err) => err instanceof IrError && err.code === 'OUTPUT_NOT_EMPTY')
    const empty = ensureEmptyDir(join(testDir, 'empty'))
    assert.equal(existsSync(empty), true)
  } finally {
    rmTemp(fakeHome)
    rmTemp(testDir)
  }
})

test('synthetic inputs use only reserved example domains and placeholder secrets', () => {
  const files = []
  const walk = (dir) => {
    for (const ent of readdirSync(dir, { withFileTypes: true })) {
      const p = join(dir, ent.name)
      if (ent.isDirectory()) walk(p)
      else files.push(p)
    }
  }
  walk(FIXTURE_DIR)
  const text = files.map((f) => readFileSync(f, 'utf8')).join('\n')
  const hosts = [...text.matchAll(/https?:\/\/([A-Za-z0-9.-]+)/g)].map((m) => m[1].toLowerCase())
  assert.ok(hosts.length > 0)
  for (const h of hosts) {
    assert.ok(/\.(example|invalid|internal)$/.test(h), `non-reserved domain in synthetic fixture: ${h}`)
  }
  const secrets = [...text.matchAll(/\bsk-[A-Za-z0-9_-]{12,}\b/g)].map((m) => m[0])
  assert.ok(secrets.length > 0)
  for (const s of secrets) assert.match(s, /^sk-DEMO-/, 'synthetic inputs may only contain the placeholder sk-DEMO key')
  // Real-personal-looking emails should also be reserved/example.  Allowed: analyst01 style local parts at example domains.
  const emails = [...new Set(text.match(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g) ?? [])]
  for (const e of emails) assert.match(e, /@(example\.invalid|example\.com|external\.example)$/i, `non-reserved email in synthetic fixture: ${e}`)
})

test('package metadata, CLI help/version/exit codes, and example verification', () => {
  const pkg = readJson(join(ROOT, 'package.json'))
  assert.equal(pkg.name, 'dsh-ir')
  assert.equal(pkg.type, 'module')
  assert.equal(pkg.license, 'Apache-2.0')
  assert.ok(pkg.engines.node.includes('24.22.3'))
  assert.deepEqual(pkg.dependencies ?? {}, {})
  assert.equal(pkg.bin['dsh-ir'], 'bin/dsh-ir.mjs')
  assert.match(pkg.scripts.test, /node --test/)
  assert.match(pkg.scripts['build:example'], /tools\/build-example\.mjs/)

  const help = runCli(['--help'])
  assert.equal(help.status, 0)
  for (const cmd of ['collect', 'verify', 'timeline', 'export-audit', 'verify-audit', 'keygen']) assert.ok(help.stdout.includes(cmd), `help missing ${cmd}`)
  assert.match(help.stdout, /NOT a certification/i)
  assert.match(help.stdout, /never scans/)
  const version = runCli(['--version'])
  assert.equal(version.status, 0)
  assert.equal(version.stdout.trim(), 'dsh-ir 0.2.2')
  const unknown = runCli(['frobnicate'])
  assert.equal(unknown.status, 2)
  assert.match(unknown.stderr, /BAD_ARGS|unknown command/)
  const missing = runCli(['verify', join(ROOT, 'examples', 'does-not-exist')])
  assert.equal(missing.status, 1)
  assert.match(missing.stdout + missing.stderr, /not found|INVALID/)
  const noArgs = runCli([])
  assert.equal(noArgs.status, 0)
  assert.match(noArgs.stdout, /USAGE/)
  // Example pack + audit export commands.
  assert.equal(runCli(['verify', EXAMPLE_PACK]).status, 0)
  assert.equal(runCli(['verify-audit', EXAMPLE_AUDIT]).status, 0)
  // Verification evidence doc exists and mentions the cross-MVP check.
  const verDoc = read('docs/VERIFICATION-2026-12-15.md')
  assert.match(verDoc, /RESULT: VALID/)
  assert.match(verDoc, /verify-pack\.mjs/)
  assert.match(verDoc, /npm test|node --test/)
})

test('example pack is self-contained: raw snapshots count matches evidence index and non-certification caveats are present', () => {
  const manifest = readJson(join(EXAMPLE_PACK, 'manifest.json'))
  const ei = readJson(join(EXAMPLE_PACK, 'evidence-index.json'))
  const rawFiles = manifest.files.filter((f) => f.role === 'raw_evidence')
  assert.equal(rawFiles.length, 12)
  assert.equal(ei.inputs.length, 12)
  assert.ok(ei.inputs.every((i) => i.snapshot && existsSync(join(EXAMPLE_PACK, ...i.snapshot.split('/')))))
  const readme = readFileSync(join(EXAMPLE_PACK, 'README.txt'), 'utf8')
  assert.match(readme, /NOT a certification/)
  assert.match(readme, /NOT proof that source records were authentic/)
  assert.match(readme, /KeyId|keyId/i)
  assert.equal(manifest.redaction.rawEvidenceIncluded, true)
  assert.ok(manifest.limitations.some((l) => /RAW SNAPSHOTS INCLUDED/.test(l)))
  assert.ok(manifest.incident.findings.length === 11)
  for (const f of manifest.incident.findings) {
    assert.ok(f.eventIds.length > 0, `finding ${f.findingId} has no events`)
    for (const id of f.eventIds) assert.ok(manifest.timeline.eventCount > 0)
  }
})
