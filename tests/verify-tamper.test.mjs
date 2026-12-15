import test from 'node:test'
import assert from 'node:assert/strict'
import { existsSync, readFileSync, statSync, unlinkSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import {
  EXAMPLE_PACK, collectFixtureArgs, copyDir, mkTemp, readJson, rmTemp, runCli, sha256File,
} from './helpers.mjs'

function tamperedCopy(t, label = 'tamper') {
  const dir = mkTemp(`tamper-${label}`)
  t.after(() => rmTemp(dir))
  const pack = join(dir, 'pack')
  copyDir(EXAMPLE_PACK, pack)
  return pack
}

function verifyJson(pack) {
  const res = runCli(['verify', pack, '--json'])
  let json = null
  try {
    json = JSON.parse(res.stdout)
  } catch {
    // leave null
  }
  return { res, json }
}

test('example pack verifies valid and every tamper class is detected', (t) => {
  const base = verifyJson(EXAMPLE_PACK)
  assert.equal(base.res.status, 0, base.res.stderr)
  assert.equal(base.json.ok, true)
  assert.equal(base.json.summary.packId, 'ip_20261215_sir_lab_001')
  assert.equal(base.json.summary.eventCount, 50)
  assert.equal(base.json.summary.rawIncluded, true)
  assert.ok(base.json.warnings.some((w) => /embedded public key/.test(w)))

  // 1) Timeline content edit -> file hash + chain failure.
  let pack = tamperedCopy(t, 'timeline')
  const tlPath = join(pack, 'timeline.jsonl')
  writeFileSync(tlPath, readFileSync(tlPath, 'utf8').replace('read outside workspace', 'READ outside workspace'))
  let v = verifyJson(pack)
  assert.equal(v.res.status, 1)
  assert.equal(v.json.ok, false)
  assert.ok(v.json.errors.some((e) => /hash mismatch for timeline\.jsonl/.test(e)))
  assert.ok(v.json.errors.some((e) => /chain:/.test(e)))
  assert.equal(runCli(['timeline', pack, '--format', 'md']).status, 1, 'timeline command must refuse invalid packs')

  // 2) Raw snapshot edit -> file hash/size failure.
  pack = tamperedCopy(t, 'raw')
  const rawPath = join(pack, 'evidence', 'snapshot', 'src_session_002', 'session-sir-2026-12-10-web.jsonl')
  writeFileSync(rawPath, readFileSync(rawPath, 'utf8') + '{"type":"x"}\n')
  v = verifyJson(pack)
  assert.equal(v.res.status, 1)
  assert.ok(v.json.errors.some((e) => /hash mismatch for evidence\/snapshot/.test(e)))

  // 3) Manifest finding edit -> signature failure (+ incident mismatch).
  pack = tamperedCopy(t, 'manifest')
  const manifest = readJson(join(pack, 'manifest.json'))
  manifest.incident.findings[0].title = 'innocent title'
  writeFileSync(join(pack, 'manifest.json'), JSON.stringify(manifest, null, 2) + '\n')
  v = verifyJson(pack)
  assert.equal(v.res.status, 1)
  assert.ok(v.json.errors.some((e) => /Ed25519 signature verification failed/.test(e)))
  assert.ok(v.json.errors.some((e) => /incident\.json does not match/.test(e)))

  // 4) incident.json edit.
  pack = tamperedCopy(t, 'incident')
  writeFileSync(join(pack, 'incident.json'), readFileSync(join(pack, 'incident.json'), 'utf8').replace('SIR-2026-12-10-01', 'SIR-2026-12-10-99'))
  v = verifyJson(pack)
  assert.equal(v.res.status, 1)
  assert.ok(v.json.errors.some((e) => /incident\.json does not match/.test(e)))

  // 5) SHA256SUMS edit.
  pack = tamperedCopy(t, 'sums')
  const sums = readFileSync(join(pack, 'SHA256SUMS'), 'utf8').split('\n')
  sums[0] = '0'.repeat(64) + sums[0].slice(64)
  writeFileSync(join(pack, 'SHA256SUMS'), sums.join('\n'))
  v = verifyJson(pack)
  assert.equal(v.res.status, 1)
  assert.ok(v.json.errors.some((e) => /SHA256SUMS: hash mismatch/.test(e)))

  // 6) Deleted raw snapshot.
  pack = tamperedCopy(t, 'unlink')
  const p2 = join(pack, 'evidence', 'snapshot', 'src_session_001', 'session-sir-2026-12-10-ops.jsonl')
  unlinkSync(p2)
  v = verifyJson(pack)
  assert.equal(v.res.status, 1)
  assert.ok(v.json.errors.some((e) => /files: missing evidence\/snapshot/.test(e)))
  assert.ok(v.json.errors.some((e) => /snapshot missing/.test(e)))

  // 7) Unindexed file dropped under evidence/snapshot.
  pack = tamperedCopy(t, 'unindexed-snap')
  writeFileSync(join(pack, 'evidence', 'snapshot', 'extra.txt'), 'not indexed')
  v = verifyJson(pack)
  assert.equal(v.res.status, 1)
  assert.ok(v.json.errors.some((e) => /unindexed file/.test(e)))

  // 8) Missing SHA256SUMS.
  pack = tamperedCopy(t, 'no-sums')
  unlinkSync(join(pack, 'SHA256SUMS'))
  v = verifyJson(pack)
  assert.equal(v.res.status, 1)
  assert.ok(v.json.errors.some((e) => /SHA256SUMS missing/.test(e)))

  // 9) Extra root-level note is only a warning (does not invalidate signed content).
  pack = tamperedCopy(t, 'extra-root')
  writeFileSync(join(pack, 'operator-note.txt'), 'note added after collection\n')
  v = verifyJson(pack)
  assert.equal(v.res.status, 0)
  assert.ok(v.json.warnings.some((w) => /unindexed file/.test(w)))
})

test('signing key workflow: pin public key, reject wrong key, write verification receipt', (t) => {
  const keyDir = mkTemp('keygen')
  const out = mkTemp('signed-pack')
  const receiptDir = mkTemp('receipt')
  const receiptPath = join(receiptDir, 'receipt.json')
  t.after(() => { rmTemp(keyDir); rmTemp(out); rmTemp(receiptDir) })

  const kg = runCli(['keygen', '--out', keyDir, '--key-id', 'test-key-1'])
  assert.equal(kg.status, 0, kg.stderr)
  assert.match(kg.stdout, /suggested keyId: test-key-1/)
  const priv = join(keyDir, 'dsh-ir-ed25519.key')
  const pub = join(keyDir, 'dsh-ir-ed25519.pub.pem')
  assert.ok(existsSync(priv) && existsSync(pub))
  if (process.platform !== 'win32') assert.equal(statSync(priv).mode & 0o777, 0o600)

  // keygen refuses non-empty output dir.
  assert.equal(runCli(['keygen', '--out', keyDir]).status, 2)

  const res = runCli(collectFixtureArgs(out, ['--signing-key', priv, '--key-id', 'test-key-1']))
  assert.equal(res.status, 0, res.stderr + res.stdout)
  assert.doesNotMatch(res.stderr, /ephemeral Ed25519 key/, 'non-ephemeral signing must not warn about ephemeral key')
  const manifest = readJson(join(out, 'manifest.json'))
  assert.equal(manifest.integrity.signature.keyId, 'test-key-1')
  assert.equal(manifest.limitations.some((l) => /EPHEMERAL SIGNING KEY/.test(l)), false)

  const good = runCli(['verify', out, '--pubkey', pub, '--receipt', receiptPath, '--json'])
  assert.equal(good.status, 0, good.stdout + good.stderr)
  const receipt = readJson(receiptPath)
  assert.equal(receipt.ok, true)
  assert.equal(receipt.pinnedKey, true)
  assert.equal(receipt.packId, manifest.packId)
  assert.equal(receipt.headHash, manifest.integrity.chain.headHash)
  assert.equal(receipt.eventCount, 50)

  // Wrong pinned key must fail.
  const keyDir2 = mkTemp('keygen2')
  t.after(() => rmTemp(keyDir2))
  assert.equal(runCli(['keygen', '--out', keyDir2]).status, 0)
  const bad = runCli(['verify', out, '--pubkey', join(keyDir2, 'dsh-ir-ed25519.pub.pem'), '--json'])
  assert.equal(bad.status, 1)
  assert.equal(JSON.parse(bad.stdout).ok, false)
  assert.ok(JSON.parse(bad.stdout).errors.some((e) => /embedded public key does not match pinned public key/.test(e)))
})

test('example pack is not modified by verification', () => {
  const before = sha256File(join(EXAMPLE_PACK, 'manifest.json'))
  assert.equal(runCli(['verify', EXAMPLE_PACK]).status, 0)
  assert.equal(sha256File(join(EXAMPLE_PACK, 'manifest.json')), before)
})
