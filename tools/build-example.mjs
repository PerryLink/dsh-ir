#!/usr/bin/env node
/**
 * Regenerate examples/incident-pack/ and examples/audit-evidence-export/ from
 * examples/synthetic-incident/ (run tools/build-fixtures.mjs if inputs are missing).
 *
 * WARNING: each run generates fresh ephemeral Ed25519 keys for the example
 * signatures (private keys discarded), so manifest signatures/SHA256SUMS change.
 * Synthetic data only — no customer data, no real ~/.dsh access, no network.
 */

import { existsSync, mkdirSync, rmSync } from 'node:fs'
import { dirname, join, resolve, sep } from 'node:path'
import { fileURLToPath } from 'node:url'
import { collectIncident } from '../lib/collect.mjs'
import { exportAuditEvidence } from '../lib/export-audit.mjs'

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const INCIDENT_IN_REL = 'examples/synthetic-incident'
const PACK_DIR_REL = 'examples/incident-pack'
const AUDIT_DIR_REL = 'examples/audit-evidence-export'
const INCIDENT_IN = join(ROOT, INCIDENT_IN_REL)
const PACK_DIR = join(ROOT, PACK_DIR_REL)
const AUDIT_DIR = join(ROOT, AUDIT_DIR_REL)

const REQUIRED_INPUTS = [
  'sessions/session-sir-2026-12-10-web.jsonl',
  'sessions/session-sir-2026-12-10-ops.jsonl',
  'approval-log.jsonl',
  'metadata.json',
  'plugins-baseline.json',
  'profile/package.json',
]
for (const rel of REQUIRED_INPUTS) {
  if (!existsSync(join(INCIDENT_IN, rel))) {
    console.error(`missing synthetic input: ${rel}. Run: node tools/build-fixtures.mjs`)
    process.exit(2)
  }
}

// Safe cleanup: only ever remove the two generated example directories under <root>/examples.
const examplesRoot = resolve(ROOT, 'examples') + sep
for (const dir of [PACK_DIR, AUDIT_DIR]) {
  const abs = resolve(dir)
  if (!abs.startsWith(examplesRoot)) throw new Error(`refusing to remove path outside examples/: ${abs}`)
  if (existsSync(abs)) {
    console.log(`[build-example] removing previous generated output: ${abs}`)
    rmSync(abs, { recursive: true, force: true })
  }
}
mkdirSync(join(ROOT, 'examples'), { recursive: true })

// Run from the project root so evidence inputPath values are portable relative paths.
process.chdir(ROOT)
const collected = collectIncident({
  sessions: [`${INCIDENT_IN_REL}/sessions`],
  approvalLogs: [`${INCIDENT_IN_REL}/approval-log.jsonl`],
  plugins: [`${INCIDENT_IN_REL}/profile`],
  metadata: `${INCIDENT_IN_REL}/metadata.json`,
  baseline: `${INCIDENT_IN_REL}/plugins-baseline.json`,
  out: PACK_DIR_REL,
  includeRaw: true,
  redact: 'standard',
  now: '2026-12-15T10:00:00Z',
  packId: 'ip_20261215_sir_lab_001',
  incidentId: 'SIR-2026-12-10-01',
  operator: 'lab-responder',
  // display paths relative to the project root for a portable example pack
  allowHomeInput: false,
})
console.log(`[build-example] incident pack written: ${collected.packDir}`)
console.log(`[build-example] events=${collected.summary.events} findings=${collected.summary.findings} headHash=${collected.summary.headHash}`)

const exported = exportAuditEvidence({
  pack: PACK_DIR_REL,
  out: AUDIT_DIR_REL,
  generatedAt: '2026-12-15T10:05:00Z',
  operator: 'lab-responder',
})
console.log(`[build-example] audit-evidence export written: ${exported.outDir}`)
console.log(`[build-example] audit events=${exported.summary.events} packId=${exported.summary.packId} headHash=${exported.summary.headHash}`)
console.log('[build-example] verify with:')
console.log('  node bin/dsh-ir.mjs verify examples/incident-pack')
console.log('  node bin/dsh-ir.mjs verify-audit examples/audit-evidence-export')
console.log('  node ../enterprise/scripts/verify-pack.mjs examples/audit-evidence-export/manifest.json')
