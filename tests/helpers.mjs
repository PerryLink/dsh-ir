import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { cpSync, existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { basename, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

export const ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
export const BIN = join(ROOT, 'bin', 'dsh-ir.mjs')
export const FIXTURE_DIR = join(ROOT, 'examples', 'synthetic-incident')
export const EXAMPLE_PACK = join(ROOT, 'examples', 'incident-pack')
export const EXAMPLE_AUDIT = join(ROOT, 'examples', 'audit-evidence-export')

export const FIXTURE_REL = {
  sessions: 'examples/synthetic-incident/sessions',
  approvalLog: 'examples/synthetic-incident/approval-log.jsonl',
  profile: 'examples/synthetic-incident/profile',
  metadata: 'examples/synthetic-incident/metadata.json',
  baseline: 'examples/synthetic-incident/plugins-baseline.json',
}

/** Create a temp directory under OS tmpdir (never under the user home). */
export function mkTemp(prefix = 'case') {
  return mkdtempSync(join(tmpdir(), `dsh-ir-test-${prefix}-`))
}

/** Remove only directories created by mkTemp; refuses anything else. */
export function rmTemp(dir) {
  const abs = resolve(dir)
  const base = basename(abs)
  const tmpRoot = resolve(tmpdir())
  if (!abs.startsWith(tmpRoot) || !base.startsWith('dsh-ir-test-')) {
    throw new Error(`refusing to remove non-test temp dir: ${abs}`)
  }
  if (existsSync(abs)) rmSync(abs, { recursive: true, force: true })
}

export function runCli(args, opts = {}) {
  return spawnSync(process.execPath, [BIN, ...args], {
    cwd: ROOT,
    encoding: 'utf8',
    timeout: 90000,
    maxBuffer: 32 * 1024 * 1024,
    ...opts,
  })
}

/** Standard collect command for the synthetic fixture (relative paths from project root). */
export function collectFixtureArgs(outDir, extra = []) {
  return [
    'collect',
    '--sessions', FIXTURE_REL.sessions,
    '--approval-log', FIXTURE_REL.approvalLog,
    '--plugins', FIXTURE_REL.profile,
    '--metadata', FIXTURE_REL.metadata,
    '--baseline-plugins', FIXTURE_REL.baseline,
    '--include-raw',
    '--out', outDir,
    '--now', '2026-12-15T10:00:00Z',
    ...extra,
  ]
}

export function readJson(path) {
  return JSON.parse(readFileSync(path, 'utf8'))
}

export function sha256File(path) {
  return createHash('sha256').update(readFileSync(path)).digest('hex')
}

export function parseTimeline(packDir) {
  return readFileSync(join(packDir, 'timeline.jsonl'), 'utf8')
    .split('\n').filter((l) => l.trim() !== '').map((l) => JSON.parse(l))
}

export function copyDir(src, dst) {
  cpSync(src, dst, { recursive: true })
}

export function fixturePath(rel) {
  return join(FIXTURE_DIR, rel)
}
