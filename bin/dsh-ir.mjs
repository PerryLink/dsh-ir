#!/usr/bin/env node
/**
 * dsh-ir — read-only DSH incident/forensics collector and verifier.
 *
 * Commands:
 *   collect       collect an incident pack from explicit inputs
 *   verify        verify an incident pack offline
 *   timeline      print a pack's timeline (md/jsonl/json)
 *   export-audit  map an incident pack to dsh-ee-audit-evidence schema
 *   verify-audit  verify an exported audit-evidence pack offline
 *   keygen        generate an Ed25519 signing key pair
 *
 * Safety: only operator-supplied paths are read; no implicit ~/.dsh scan;
 * inputs under the home directory require --allow-home-input; inputs are never
 * modified; output must be a new/empty directory; nothing is deleted or banned.
 */

import { existsSync, readFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { IrError, ensureEmptyDir, writeTextFile } from '../lib/fs-util.mjs'
import { collectIncident } from '../lib/collect.mjs'
import { formatVerifyReport, verifyIncidentPack } from '../lib/verify.mjs'
import { formatAuditVerifyReport, verifyAuditEvidencePack } from '../lib/verify-audit.mjs'
import { exportAuditEvidence } from '../lib/export-audit.mjs'
import { generateSigningKeyPair } from '../lib/integrity.mjs'

const VERSION = '0.2.0'
const HERE = fileURLToPath(new URL('.', import.meta.url))
const PROJECT_ROOT = resolve(HERE, '..')

const USAGE = `dsh-ir v${VERSION} — read-only DSH incident/forensics MVP (NOT a certification / NOT legal evidence)

USAGE
  dsh-ir collect --sessions <file|dir>... [--approval-log <file|dir>...] [--audit-log <file|dir>...] [--plugins <file|dir>...]
                 [--metadata <json>] [--baseline-plugins <json|pack-dir>] --out <new-dir>
                 [--include-raw] [--redact strict|standard|full]
                 [--signing-key <pkcs8-pem>] [--key-id <id>] [--now <iso>]
                 [--incident-id <id>] [--title <t>] [--severity info|low|medium|high|critical]
                 [--status open|investigating|contained|recovering|closed|unknown]
                 [--classification internal|confidential|restricted] [--retention-days <n>=180]
                 [--operator <name>] [--pack-id <ip_...>] [--allow-home-input] [--json]
  dsh-ir verify <pack-dir> [--pubkey <pem>] [--receipt <json>] [--json]
  dsh-ir timeline <pack-dir> [--format md|jsonl|json] [--out <file>]
  dsh-ir export-audit --pack <pack-dir> --out <new-dir> [--signing-key <pem>] [--key-id <id>]
                      [--generated-at <iso>] [--retention-days <n>] [--pack-id <ep_...>]
                      [--organization-name <n>] [--tenant-id <id>] [--environment production|staging|lab]
                      [--contact <mailbox>] [--operator <name>] [--json]
  dsh-ir verify-audit <dir-or-manifest> [--pubkey <pem>] [--receipt <json>] [--json]
  dsh-ir keygen --out <new-dir> [--key-id <id>]
  dsh-ir --help | --version

INPUTS (all explicit; the tool never scans ~/.dsh or any default path)
  --sessions      DSH session JSONL (*.jsonl) or DSH zstd frame logs (*.jsonl.zstd); file or directory.
  --approval-log  Approval JSONL: raw DSH approval/asked + approval/decided events, or compact
                  records ({approvalId,toolName,callId,requestedAt,decidedAt,outcome,...}).
  --audit-log     dsh-audit-log JSONL (hash-chained records, e.g. cua.operation / cua.approval
                  / permission-rules / auto-review); file or directory. Re-verifies its internal
                  hash chain and reports mismatches as diagnostics; never modifies the file.
  --plugins       DSH profile directory (package.json + optional lockfile/cordis patch/node_modules),
                  package.json, node_modules dir, or JSON list / npm ls --json output.
  --metadata      JSON: organization, host, incident identifiers, principals, retention/legal hold.
  --baseline-plugins  Prior inventory (JSON list / evidence-index.json / incident pack dir) for diffing.

SAFETY
  * Inputs are read only; SHA-256 before/after are recorded and a change aborts before writing.
  * Inputs under the user home directory are refused unless --allow-home-input is passed.
  * --out must be a new or empty directory; the pack is never written over an input tree.
  * No deletion, quarantine, disabling, or banning is performed. Containment actions are manual
    and described in PLAYBOOK.md.
  * --include-raw adds byte-exact raw snapshots under evidence/snapshot/ (NOT redacted).

EXIT CODES
  0 success/valid; 1 verification or runtime failure; 2 usage/input/safety refusal.

Run 'dsh-ir <command> --help' for command-specific help.
`

const HELP = {
  collect: `dsh-ir collect — collect an incident pack

Required: at least one of --sessions, --approval-log, --audit-log, --plugins; and --out.
Key options:
  --audit-log <path>   dsh-audit-log JSONL file or directory (CUA operation/approval evidence).
  --include-raw        copy raw inputs byte-exact into evidence/snapshot/ (not redacted)
  --redact <mode>      strict (no excerpts) | standard (default) | full (longer excerpts, secrets still masked)
  --signing-key <pem>  PKCS8 Ed25519 private key; default = ephemeral key (public key embedded)
  --baseline-plugins   compare plugin inventory against a prior baseline
  --now <iso>          fixed collection timestamp for reproducible examples
  --allow-home-input   explicitly allow inputs under the user home directory
  --json               machine-readable summary on stdout
Safety: no implicit ~/.dsh scan; inputs read-only; output dir must be new/empty; --include-raw is NOT redacted.`,
  verify: `dsh-ir verify — verify an incident pack offline

  dsh-ir verify <pack-dir> [--pubkey <pem>] [--receipt <file>] [--json]
Checks schemas, timeline hash chain, Ed25519 signature, file hashes, SHA256SUMS,
incident.json/manifest equality, evidence-index and raw snapshot hashes.
Exit 0 = valid, 1 = invalid, 2 = usage error.`,
  timeline: `dsh-ir timeline — print a verified pack's timeline

  dsh-ir timeline <pack-dir> [--format md|jsonl|json] [--out <file>]
Default format: md. The pack is verified first; invalid packs are refused.`,
  'export-audit': `dsh-ir export-audit — map an incident pack to dsh-ee-audit-evidence schema

  dsh-ir export-audit --pack <pack-dir> --out <new-dir> [options]
Verifies the incident pack first, then emits:
  manifest.json  events.jsonl  README.txt  SHA256SUMS
The result is verifiable by the sibling enterprise scripts/verify-pack.mjs and by
'dsh-ir verify-audit <dir>'. Derived heuristic findings stay in the incident pack.`,
  'verify-audit': `dsh-ir verify-audit — verify an exported audit-evidence pack offline

  dsh-ir verify-audit <dir-or-manifest> [--pubkey <pem>] [--receipt <file>] [--json]`,
  keygen: `dsh-ir keygen — generate an Ed25519 signing key pair

  dsh-ir keygen --out <new-dir> [--key-id <id>]
Writes dsh-ir-ed25519.key (PKCS8, mode 0600) and dsh-ir-ed25519.pub.pem.
Protect the private key offline/HSM; pin the public key out of band for verification.`,
}

function parseArgv(argv) {
  const out = { _: [], flags: new Map() }
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i]
    if (a === '--') {
      out._.push(...argv.slice(i + 1))
      break
    }
    if (!a.startsWith('--')) {
      out._.push(a)
      continue
    }
    let key = a.slice(2)
    let val
    const eq = key.indexOf('=')
    if (eq !== -1) {
      val = key.slice(eq + 1)
      key = key.slice(0, eq)
    } else if (i + 1 < argv.length && !argv[i + 1].startsWith('--')) {
      val = argv[++i]
    } else {
      val = true
    }
    if (!out.flags.has(key)) out.flags.set(key, [])
    out.flags.get(key).push(val)
  }
  return out
}

function flagOne(flags, name) {
  const vals = flags.get(name)
  if (!vals) return undefined
  return vals[vals.length - 1]
}
function flagAll(flags, name) {
  return flags.get(name) ?? []
}
function flagBool(flags, name) {
  const v = flagOne(flags, name)
  return v === true || v === 'true' || v === '1'
}
function allowFlags(flags, allowed) {
  for (const k of flags.keys()) if (!allowed.includes(k)) throw new IrError(`unknown option --${k} (see --help)`, 'BAD_ARGS', 2)
}
function requireFlag(flags, name, label = name) {
  const v = flagOne(flags, name)
  if (v === undefined || v === true || v === '') throw new IrError(`missing required option --${label}`, 'BAD_ARGS', 2)
  return v
}

function printJson(obj) {
  process.stdout.write(JSON.stringify(obj, null, 2) + '\n')
}

function cmdCollect(argv) {
  if (argv.includes('--help') || argv.includes('-h')) {
    console.log(HELP.collect)
    return 0
  }
  const { flags } = parseArgv(argv)
  allowFlags(flags, [
    'sessions', 'approval-log', 'approvals', 'audit-log', 'plugins', 'metadata', 'baseline-plugins', 'out', 'include-raw',
    'redact', 'signing-key', 'key-id', 'now', 'incident-id', 'title', 'severity', 'status', 'classification',
    'retention-days', 'operator', 'pack-id', 'allow-home-input', 'max-input-bytes', 'json', 'help', 'environment',
  ])
  if (flags.has('environment')) throw new IrError('--environment is set via metadata.incident.environment / metadata.environment', 'BAD_ARGS', 2)
  const sessions = flagAll(flags, 'sessions')
  const approvalLogs = [...flagAll(flags, 'approval-log'), ...flagAll(flags, 'approvals')]
  const auditLogs = flagAll(flags, 'audit-log')
  const plugins = flagAll(flags, 'plugins')
  const out = requireFlag(flags, 'out')
  const severity = flagOne(flags, 'severity')
  if (severity !== undefined && !['info', 'low', 'medium', 'high', 'critical'].includes(severity)) throw new IrError(`invalid --severity "${severity}"`, 'BAD_ARGS', 2)
  const status = flagOne(flags, 'status')
  if (status !== undefined && !['open', 'investigating', 'contained', 'recovering', 'closed', 'unknown'].includes(status)) throw new IrError(`invalid --status "${status}"`, 'BAD_ARGS', 2)
  const classification = flagOne(flags, 'classification')
  if (classification !== undefined && !['internal', 'confidential', 'restricted'].includes(classification)) throw new IrError(`invalid --classification "${classification}"`, 'BAD_ARGS', 2)
  const retentionRaw = flagOne(flags, 'retention-days')
  const retentionDays = retentionRaw === undefined ? undefined : Number(retentionRaw)
  if (retentionDays !== undefined && (!Number.isInteger(retentionDays) || retentionDays < 180)) throw new IrError('--retention-days must be an integer >= 180', 'BAD_ARGS', 2)
  const maxInputBytesRaw = flagOne(flags, 'max-input-bytes')
  const maxInputBytes = maxInputBytesRaw === undefined ? undefined : Number(maxInputBytesRaw)
  if (maxInputBytes !== undefined && (!Number.isInteger(maxInputBytes) || maxInputBytes < 1)) throw new IrError('--max-input-bytes must be a positive integer', 'BAD_ARGS', 2)

  const result = collectIncident({
    sessions,
    approvalLogs,
    auditLogs,
    plugins,
    metadata: flagOne(flags, 'metadata') ?? null,
    baseline: flagOne(flags, 'baseline-plugins') ?? null,
    out,
    includeRaw: flagBool(flags, 'include-raw'),
    redact: flagOne(flags, 'redact') ?? 'standard',
    signingKey: flagOne(flags, 'signing-key') ?? null,
    keyId: flagOne(flags, 'key-id') ?? null,
    now: flagOne(flags, 'now') ?? null,
    packId: flagOne(flags, 'pack-id') ?? null,
    incidentId: flagOne(flags, 'incident-id') ?? null,
    title: flagOne(flags, 'title') ?? null,
    severity: severity ?? null,
    status: status ?? null,
    classification: classification ?? null,
    retentionDays: retentionDays ?? null,
    operator: flagOne(flags, 'operator') ?? null,
    allowHomeInput: flagBool(flags, 'allow-home-input'),
    maxInputBytes,
  })
  if (result.ephemeralKey) {
    process.stderr.write('[dsh-ir] WARN: signed with an ephemeral Ed25519 key (private key discarded). Public key is embedded in manifest.json; for production pass --signing-key and pin the public key out of band.\n')
  }
  if (flagBool(flags, 'json')) {
    printJson(result.summary)
  } else {
    const s = result.summary
    console.log('dsh-ir collect OK')
    console.log(`  pack          : ${result.packDir}`)
    console.log(`  packId        : ${s.packId}`)
    console.log(`  incident      : ${s.incidentId} (severity=${s.severity})`)
    console.log(`  timeline      : ${s.events} event(s), headHash=${s.headHash}`)
    console.log(`  findings      : ${s.findings} (${Object.entries(s.findingsBySeverity).map(([k, v]) => `${k}=${v}`).join(', ') || 'none'})`)
    console.log(`  input files   : ${s.inputFiles}; raw snapshots: ${s.rawIncluded ? 'included (NOT redacted)' : 'no'}`)
    console.log(`  keyId         : ${s.keyId}${s.ephemeralKey ? ' (ephemeral)' : ''}`)
    console.log(`  verify        : node bin/dsh-ir.mjs verify ${result.packDir}`)
    console.log(`  next          : node bin/dsh-ir.mjs export-audit --pack ${result.packDir} --out <new-dir>`)
  }
  return 0
}

function cmdVerify(argv) {
  if (argv.includes('--help') || argv.includes('-h')) {
    console.log(HELP.verify)
    return 0
  }
  const { _: pos, flags } = parseArgv(argv)
  allowFlags(flags, ['pubkey', 'receipt', 'json', 'help'])
  if (pos.length !== 1) throw new IrError('verify expects exactly one pack directory', 'BAD_ARGS', 2)
  const result = verifyIncidentPack(pos[0], { pubkeyPath: flagOne(flags, 'pubkey') ?? null, receiptPath: flagOne(flags, 'receipt') ?? null })
  if (flagBool(flags, 'json')) printJson(result)
  else console.log(formatVerifyReport(result))
  return result.ok ? 0 : 1
}

function cmdVerifyAudit(argv) {
  if (argv.includes('--help') || argv.includes('-h')) {
    console.log(HELP['verify-audit'])
    return 0
  }
  const { _: pos, flags } = parseArgv(argv)
  allowFlags(flags, ['pubkey', 'receipt', 'json', 'help'])
  if (pos.length !== 1) throw new IrError('verify-audit expects one export directory or manifest.json', 'BAD_ARGS', 2)
  const result = verifyAuditEvidencePack(pos[0], { pubkeyPath: flagOne(flags, 'pubkey') ?? null, receiptPath: flagOne(flags, 'receipt') ?? null })
  if (flagBool(flags, 'json')) printJson(result)
  else console.log(formatAuditVerifyReport(result))
  return result.ok ? 0 : 1
}

function cmdTimeline(argv) {
  if (argv.includes('--help') || argv.includes('-h')) {
    console.log(HELP.timeline)
    return 0
  }
  const { _: pos, flags } = parseArgv(argv)
  allowFlags(flags, ['format', 'out', 'help'])
  if (pos.length !== 1) throw new IrError('timeline expects exactly one pack directory', 'BAD_ARGS', 2)
  const packDir = resolve(pos[0])
  const format = flagOne(flags, 'format') ?? 'md'
  if (!['md', 'jsonl', 'json'].includes(format)) throw new IrError(`invalid --format "${format}"`, 'BAD_ARGS', 2)
  const verification = verifyIncidentPack(packDir)
  if (!verification.ok) throw new IrError(`pack failed verification; refusing to print timeline: ${verification.errors.join('; ')}`, 'PACK_INVALID', 1)
  let text
  if (format === 'md') text = readFileSync(join(packDir, 'timeline.md'), 'utf8')
  else if (format === 'jsonl') text = readFileSync(join(packDir, 'timeline.jsonl'), 'utf8')
  else {
    const events = readFileSync(join(packDir, 'timeline.jsonl'), 'utf8').split('\n').filter((l) => l.trim() !== '').map((l) => JSON.parse(l))
    text = JSON.stringify(events, null, 2) + '\n'
  }
  const outFile = flagOne(flags, 'out')
  if (outFile) {
    writeTextFile(resolve(outFile), text)
    console.log(`wrote ${resolve(outFile)} (${format})`)
  } else {
    process.stdout.write(text)
  }
  return 0
}

function cmdExportAudit(argv) {
  if (argv.includes('--help') || argv.includes('-h')) {
    console.log(HELP['export-audit'])
    return 0
  }
  const { flags } = parseArgv(argv)
  allowFlags(flags, [
    'pack', 'out', 'signing-key', 'key-id', 'generated-at', 'retention-days', 'pack-id',
    'organization-name', 'tenant-id', 'environment', 'contact', 'operator', 'json', 'help',
  ])
  const pack = requireFlag(flags, 'pack')
  const out = requireFlag(flags, 'out')
  const env = flagOne(flags, 'environment')
  if (env !== undefined && !['production', 'staging', 'lab'].includes(env)) throw new IrError(`invalid --environment "${env}"`, 'BAD_ARGS', 2)
  const retRaw = flagOne(flags, 'retention-days')
  const retentionDays = retRaw === undefined ? undefined : Number(retRaw)
  if (retentionDays !== undefined && (!Number.isInteger(retentionDays) || retentionDays < 180)) throw new IrError('--retention-days must be an integer >= 180', 'BAD_ARGS', 2)
  const result = exportAuditEvidence({
    pack,
    out,
    signingKey: flagOne(flags, 'signing-key') ?? null,
    keyId: flagOne(flags, 'key-id') ?? null,
    generatedAt: flagOne(flags, 'generated-at') ?? null,
    retentionDays: retentionDays ?? null,
    packId: flagOne(flags, 'pack-id') ?? null,
    organizationName: flagOne(flags, 'organization-name') ?? null,
    tenantId: flagOne(flags, 'tenant-id') ?? null,
    environment: env ?? null,
    contact: flagOne(flags, 'contact') ?? null,
    operator: flagOne(flags, 'operator') ?? null,
  })
  if (result.ephemeralKey) process.stderr.write('[dsh-ir] WARN: audit export signed with an ephemeral key; pin the public key out of band in production.\n')
  if (flagBool(flags, 'json')) printJson(result.summary)
  else {
    const s = result.summary
    console.log('dsh-ir export-audit OK')
    console.log(`  export dir    : ${result.outDir}`)
    console.log(`  packId        : ${s.packId} (from ${s.sourceIncidentPack})`)
    console.log(`  events        : ${s.events}; headHash=${s.headHash}; keyId=${s.keyId}${result.ephemeralKey ? ' (ephemeral)' : ''}`)
    console.log(`  retention     : ${s.retentionDays}d until ${s.retainUntil}`)
    console.log(`  verify        : node bin/dsh-ir.mjs verify-audit ${result.outDir}`)
    console.log('  enterprise    : node ../enterprise/scripts/verify-pack.mjs ' + join(result.outDir, 'manifest.json'))
  }
  return 0
}

function cmdKeygen(argv) {
  if (argv.includes('--help') || argv.includes('-h')) {
    console.log(HELP.keygen)
    return 0
  }
  const { flags } = parseArgv(argv)
  allowFlags(flags, ['out', 'key-id', 'help'])
  const out = requireFlag(flags, 'out')
  const dir = ensureEmptyDir(out)
  const kp = generateSigningKeyPair()
  writeTextFile(join(dir, 'dsh-ir-ed25519.key'), kp.privateKeyPem, { privateMode: true })
  writeTextFile(join(dir, 'dsh-ir-ed25519.pub.pem'), kp.publicKeyPem)
  const keyId = flagOne(flags, 'key-id') ?? 'operator-key'
  console.log(`dsh-ir keygen OK: ${dir}`)
  console.log('  private key : dsh-ir-ed25519.key (PKCS8 PEM, mode 0600; keep offline/HSM)')
  console.log('  public key  : dsh-ir-ed25519.pub.pem (pin out of band for verification)')
  console.log(`  suggested keyId: ${keyId}`)
  console.log('  use: --signing-key <dir>/dsh-ir-ed25519.key --key-id <id>; verify: --pubkey <dir>/dsh-ir-ed25519.pub.pem')
  return 0
}

function main() {
  const argv = process.argv.slice(2)
  if (argv.length === 0 || argv[0] === '--help' || argv[0] === '-h' || argv[0] === 'help') {
    console.log(USAGE)
    return 0
  }
  if (argv[0] === '--version' || argv[0] === '-v') {
    console.log(`dsh-ir ${VERSION}`)
    return 0
  }
  const cmd = argv[0]
  const rest = argv.slice(1)
  switch (cmd) {
    case 'collect': return cmdCollect(rest)
    case 'verify': return cmdVerify(rest)
    case 'verify-audit': return cmdVerifyAudit(rest)
    case 'timeline': return cmdTimeline(rest)
    case 'export-audit': return cmdExportAudit(rest)
    case 'keygen': return cmdKeygen(rest)
    default:
      throw new IrError(`unknown command "${cmd}" (see dsh-ir --help)`, 'BAD_ARGS', 2)
  }
}

try {
  const code = main()
  process.exitCode = code
} catch (err) {
  if (err instanceof IrError) {
    process.stderr.write(`dsh-ir: ERROR [${err.code}] ${err.message}\n`)
    process.exitCode = err.exitCode ?? 1
  } else {
    process.stderr.write(`dsh-ir: INTERNAL ERROR: ${err?.stack ?? err}\n`)
    process.exitCode = 1
  }
}

export { main, PROJECT_ROOT, VERSION }
