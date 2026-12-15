/**
 * Filesystem helpers with explicit read-only and input-safety policies.
 *
 * The collector NEVER scans a default location (no implicit ~/.dsh lookup).
 * Every input must be named explicitly on the command line. Inputs under the
 * operator's home directory are refused unless --allow-home-input is passed,
 * so an ordinary run cannot accidentally sweep a live user profile.
 */

import { createHash } from 'node:crypto'
import { existsSync, lstatSync, mkdirSync, readFileSync, readdirSync, realpathSync, statSync, writeFileSync, chmodSync } from 'node:fs'
import { homedir as osHomedir } from 'node:os'
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from 'node:path'

export class IrError extends Error {
  constructor(message, code = 'IR_ERROR', exitCode = 1) {
    super(message)
    this.name = 'IrError'
    this.code = code
    this.exitCode = exitCode
  }
}

export function toPosix(p) {
  return p.split(sep).join('/')
}

export function realpathOrResolve(p) {
  const abs = resolve(p)
  try {
    return realpathSync(abs)
  } catch {
    return abs
  }
}

/** True when `child` equals `parent` or is inside it. */
export function isSameOrInside(parent, child) {
  const rel = relative(resolve(parent), resolve(child))
  return rel === '' || (!rel.startsWith('..') && !isAbsolute(rel))
}

/**
 * Enforce explicit-input policy. Returns resolved paths + warnings.
 * @param {string[]} inputPaths
 * @param {{allowHomeInput?: boolean, homedir?: string}} [opts]
 */
export function assertInputPolicy(inputPaths, opts = {}) {
  const home = realpathOrResolve(opts.homedir ?? osHomedir())
  const warnings = []
  const resolved = []
  for (const raw of inputPaths) {
    if (typeof raw !== 'string' || raw.trim() === '') throw new IrError('empty input path', 'BAD_INPUT', 2)
    if (raw.startsWith('~')) throw new IrError(`refusing '~' path (pass an explicit path): ${raw}`, 'BAD_INPUT', 2)
    const abs = resolve(raw)
    if (!existsSync(abs)) throw new IrError(`input not found: ${raw}`, 'INPUT_NOT_FOUND', 2)
    const real = realpathOrResolve(abs)
    if (isSameOrInside(home, real)) {
      if (!opts.allowHomeInput) {
        throw new IrError(
          `refusing input inside the user home directory (${raw}). Copy/export the evidence to a working directory first, or pass --allow-home-input to explicitly opt in.`,
          'HOME_INPUT_BLOCKED',
          2,
        )
      }
      warnings.push(`input is inside the user home directory and was explicitly allowed: ${raw}`)
    }
    resolved.push({ provided: raw, absolute: abs, real })
  }
  return { resolved, warnings, home }
}

/** Refuse an output directory that nests with an input directory (evidence tree must stay untouched). */
export function assertDisjointOut(inputEntries, outPath) {
  const outAbs = resolve(outPath)
  const outReal = realpathOrResolve(outAbs)
  for (const entry of inputEntries) {
    const real = entry.real ?? realpathOrResolve(entry.absolute ?? entry)
    const isDir = existsSync(real) && statSync(real).isDirectory()
    if (isDir && isSameOrInside(real, outReal)) {
      throw new IrError(`output directory must not be inside an input directory: ${outPath}`, 'OUT_INSIDE_INPUT', 2)
    }
    if (isSameOrInside(outReal, real)) {
      throw new IrError(`input must not be inside the output directory: ${entry.provided ?? entry}`, 'INPUT_INSIDE_OUT', 2)
    }
  }
}

/** Check that an output path is absent or an empty directory, without creating it. */
export function assertDirUsable(outPath) {
  const abs = resolve(outPath)
  if (existsSync(abs)) {
    const st = lstatSync(abs)
    if (!st.isDirectory()) throw new IrError(`output path exists and is not a directory: ${outPath}`, 'OUT_NOT_DIR', 2)
    if (readdirSync(abs).length > 0) {
      throw new IrError(`output directory is not empty; refusing to overwrite evidence: ${outPath}`, 'OUTPUT_NOT_EMPTY', 2)
    }
  }
  return abs
}

/** Create the output directory only if absent or empty; never overwrite or delete existing data. */
export function ensureEmptyDir(outPath) {
  const abs = resolve(outPath)
  if (existsSync(abs)) {
    const st = lstatSync(abs)
    if (!st.isDirectory()) throw new IrError(`output path exists and is not a directory: ${outPath}`, 'OUT_NOT_DIR', 2)
    if (readdirSync(abs).length > 0) {
      throw new IrError(`output directory is not empty; refusing to overwrite evidence: ${outPath}`, 'OUTPUT_NOT_EMPTY', 2)
    }
  } else {
    mkdirSync(abs, { recursive: true })
  }
  return abs
}

/** Read a regular file (refuse special files); bounded by maxBytes. Returns bytes, hash, mtime. */
export function readInputFile(path, { maxBytes = 64 * 1024 * 1024 } = {}) {
  const abs = resolve(path)
  const st = lstatSync(abs)
  if (st.isSymbolicLink()) {
    return readInputFile(realpathSync(abs), { maxBytes })
  }
  if (!st.isFile()) throw new IrError(`not a regular file: ${path}`, 'NOT_A_FILE', 2)
  if (st.size > maxBytes) throw new IrError(`file exceeds max input size (${maxBytes} bytes): ${path}`, 'INPUT_TOO_LARGE', 2)
  const buffer = readFileSync(abs)
  return {
    path: abs,
    buffer,
    bytes: buffer.length,
    sha256: createHash('sha256').update(buffer).digest('hex'),
    mtime: st.mtime.toISOString(),
  }
}

/** Recursively list files matching a predicate; symlinked directories are not followed. Deterministic order. */
export function listFilesRecursive(root, { match = () => true, skipDirNames = new Set(['node_modules', '.git']) } = {}) {
  const abs = resolve(root)
  const st = lstatSync(abs)
  if (st.isFile() || st.isSymbolicLink()) return [abs]
  if (!st.isDirectory()) return []
  const out = []
  const walk = (dir) => {
    const entries = readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))
    for (const ent of entries) {
      if (ent.isSymbolicLink()) {
        // Follow only file symlinks (do not walk linked directories, avoiding loops/escapes).
        const p = join(dir, ent.name)
        try {
          const targetStat = statSync(p)
          if (targetStat.isFile() && match(p, ent.name)) out.push(p)
        } catch {
          // broken symlink: skip
        }
        continue
      }
      if (ent.isDirectory()) {
        if (skipDirNames.has(ent.name)) continue
        walk(join(dir, ent.name))
      } else if (ent.isFile()) {
        const p = join(dir, ent.name)
        if (match(p, ent.name)) out.push(p)
      }
    }
  }
  walk(abs)
  return out
}

/** Recursive list including directory names (used for plugin scanning; no file matching filter). */
export function listEntries(dir) {
  return readdirSync(resolve(dir), { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))
}

export function writeJsonFile(path, value) {
  writeFileSync(path, JSON.stringify(value, null, 2) + '\n', 'utf8')
}

export function writeTextFile(path, text, { privateMode = false } = {}) {
  writeFileSync(path, text, 'utf8')
  if (privateMode && process.platform !== 'win32') {
    try {
      chmodSync(path, 0o600)
    } catch {
      // best effort
    }
  }
}

export function writeBinaryFile(path, buffer, { privateMode = false } = {}) {
  writeFileSync(path, buffer)
  if (privateMode && process.platform !== 'win32') {
    try {
      chmodSync(path, 0o600)
    } catch {
      // best effort
    }
  }
}

/** Safe basename for use in pack-relative paths. */
export function safeBasename(name) {
  const b = basename(name).replace(/[^A-Za-z0-9._-]/g, '_')
  return b === '' || b === '.' || b === '..' ? 'file' : b
}

/** Build a pack-relative POSIX path. */
export function packRel(...parts) {
  return parts.map((p) => toPosix(String(p))).join('/').replace(/^\/+/, '')
}

/** Ensure a directory exists. */
export function ensureDir(dir) {
  mkdirSync(dir, { recursive: true })
  return dir
}

export { basename, dirname, join, resolve }
