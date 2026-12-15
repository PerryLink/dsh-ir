/**
 * Read-only plugin / profile inventory collector.
 *
 * Accepted inputs:
 *   - A DSH profile directory (contains package.json with dsh.profile.bundles,
 *     optional pnpm-lock.yaml / package-lock.json / cordis.patch.yml and node_modules).
 *     Installed package manifests under node_modules/ are fingerprinted and
 *     merged with declared dependencies/bundles.
 *   - A single package.json (profile or plugin package).
 *   - A node_modules directory (top-level packages only; .pnpm cache is not walked).
 *   - A JSON list: `[{name, version, ...}]`, `{plugins:[...]}`, `{inventory:[...]}`,
 *     or `npm ls --json` style `{dependencies:{...}}`.
 *   - With --baseline-plugins: a prior inventory JSON, a prior evidence-index.json,
 *     or a prior incident pack directory, to compute added/removed/version-changed.
 *
 * No package is executed, installed, or imported. Install scripts are recorded as
 * redacted previews and flagged, not run.
 */

import { existsSync, lstatSync, readdirSync, readFileSync, statSync } from 'node:fs'
import { basename, join, relative } from 'node:path'
import { IrError, packRel, realpathOrResolve, toPosix } from './fs-util.mjs'
import { clip, redactText } from './redact.mjs'

const LOCKFILES = ['pnpm-lock.yaml', 'package-lock.json', 'npm-shrinkwrap.json', 'yarn.lock']
const PROFILE_CONFIGS = ['cordis.patch.yml', 'cordis.yml']
const MAX_PACKAGES = 400
const INSTALL_SCRIPT_NAMES = ['preinstall', 'install', 'postinstall']
const NON_REGISTRY_RE = /^(file:|link:|workspace:|portal:|patch:|git\+|git:|github:|gitlab:|bitbucket:|https?:|\.{1,2}[\\/]|[A-Za-z]:[\\/]|\/)/i

function isFile(p) {
  try {
    return statSync(p).isFile()
  } catch {
    return false
  }
}

function isDir(p) {
  try {
    return statSync(p).isDirectory()
  } catch {
    return false
  }
}

function discoverNodeModules(nodeModulesDir, rootDir) {
  const files = []
  const diagnostics = []
  let count = 0
  let capped = false
  const addPkg = (pkgDir, logical) => {
    const manifest = join(pkgDir, 'package.json')
    if (!isFile(manifest)) return
    if (count >= MAX_PACKAGES) {
      capped = true
      return
    }
    count += 1
    files.push({
      absPath: manifest,
      logicalPath: packRel(toPosix(relative(rootDir, manifest))),
      kind: 'plugin-manifest',
    })
  }
  let entries
  try {
    entries = readdirSync(nodeModulesDir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))
  } catch (err) {
    diagnostics.push({ kind: 'node-modules-unreadable', severity: 'warning', message: `cannot read node_modules: ${err.message}` })
    return { files, diagnostics }
  }
  for (const ent of entries) {
    const name = ent.name
    if (name.startsWith('.')) continue
    const full = join(nodeModulesDir, name)
    if (!isDir(full)) continue
    if (name.startsWith('@')) {
      let scoped
      try {
        scoped = readdirSync(full, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))
      } catch {
        continue
      }
      for (const sub of scoped) {
        if (sub.name.startsWith('.')) continue
        const pkgDir = join(full, sub.name)
        if (isDir(pkgDir)) addPkg(pkgDir, packRel('node_modules', name, sub.name, 'package.json'))
      }
    } else {
      addPkg(full, packRel('node_modules', name, 'package.json'))
    }
  }
  if (capped) diagnostics.push({ kind: 'packages-capped', severity: 'warning', message: `more than ${MAX_PACKAGES} packages under node_modules; inventory truncated` })
  return { files, diagnostics }
}

/**
 * Discover input files for --plugins. Does not read file contents except directory listings.
 * @param {string} inputPath
 * @param {{provided?: string}} [opts]
 */
export function discoverPluginFiles(inputPath, opts = {}) {
  const abs = realpathOrResolve(inputPath)
  const provided = opts.provided ?? inputPath
  if (!existsSync(abs)) throw new IrError(`plugin input not found: ${inputPath}`, 'INPUT_NOT_FOUND', 2)
  const st = lstatSync(abs)
  const files = []
  const diagnostics = []
  let mode

  if (st.isFile() || statSync(abs).isFile()) {
    const name = basename(abs)
    if (LOCKFILES.includes(name) || PROFILE_CONFIGS.includes(name) || name === 'package.json' || name.endsWith('.json')) {
      const kind = name === 'package.json' ? 'profile-manifest' : LOCKFILES.includes(name) ? 'lockfile' : PROFILE_CONFIGS.includes(name) ? 'profile-config' : 'list'
      files.push({ absPath: abs, logicalPath: name, kind })
      mode = name === 'package.json' ? 'package-file' : kind === 'list' ? 'list-json' : kind
      return { root: abs, mode, files, diagnostics, provided }
    }
    throw new IrError(`unsupported plugin input file (expected package.json, JSON inventory, lockfile or profile config): ${inputPath}`, 'BAD_PLUGIN_INPUT', 2)
  }

  if (!isDir(abs)) throw new IrError(`plugin input is not a file or directory: ${inputPath}`, 'BAD_PLUGIN_INPUT', 2)
  const rootName = basename(abs)
  const pkgPath = join(abs, 'package.json')
  const nodeModules = join(abs, 'node_modules')

  if (rootName === 'node_modules' && isDir(abs)) {
    const scan = discoverNodeModules(abs, abs)
    files.push(...scan.files)
    diagnostics.push(...scan.diagnostics)
    mode = 'node-modules-dir'
    return { root: abs, mode, files, diagnostics, provided }
  }

  if (isFile(pkgPath)) {
    files.push({ absPath: pkgPath, logicalPath: 'package.json', kind: 'profile-manifest' })
    for (const lf of LOCKFILES) {
      const p = join(abs, lf)
      if (isFile(p)) files.push({ absPath: p, logicalPath: lf, kind: 'lockfile' })
    }
    for (const cf of PROFILE_CONFIGS) {
      const p = join(abs, cf)
      if (isFile(p)) files.push({ absPath: p, logicalPath: cf, kind: 'profile-config' })
    }
    if (isDir(nodeModules)) {
      const scan = discoverNodeModules(nodeModules, abs)
      files.push(...scan.files)
      diagnostics.push(...scan.diagnostics)
    }
    mode = 'profile-dir'
    return { root: abs, mode, files, diagnostics, provided }
  }

  if (isDir(nodeModules)) {
    const scan = discoverNodeModules(nodeModules, abs)
    files.push(...scan.files)
    diagnostics.push(...scan.diagnostics)
    mode = 'node-modules-dir'
    return { root: abs, mode, files, diagnostics, provided }
  }

  throw new IrError(`no package.json or node_modules found under plugin input: ${inputPath}`, 'BAD_PLUGIN_INPUT', 2)
}

/** Load a baseline inventory from a JSON file, evidence-index.json, or incident-pack directory. */
export function loadBaselineInventory(path) {
  const abs = realpathOrResolve(path)
  if (!existsSync(abs)) throw new IrError(`baseline not found: ${path}`, 'INPUT_NOT_FOUND', 2)
  let file = abs
  if (isDir(abs)) {
    const candidate = join(abs, 'evidence-index.json')
    if (!existsSync(candidate)) throw new IrError(`baseline pack directory has no evidence-index.json: ${path}`, 'BAD_BASELINE', 2)
    file = candidate
  }
  let doc
  try {
    doc = JSON.parse(readFileSync(file, 'utf8'))
  } catch (err) {
    throw new IrError(`cannot parse baseline JSON (${path}): ${err.message}`, 'BAD_BASELINE', 2)
  }
  const list = []
  const push = (entry) => {
    if (!entry || typeof entry !== 'object') return
    if (typeof entry.name === 'string') list.push({ name: entry.name, version: entry.version ?? null, specifier: entry.specifier ?? null })
  }
  if (Array.isArray(doc)) doc.forEach(push)
  else if (Array.isArray(doc.plugins)) doc.plugins.forEach(push)
  else if (Array.isArray(doc.inventory)) doc.inventory.forEach(push)
  else if (doc.inventory && Array.isArray(doc.inventory.plugins)) doc.inventory.plugins.forEach(push)
  else if (doc.plugins && Array.isArray(doc.plugins.inventory)) doc.plugins.inventory.forEach(push)
  else if (doc.plugins && Array.isArray(doc.plugins.plugins)) doc.plugins.plugins.forEach(push)
  else if (doc.dependencies && typeof doc.dependencies === 'object') {
    for (const [name, info] of Object.entries(doc.dependencies)) push({ name, version: info?.version ?? null })
  }
  if (list.length === 0) throw new IrError(`baseline has no recognizable plugin inventory: ${path}`, 'BAD_BASELINE', 2)
  return { list, sourcePath: path }
}


/**
 * Apply baseline diff flags to an inventory in place; returns the diff summary.
 * Exported so multi-input collection can merge inventories first and diff once.
 */
export function applyBaselineToInventory(inventory, baselineList) {
  const baselineDiff = compareInventory(inventory, baselineList)
  const added = new Set(baselineDiff.added.map((x) => x.name))
  const changed = new Map(baselineDiff.changed.map((x) => [x.name, x]))
  for (const p of inventory) {
    if (added.has(p.name)) p.flags.push({ code: 'baseline-added', severity: p.risk === 'high' ? 'high' : 'medium', detail: 'not present in baseline inventory' })
    if (changed.has(p.name)) {
      const c = changed.get(p.name)
      p.flags.push({ code: 'baseline-version-changed', severity: 'medium', detail: `${c.from} -> ${c.to}` })
    }
    p.risk = riskFromFlags(p.flags)
  }
  for (const r of baselineDiff.removed) {
    inventory.push({
      name: r.name,
      version: r.version,
      versionSource: 'baseline',
      specifier: null,
      direct: null,
      bundle: false,
      declaredIn: null,
      installed: false,
      source: 'baseline',
      manifestSourceId: null,
      manifestPath: null,
      manifestSha256: null,
      flags: [{ code: 'baseline-removed', severity: 'low', detail: 'present in baseline inventory but absent now' }],
      scripts: [],
      engines: null,
      dsh: null,
      license: null,
      description: null,
      risk: 'low',
    })
  }
  inventory.sort((a, b) => a.name.localeCompare(b.name))
  return baselineDiff
}

/** Compare current inventory with baseline. Returns added / removed / changed lists. */
export function compareInventory(inventory, baselineList) {
  const base = new Map()
  for (const b of baselineList) base.set(b.name, b)
  const current = new Map()
  for (const p of inventory) current.set(p.name, p)
  const added = []
  const changed = []
  const removed = []
  for (const [name, cur] of current) {
    const old = base.get(name)
    if (!old) {
      added.push({ name, version: cur.version ?? null, risk: cur.risk })
    } else if (old.version && cur.version && old.version !== cur.version) {
      changed.push({ name, from: old.version, to: cur.version, risk: cur.risk })
    }
  }
  for (const [name, old] of base) {
    if (!current.has(name)) removed.push({ name, version: old.version ?? null })
  }
  added.sort((a, b) => a.name.localeCompare(b.name))
  changed.sort((a, b) => a.name.localeCompare(b.name))
  removed.sort((a, b) => a.name.localeCompare(b.name))
  return { added, changed, removed, baselineCount: base.size, currentCount: current.size }
}

function scriptPreview(command) {
  if (typeof command !== 'string') return { preview: '', sha256: undefined }
  const { text } = redactText(command)
  return { preview: clip(text, 140), sha256: undefined }
}

function manifestFlags(name, version, specifier, manifest, installed) {
  const flags = []
  const scripts = manifest?.scripts && typeof manifest.scripts === 'object' ? manifest.scripts : {}
  for (const scriptName of INSTALL_SCRIPT_NAMES) {
    if (typeof scripts[scriptName] === 'string' && scripts[scriptName].trim() !== '') {
      flags.push({ code: 'install-script', severity: 'high', detail: `${scriptName}: ${scriptPreview(scripts[scriptName]).preview}` })
    }
  }
  if (typeof scripts.prepare === 'string' && scripts.prepare.trim() !== '') {
    flags.push({ code: 'prepare-script', severity: 'medium', detail: `prepare: ${scriptPreview(scripts.prepare).preview}` })
  }
  if (typeof specifier === 'string' && NON_REGISTRY_RE.test(specifier.trim())) {
    flags.push({ code: 'non-registry-source', severity: 'medium', detail: `specifier ${clip(specifier, 80)}` })
  }
  if (!installed && !name.startsWith('@deepseek-ai/')) {
    flags.push({ code: 'not-installed', severity: 'low', detail: 'declared in profile but no installed manifest was found; version is a declared range' })
  }
  if (!version && installed) flags.push({ code: 'missing-version', severity: 'low', detail: 'installed manifest has no version' })
  return flags
}

function riskFromFlags(flags) {
  const order = { high: 3, medium: 2, low: 1 }
  let risk = 'none'
  let score = 0
  for (const f of flags) {
    const s = order[f.severity] ?? 0
    if (s > score) {
      score = s
      risk = f.severity
    }
  }
  return risk
}

function normalizeListEntry(entry, idx, sourceLabel) {
  const name = typeof entry.name === 'string' ? entry.name : typeof entry.package === 'string' ? entry.package : null
  if (!name) return null
  const version = typeof entry.version === 'string' ? entry.version : null
  const specifier = typeof entry.specifier === 'string' ? entry.specifier : null
  const flags = []
  if (typeof entry.postinstall === 'string' || typeof entry.installScript === 'string') {
    flags.push({ code: 'install-script', severity: 'high', detail: `declared install script: ${scriptPreview(entry.postinstall ?? entry.installScript).preview}` })
  }
  if (specifier && NON_REGISTRY_RE.test(specifier)) flags.push({ code: 'non-registry-source', severity: 'medium', detail: `specifier ${clip(specifier, 80)}` })
  return {
    name,
    version,
    versionSource: version ? 'list' : 'unknown',
    specifier,
    direct: entry.direct !== false,
    bundle: entry.bundle === true || entry.declaredIn === 'bundle',
    declaredIn: entry.declaredIn ?? 'list',
    installed: false,
    source: sourceLabel,
    manifestSourceId: null,
    manifestPath: null,
    manifestSha256: null,
    flags,
    scripts: [],
    engines: null,
    dsh: null,
    license: entry.license ?? null,
    description: entry.description ?? null,
    risk: riskFromFlags(flags),
    listIndex: idx,
  }
}

function flattenNpmLs(deps, out = [], path = []) {
  if (!deps || typeof deps !== 'object') return out
  for (const [name, info] of Object.entries(deps)) {
    if (!info || typeof info !== 'object') continue
    out.push({ name, version: info.version ?? null })
    if (info.dependencies) flattenNpmLs(info.dependencies, out, [...path, name])
  }
  return out
}

/**
 * Build plugin inventory from discovered files already read by the collector.
 * @param {{root: string, mode: string, provided: string, files: Array<{absPath: string, logicalPath: string, kind: string, sourceId?: string, buffer?: Buffer, sha256?: string, bytes?: number, mtime?: string, providedPath?: string}>}} discovered
 * @param {{dshVersion?: string, baseline?: {list: any[], sourcePath: string}|null}} [opts]
 */
export function buildPluginInventory(discovered, opts = {}) {
  const files = discovered.files ?? []
  const diagnostics = [...(discovered.diagnostics ?? [])]
  const sources = []
  const profiles = []
  const inventory = []
  let baselineDiff = null

  const readJson = (file) => {
    if (!file.buffer) throw new IrError(`internal: missing buffer for ${file.absPath}`, 'INTERNAL', 1)
    try {
      return JSON.parse(file.buffer.toString('utf8'))
    } catch (err) {
      diagnostics.push({ kind: 'invalid-json', sourceId: file.sourceId, severity: 'error', message: `cannot parse ${file.logicalPath}: ${err.message}` })
      return null
    }
  }

  for (const f of files) {
    const role =
      f.kind === 'profile-manifest' ? 'plugin_manifest'
        : f.kind === 'plugin-manifest' ? 'plugin_module_manifest'
          : f.kind === 'lockfile' ? 'plugin_lockfile'
            : f.kind === 'profile-config' ? 'plugin_profile_config'
              : 'plugin_list'
    sources.push({
      sourceId: f.sourceId,
      role,
      kind: f.kind,
      inputPath: f.providedPath ?? f.absPath,
      logicalPath: f.logicalPath,
      bytes: f.bytes,
      sha256: f.sha256,
      mtime: f.mtime,
    })
  }

  if (discovered.mode === 'list-json' || (files.length === 1 && files[0].kind === 'list')) {
    const file = files[0]
    const doc = file ? readJson(file) : null
    let list = []
    if (Array.isArray(doc)) list = doc
    else if (doc && Array.isArray(doc.plugins)) list = doc.plugins
    else if (doc && Array.isArray(doc.inventory)) list = doc.inventory
    else if (doc && doc.dependencies && typeof doc.dependencies === 'object') list = flattenNpmLs(doc.dependencies)
    else if (doc && typeof doc === 'object' && typeof doc.name === 'string') list = [doc]
    else diagnostics.push({ kind: 'unsupported-list-shape', severity: 'error', message: 'JSON list input has no plugins/inventory/dependencies/name' })
    list.forEach((entry, idx) => {
      const norm = normalizeListEntry(entry, idx, 'json-list')
      if (norm) inventory.push(norm)
    })
    return finish()
  }

  // Identify root package.json (profile or single plugin package).
  const rootManifestFile = files.find((f) => f.kind === 'profile-manifest')
  let rootPkg = null
  if (rootManifestFile) {
    rootPkg = readJson(rootManifestFile) ?? {}
  }
  const isProfile = Boolean(rootPkg && (rootPkg.dsh?.profile || rootPkg.dependencies || rootPkg.devDependencies || rootPkg.optionalDependencies || discovered.mode === 'profile-dir'))
  const declared = new Map()
  if (isProfile && rootPkg) {
    for (const [field, depKind] of [['dependencies', 'prod'], ['optionalDependencies', 'optional'], ['devDependencies', 'dev'], ['peerDependencies', 'peer']]) {
      const deps = rootPkg[field]
      if (!deps || typeof deps !== 'object') continue
      for (const [name, specifier] of Object.entries(deps)) {
        declared.set(name, { specifier: typeof specifier === 'string' ? specifier : String(specifier), declaredIn: depKind, field })
      }
    }
    const bundles = Array.isArray(rootPkg.dsh?.profile?.bundles) ? rootPkg.dsh.profile.bundles.filter((b) => typeof b === 'string') : []
    for (const b of bundles) {
      if (!declared.has(b)) declared.set(b, { specifier: null, declaredIn: 'bundle', field: 'dsh.profile.bundles' })
      else declared.get(b).bundle = true
    }
    profiles.push({
      name: rootPkg.name ?? basename(discovered.root),
      version: rootPkg.version ?? null,
      private: rootPkg.private === true,
      bundles,
      declaredDependencies: [...declared.entries()].map(([name, d]) => ({ name, specifier: d.specifier, declaredIn: d.declaredIn, field: d.field, bundle: d.bundle === true })),
      lockfiles: files.filter((f) => f.kind === 'lockfile').map((f) => ({ logicalPath: f.logicalPath, sourceId: f.sourceId, sha256: f.sha256, bytes: f.bytes })),
      configFiles: files.filter((f) => f.kind === 'profile-config').map((f) => ({ logicalPath: f.logicalPath, sourceId: f.sourceId, sha256: f.sha256, bytes: f.bytes })),
      nodeModulesPresent: files.some((f) => f.kind === 'plugin-manifest'),
      manifestSourceId: rootManifestFile?.sourceId ?? null,
      flags: [],
    })
    if (!files.some((f) => f.kind === 'lockfile')) profiles[0].flags.push({ code: 'lockfile-missing', severity: 'low', detail: 'profile has no lockfile snapshot; resolved versions may be absent' })
  }

  // Parse installed plugin manifests.
  const installed = new Map()
  for (const f of files.filter((x) => x.kind === 'plugin-manifest')) {
    const pkg = readJson(f)
    if (!pkg || typeof pkg.name !== 'string') {
      diagnostics.push({ kind: 'invalid-plugin-manifest', sourceId: f.sourceId, severity: 'error', message: `manifest ${f.logicalPath} has no string name` })
      continue
    }
    const scripts = pkg.scripts && typeof pkg.scripts === 'object' ? pkg.scripts : {}
    const scriptList = Object.entries(scripts)
      .filter(([, v]) => typeof v === 'string')
      .map(([name, command]) => {
        const { text } = redactText(command)
        return { name, preview: clip(text, 140), length: command.length }
      })
    installed.set(pkg.name, {
      name: pkg.name,
      version: typeof pkg.version === 'string' ? pkg.version : null,
      source: 'node_modules',
      manifestPath: f.logicalPath,
      manifestSourceId: f.sourceId,
      manifestSha256: f.sha256,
      manifest: pkg,
      scripts: scriptList,
    })
  }

  // Single plugin package directory/file (not a profile).
  if (!isProfile && rootPkg && typeof rootPkg.name === 'string') {
    installed.set(rootPkg.name, {
      name: rootPkg.name,
      version: typeof rootPkg.version === 'string' ? rootPkg.version : null,
      source: 'package',
      manifestPath: rootManifestFile?.logicalPath ?? 'package.json',
      manifestSourceId: rootManifestFile?.sourceId ?? null,
      manifestSha256: rootManifestFile?.sha256 ?? null,
      manifest: rootPkg,
      scripts: Object.entries(rootPkg.scripts ?? {}).filter(([, v]) => typeof v === 'string').map(([name, command]) => {
        const { text } = redactText(command)
        return { name, preview: clip(text, 140), length: command.length }
      }),
    })
    declared.set(rootPkg.name, { specifier: null, declaredIn: 'package', field: 'name', bundle: false })
  }

  const names = new Set([...declared.keys(), ...installed.keys()])
  for (const name of [...names].sort()) {
    const decl = declared.get(name)
    const inst = installed.get(name)
    const manifest = inst?.manifest ?? null
    const version = inst?.version ?? null
    const specifier = decl?.specifier ?? null
    const flags = manifestFlags(name, version, specifier, manifest, Boolean(inst))
    if (!isProfile && inst) flags.push({ code: 'single-package-input', severity: 'low', detail: 'only one package manifest supplied; profile-wide inventory is not covered' })
    inventory.push({
      name,
      version,
      versionSource: inst ? (version ? 'installed' : 'unknown') : 'declared-range',
      specifier,
      direct: Boolean(decl),
      bundle: decl?.bundle === true,
      declaredIn: decl?.declaredIn ?? null,
      installed: Boolean(inst),
      source: inst?.source ?? 'profile',
      manifestSourceId: inst?.manifestSourceId ?? null,
      manifestPath: inst?.manifestPath ?? null,
      manifestSha256: inst?.manifestSha256 ?? null,
      flags,
      scripts: inst?.scripts ?? [],
      engines: manifest?.engines ?? null,
      dsh: manifest?.dsh ? { bundle: Boolean(manifest.dsh.bundle), profile: Boolean(manifest.dsh.profile), client: Boolean(manifest.dsh.client), manifestVersion: manifest.dsh.manifestVersion ?? null } : null,
      license: manifest?.license ?? null,
      description: typeof manifest?.description === 'string' ? clip(manifest.description, 160) : null,
      risk: riskFromFlags(flags),
    })
  }

  // Baseline diff.
  if (opts.baseline?.list) {
    baselineDiff = applyBaselineToInventory(inventory, opts.baseline.list)
  }

  return finish()

  function finish() {
    return {
      sourceId: files[0]?.sourceId ?? null,
      mode: discovered.mode,
      root: discovered.provided ?? discovered.root,
      files: sources,
      profiles,
      inventory,
      baseline: baselineDiff ? { ...baselineDiff, sourcePath: opts.baseline?.sourcePath ?? null } : null,
      diagnostics,
    }
  }
}
