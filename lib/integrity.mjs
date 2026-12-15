/**
 * Integrity helpers for dsh-ir incident packs and audit-evidence exports.
 *
 * The hash-chain / Ed25519 recipe is intentionally identical to the sibling
 * dsh-ee-audit-evidence MVP so an incident pack and an audit evidence pack
 * share one verifiable integrity model:
 *
 *   genesisHash = "0" * 64
 *   prevHash_0  = genesisHash
 *   hash_i      = SHA-256( prevHash_i + "\n" + canonicalJson(event_i without integrity.hash) )
 *   prevHash_i+1 = hash_i
 *   headHash    = hash_last
 *
 *   signature.value = base64( Ed25519( canonicalJson(manifest without integrity.signature.value) ) )
 *
 * IMPORTANT LIMIT: both the chain and the signature are computed at collection
 * time. They prove the pack has not changed since collection/signing; they do
 * NOT prove that the source logs were authentic, complete, or unmodified
 * before collection. Production verifiers MUST pin the public key out of band.
 */

import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign as cryptoSign, verify as cryptoVerify } from 'node:crypto'
import { readFileSync } from 'node:fs'

export const GENESIS_HASH = '0'.repeat(64)

function canonicalValue(value, seen) {
  if (value === null) return 'null'
  if (typeof value === 'boolean') return value ? 'true' : 'false'
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) throw new Error('canonical JSON: non-finite number')
    if (Object.is(value, -0)) return '0'
    return JSON.stringify(value)
  }
  if (typeof value === 'string') return JSON.stringify(value)
  if (Array.isArray(value)) {
    if (seen.has(value)) throw new Error('canonical JSON: circular array')
    seen.add(value)
    const out = '[' + value.map((v) => canonicalValue(v, seen)).join(',') + ']'
    seen.delete(value)
    return out
  }
  if (typeof value === 'object') {
    if (seen.has(value)) throw new Error('canonical JSON: circular object')
    seen.add(value)
    const keys = Object.keys(value).filter((k) => value[k] !== undefined).sort()
    const out = '{' + keys.map((k) => JSON.stringify(k) + ':' + canonicalValue(value[k], seen)).join(',') + '}'
    seen.delete(value)
    return out
  }
  throw new Error(`canonical JSON: unsupported type ${typeof value}`)
}

/** RFC 8785-style canonical JSON for the value types used by these packs. */
export function canonicalJson(value) {
  return canonicalValue(value, new Set())
}

/** SHA-256 hex digest of a string (UTF-8) or bytes. */
export function sha256Hex(data) {
  return createHash('sha256').update(typeof data === 'string' ? Buffer.from(data, 'utf8') : data).digest('hex')
}

/** SHA-256 hex digest of a file's bytes. */
export function sha256File(path) {
  return createHash('sha256').update(readFileSync(path)).digest('hex')
}

function clone(value) {
  return JSON.parse(JSON.stringify(value))
}

/** Compute one event hash given the previous chain hash. */
export function computeEventHash(event, prevHash) {
  const copy = clone(event)
  if (copy.integrity && typeof copy.integrity === 'object') delete copy.integrity.hash
  return sha256Hex(prevHash + '\n' + canonicalJson(copy))
}

/** Apply the hash chain to `events` in place and return the chain descriptor. */
export function chainEvents(events, { chainId, genesisHash = GENESIS_HASH }) {
  let prev = genesisHash
  events.forEach((event, index) => {
    if (!event.integrity || typeof event.integrity !== 'object') event.integrity = {}
    event.integrity.seq = index
    event.integrity.prevHash = prev
    const hash = computeEventHash(event, prev)
    event.integrity.hash = hash
    prev = hash
  })
  return {
    chainId,
    hashAlgorithm: 'SHA-256',
    canonicalization: 'RFC 8785-style canonical JSON (sorted keys, UTF-8, no insignificant whitespace)',
    genesisHash,
    headHash: prev,
    eventCount: events.length,
    hashRecipe: "sha256(prevHash + '\\n' + canonicalJson(event without integrity.hash))",
  }
}

/** Verify an event chain. Returns problems (empty = valid). */
export function verifyEventChain(events, chain) {
  const problems = []
  if (!Array.isArray(events) || events.length === 0) return ['events is empty or not an array']
  if (!chain || typeof chain !== 'object') return ['chain descriptor missing']
  if (chain.genesisHash !== GENESIS_HASH) problems.push(`chain.genesisHash must be ${GENESIS_HASH}`)
  let prev = chain.genesisHash
  events.forEach((event, index) => {
    const integ = event.integrity
    if (!integ || typeof integ !== 'object') {
      problems.push(`events[${index}]: missing integrity`)
      return
    }
    if (integ.seq !== index) problems.push(`events[${index}]: integrity.seq ${integ.seq} != ${index}`)
    if (integ.prevHash !== prev) problems.push(`events[${index}]: integrity.prevHash mismatch`)
    const expected = computeEventHash(event, prev)
    if (integ.hash !== expected) problems.push(`events[${index}]: integrity.hash mismatch (expected ${expected})`)
    prev = integ.hash
  })
  if (chain.eventCount !== events.length) problems.push(`chain.eventCount ${chain.eventCount} != ${events.length}`)
  if (chain.headHash !== prev) problems.push(`chain.headHash mismatch (expected ${prev})`)
  if (chain.hashAlgorithm !== 'SHA-256') problems.push('chain.hashAlgorithm must be SHA-256')
  return problems
}

function signingBytes(pack) {
  const copy = clone(pack)
  if (copy.integrity && copy.integrity.signature) delete copy.integrity.signature.value
  return Buffer.from(canonicalJson(copy), 'utf8')
}

/** Generate an Ed25519 key pair as PEM strings. */
export function generateSigningKeyPair() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519')
  return {
    privateKeyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
    publicKeyPem: publicKey.export({ type: 'spki', format: 'pem' }).toString(),
  }
}

/** Derive the SPKI public key PEM from a PKCS8 private key PEM. */
export function publicKeyPemFromPrivate(privateKeyPem) {
  return createPublicKey(createPrivateKey(privateKeyPem)).export({ type: 'spki', format: 'pem' }).toString()
}

/** Load a PKCS8 Ed25519 private key from a PEM file. */
export function loadPrivateKeyPem(path) {
  return readFileSync(path, 'utf8')
}

/**
 * Attach an Ed25519 signature over canonicalJson(pack without integrity.signature.value).
 * Works for both incident-pack manifests and audit-evidence packs.
 */
export function signPack(pack, privateKeyPem, { keyId, signedAt }) {
  const copy = clone(pack)
  if (!copy.integrity) copy.integrity = {}
  const pub = publicKeyPemFromPrivate(privateKeyPem)
  copy.integrity.signature = {
    alg: 'Ed25519',
    keyId,
    publicKeyPem: pub,
    signedAt,
    payload: 'canonicalJson(pack without integrity.signature.value)',
    value: '',
  }
  const sig = cryptoSign(null, signingBytes(copy), createPrivateKey(privateKeyPem))
  copy.integrity.signature.value = sig.toString('base64')
  return copy
}

/**
 * Verify the pack's Ed25519 signature. By default the embedded public key is used.
 * If `pinnedPublicKeyPem` is given, the signature is verified with the pinned key
 * AND the embedded key must match it (out-of-band key pinning).
 */
export function verifyPackSignature(pack, { pinnedPublicKeyPem } = {}) {
  const sig = pack?.integrity?.signature
  if (!sig || typeof sig !== 'object') return ['integrity.signature missing']
  if (sig.alg !== 'Ed25519') return [`unsupported signature alg: ${sig.alg}`]
  if (typeof sig.value !== 'string' || sig.value.length === 0) return ['signature.value missing']
  if (typeof sig.publicKeyPem !== 'string' || !sig.publicKeyPem.includes('BEGIN PUBLIC KEY')) return ['signature.publicKeyPem missing']
  if (sig.payload !== 'canonicalJson(pack without integrity.signature.value)') return ['signature.payload is not the expected canonical payload']
  if (pinnedPublicKeyPem !== undefined) {
    const norm = (s) => s.replace(/\r\n?/g, '\n').trim()
    if (norm(sig.publicKeyPem) !== norm(pinnedPublicKeyPem)) return ['embedded public key does not match pinned public key']
    try {
      const ok = cryptoVerify(null, signingBytes(pack), createPublicKey(pinnedPublicKeyPem), Buffer.from(sig.value, 'base64'))
      if (!ok) return ['Ed25519 signature verification failed under pinned public key']
    } catch (err) {
      return [`pinned key verification error: ${err.message}`]
    }
    return []
  }
  try {
    const ok = cryptoVerify(null, signingBytes(pack), createPublicKey(sig.publicKeyPem), Buffer.from(sig.value, 'base64'))
    return ok ? [] : ['Ed25519 signature verification failed']
  } catch (err) {
    return [`signature verification error: ${err.message}`]
  }
}

/** Parse `sha256sum`-style lines into entries. */
export function parseSha256Sums(text) {
  const entries = []
  for (const raw of text.replace(/\r\n?/g, '\n').split('\n')) {
    if (raw.trim() === '') continue
    const m = /^([0-9a-f]{64})\s+\*?(.+)$/.exec(raw)
    if (!m) throw new Error(`bad SHA256SUMS line: ${raw.slice(0, 120)}`)
    entries.push({ sha256: m[1], path: m[2].trim() })
  }
  return entries
}

/** Build `sha256sum`-compatible lines from `[{path, sha256}]`. */
export function formatSha256Sums(entries) {
  return entries.map((e) => `${e.sha256}  ${e.path}`).join('\n') + '\n'
}
