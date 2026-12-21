DSH IR / FORENSICS INCIDENT PACK
================================

STATUS: incident-response support artifact. NOT a certification, NOT legal evidence,
NOT proof that source records were authentic or complete. Heuristic indicators only.

Pack ID     : ip_20261215_sir_lab_001
Incident ID : SIR-2026-12-10-01 (Vendor review session: prompt injection → credential-access attempt → blocked exfil; CUA/IM/remote attempts)
Severity    : high (derived: high); status: investigating
Generated   : 2026-12-15T10:00:00.000Z
Classification: internal
Retention   : 1095 days (until 2029-12-14T10:00:00.000Z; legalHold=true)

CONTENTS
--------
  manifest.json        Signed pack manifest (schema: incident-pack 0.1.0)
  incident.json        Incident summary, findings, impact (same object as manifest.incident)
  timeline.jsonl       Hash-chained normalized timeline events (one JSON per line)
  timeline.md          Human-readable timeline and findings
  evidence-index.json  Input evidence index (hashes, parse summaries, plugin inventory)
  evidence/snapshot/   Optional byte-exact raw input copies (NOT redacted)
  README.txt           This file
  SHA256SUMS           sha256sum -c SHA256SUMS (covers all files incl. manifest.json)

SIGNATURE & CHAIN
-----------------
  chainId : chain_ip_20261215_sir_lab_001
  events  : 50
  headHash: f86668366a181cfd744b9a8dc027d1d01bf46701255559270c9adcc142eb7ebb
  keyId   : ephemeral-20261215
  signedAt: 2026-12-15T10:00:00.000Z
  The Ed25519 public key is embedded in manifest.integrity.signature.publicKeyPem.
  Production verifiers MUST pin the public key out of band; an embedded key only
  proves the pack was not changed after signing.

VERIFY OFFLINE
--------------
  From the dsh-ir project root:
    node bin/dsh-ir.mjs verify <this-pack-dir>
  Or with a pinned public key:
    node bin/dsh-ir.mjs verify <this-pack-dir> --pubkey <trusted-public-key.pem>
  Check file hashes directly:
    sha256sum -c SHA256SUMS

Verification checks: JSON schemas, timeline chain, manifest signature, every file hash,
SHA256SUMS coverage, incident.json/manifest equality, evidence-index hash and raw snapshot
hashes, and that inputs were reported unchanged during collection.

IMPORTANT CAVEATS
-----------------
  - NOT A CERTIFICATION AND NOT LEGAL EVIDENCE: this incident pack is an incident-response support artifact; it is not an audit opinion, 等保/ISO/SOC 2 certification, forensic lab report, or legal evidence. Chain-of-custody, admissibility and retention must be confirmed with your legal/compliance team.
  - COLLECTION-TIME INTEGRITY ONLY: the SHA-256 chain and Ed25519 signature are computed at collection time. They prove the pack has not changed since collection/signing; they do NOT prove the source logs were authentic, complete, or unmodified before collection. Anchor the head hash and verification receipt in a separate WORM/ticketing system.
  - EXPLICIT INPUTS ONLY: the collector read only the paths supplied on the command line; it never scans ~/.dsh or other default locations. Evidence completeness is limited to the supplied artifacts.
  - DSH LOGS ARE APPLICATION-LEVEL: session JSONL is append-oriented but not cryptographically protected on the host; a host administrator or process can alter or truncate it. Seq gaps, malformed lines and unknown event types are reported, not silently repaired.
  - HEURISTIC RISK INDICATORS: prompt-injection, exfiltration, supply-chain, CUA/IM/remote and secret indicators are deterministic heuristics over logged arguments/results. They can false-positive (tests, documentation, security tooling) and false-negative (obfuscation, missing events). They are not proof of compromise or malicious intent.
  - APPROVAL LIMITS: DSH approval/asked and approval/decided are log-only, per-session, allowed-once events; the actor who answered is not recorded (decidedBy is usually unknown). Pending approvals can also mean crash/truncation. Approval policy never and danger-full-access are reported as observed.
  - REDACTION LIMITS: timeline outputs mask known secret patterns and truncate excerpts; redaction is best-effort and cannot catch every sensitive datum (PII, proprietary content, novel credential formats). Strict mode omits previews; full mode lengthens previews but still masks detected secrets.
  - RAW SNAPSHOTS INCLUDED: evidence/snapshot/** contains byte-exact copies of the supplied inputs and is NOT redacted. The pack must be handled as confidential/restricted; secrets present in the inputs remain in those files.
  - SIGNING KEY: if an ephemeral key was used, the public key is embedded and only proves the pack was not changed after signing; production verifiers must pin the public key out of band and protect the private key (HSM/offline custody).
  - CLOCK TRUST: timestamps come from source logs (epoch ms) and the collector clock; clock skew/NTP issues are not detected or corrected. Cross-source correlation relies on timestamps and identifiers.
  - SCOPE EXCLUSIONS: no memory, disk image, network capture, EDR, dsh-ee control-plane audit export, or host registry/service state is collected. DSH version compatibility of parsed events is based on 0.3.0-rc.3 known event vocabulary; other versions may add events.
  - NO AUTOMATED CONTAINMENT: the tool never deletes, quarantines, disables, or bans anything. All containment/recovery actions in PLAYBOOK.md are advisory and require human authorisation.
  - COLLECTOR: dsh-ir v0.2.0 ran at 2026-12-15T10:00:00.000Z; redaction profile=standard; dshVersion=0.3.0-rc.2; sessions=2; approvalLogs=1; pluginInputs=1.
  - EPHEMERAL SIGNING KEY: this pack was signed with a freshly generated ephemeral Ed25519 key whose private key was discarded.

Files in pack: 17
  timeline.jsonl (timeline)
  timeline.md (timeline_markdown)
  incident.json (incident)
  evidence-index.json (evidence_index)
  README.txt (readme)
  evidence/snapshot/src_metadata_001/metadata.json (raw_evidence)
  evidence/snapshot/src_session_001/session-sir-2026-12-10-ops.jsonl (raw_evidence)
  evidence/snapshot/src_session_002/session-sir-2026-12-10-web.jsonl (raw_evidence)
  evidence/snapshot/src_approval_001/approval-log.jsonl (raw_evidence)
  evidence/snapshot/src_plugin_001/package.json (raw_evidence)
  evidence/snapshot/src_plugin_002/pnpm-lock.yaml (raw_evidence)
  evidence/snapshot/src_plugin_003/cordis.patch.yml (raw_evidence)
  evidence/snapshot/src_plugin_004/package.json (raw_evidence)
  evidence/snapshot/src_plugin_005/package.json (raw_evidence)
  evidence/snapshot/src_plugin_006/package.json (raw_evidence)
  evidence/snapshot/src_plugin_007/package.json (raw_evidence)
  evidence/snapshot/src_baseline_001/plugins-baseline.json (raw_evidence)
