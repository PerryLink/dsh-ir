DSH AUDIT EVIDENCE PACK (exported from a dsh-ir incident pack)
==============================================================

TEMPLATE / SUPPORT ARTIFACT — NOT a certification, audit opinion, or legal evidence.
Schema: audit-evidence-pack 0.1.0 (from the sibling dsh-ee-audit-evidence MVP).
The chain and signature are computed at export time and only prove the pack has not
changed since export; they do not prove source records were authentic or complete.

Pack ID        : ep_20261215_2fcc7875f9
Source incident: SIR-2026-12-10-01 (Vendor review session: prompt injection → credential-access attempt → blocked exfil; CUA/IM/remote attempts)
Generated      : 2026-12-15T10:05:00.000Z
Organization   : Synthetic Lab Organization (fictional) (lab)
Events         : 50
Period (UTC)   : 2026-12-10T09:00:00.000Z -> 2026-12-15T10:05:00.000Z
Classification : undefined
Retention      : 1095 days (until 2029-12-14T10:05:00.000Z; legalHold=true)
headHash       : fcccba48199c5e64f4d6cc3560e2928b0d7224b0fd6f3b1fcc431514a25fc600
keyId          : ephemeral-20261215

CONTENTS
--------
  manifest.json   Signed audit-evidence pack (audit-evidence-pack 0.1.0)
  events.jsonl    Normalized audit events, same order as manifest.events
  README.txt      This file
  SHA256SUMS      sha256sum -c SHA256SUMS

VERIFY
------
  Sibling enterprise MVP (dsh-ee-audit-evidence):
    node ../enterprise/scripts/verify-pack.mjs manifest.json
  dsh-ir built-in check:
    node bin/dsh-ir.mjs verify-audit <this-dir>

MAPPING
-------
  Field-level mapping and control coverage notes: schema/mapping-to-audit-evidence.md
  Control coverage references AUD-01/AUD-02/AUD-03 control IDs from the sibling
  mapping/control-mapping.yaml (dengbao 8.1.4.3 a)/b), iso27001 A.8.15, soc2 CC7.2).
  Derived heuristic findings stay in the incident pack; only source-derived events
  are emitted here as audit events.

CAVEATS
-------
  - TEMPLATE / SUPPORT ARTIFACT: this audit-evidence pack is mapped from a dsh-ir incident pack; it is not an audit opinion, 等保/ISO/SOC 2 certification, forensic lab report, or legal evidence.
  - EXPORT-TIME INTEGRITY ONLY: the SHA-256 chain and Ed25519 signature prove the pack has not changed since export; they do not prove source records were authentic, complete, or unmodified before collection.
  - SOURCE SCOPE: only operator-supplied DSH host artifacts (session logs, approval logs, plugin inventory, metadata) were collected; dsh-ee control-plane audit_logs, host EDR/network telemetry, and memory/disk images are NOT included.
  - DERIVED FINDINGS NOT EXPORTED: heuristic incident findings (prompt-injection, exfil indicators, supply-chain flags, impact assessment) remain in the signed incident pack; they are not audit events and not proof of compromise.
  - DSH APPROVAL LIMITS: approval/asked and approval/decided are log-only, per-session, allowed-once events; the deciding actor is usually not recorded; pending approvals can also mean crash/truncation; tool arguments require callId correlation.
  - DSH HOST GAPS: session JSONL is application-level and not tamper-proof on the host; dsh-ee audit writes fail open and dsh-ee local.call is a weak-reporting path; cross-system correlation is time+principal best-effort.
  - PLUGIN INVENTORY: plugin/profile events reflect the supplied profile and node_modules snapshot only; install scripts are recorded from manifests, not executed or statically audited here; other profiles/global packages may differ.
  - REDACTION: timeline/audit parameters are redacted/allowlisted; raw incident-pack snapshots (if any) are not included in this audit export and remain separately governed.
  - CONTROL COVERAGE IS EVIDENCE AVAILABILITY, NOT A COMPLIANCE CONCLUSION: control IDs reference the sibling mapping/control-mapping.yaml (AUD-01/02/03); assess gaps and org controls separately.
  - CLOCK TRUST: timestamps are taken from source logs/collector clock; skew is not detected. Retention: verify the 180-day statutory floor and legal hold against your obligations.
  - SIGNING KEY: if ephemeral, the public key is embedded for offline verification; production verifiers must pin the key out of band and protect the private key.
  - EPHEMERAL SIGNING KEY: signed with a freshly generated key whose private key was discarded (synthetic examples only).
