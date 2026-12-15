/**
 * Human-readable renderings: incident timeline markdown, pack README, audit README.
 * Secrets are already masked in timeline events; markdown rendering adds no raw data.
 */

function mdEscape(value) {
  if (value === null || value === undefined) return ''
  return String(value).replace(/\|/g, '\\|').replace(/\r?\n/g, ' ').trim()
}

function fmtTime(iso) {
  if (!iso) return '(unknown)'
  return iso.replace('T', ' ').replace(/\.\d{3}Z$/, 'Z')
}

function indentList(items, prefix = '  - ') {
  return items.map((i) => `${prefix}${i}`).join('\n')
}

/**
 * @param {{incident: any, events: any[], generatedAt: string, packId: string, redactMode: string}} input
 */
export function renderTimelineMarkdown({ incident, events, generatedAt, packId, redactMode }) {
  const lines = []
  lines.push(`# Incident timeline — ${incident.title}`)
  lines.push('')
  lines.push(`> SYNTHETIC OR REAL INCIDENT EVIDENCE — NOT A CERTIFICATION / NOT LEGAL EVIDENCE. Heuristic risk indicators are signals, not verdicts.`)
  lines.push('')
  lines.push(`- **Incident ID:** ${incident.incidentId}`)
  lines.push(`- **Pack ID:** ${packId}`)
  lines.push(`- **Severity (recorded / derived):** ${incident.severity} / ${incident.severityDerived}`)
  lines.push(`- **Status:** ${incident.status}`)
  lines.push(`- **Time window (UTC):** ${fmtTime(incident.timeWindow?.from)} → ${fmtTime(incident.timeWindow?.to)}`)
  lines.push(`- **Generated (UTC):** ${fmtTime(generatedAt)}; redaction profile: \`${redactMode}\``)
  lines.push(`- **Scope:** ${incident.scope?.description ?? ''}`)
  lines.push('')
  lines.push('## Summary')
  lines.push('')
  lines.push(incident.summary)
  if (incident.description) {
    lines.push('')
    lines.push(incident.description)
  }
  lines.push('')
  lines.push('## Findings')
  lines.push('')
  if (!incident.findings?.length) {
    lines.push('No findings were generated (this does not prove absence of compromise; see limitations).')
  } else {
    lines.push('| ID | Severity | Confidence | Category | Title | Events |')
    lines.push('|---|---|---|---|---|---|')
    for (const f of incident.findings) {
      lines.push(`| ${mdEscape(f.findingId)} | ${mdEscape(f.severity)} | ${mdEscape(f.confidence)} | ${mdEscape(f.category)} | ${mdEscape(f.title)} | ${f.eventIds?.length ?? 0} |`)
    }
    lines.push('')
    for (const f of incident.findings) {
      lines.push(`### ${f.findingId} · ${f.title} (${f.severity}, confidence ${f.confidence})`)
      lines.push('')
      lines.push(f.description)
      if (f.eventIds?.length) lines.push(`- **Related events:** ${f.eventIds.map((id) => `\`${id}\``).join(', ')}`)
      if (f.recommendations?.length) lines.push(`- **Recommended next steps:** ${f.recommendations.join(' ')}`)
      if (f.limitations?.length) lines.push(`- **Caveats:** ${f.limitations.join(' ')}`)
      lines.push('')
    }
  }
  const impact = incident.impact ?? {}
  lines.push('## Impact snapshot')
  lines.push('')
  lines.push(`- **Sessions:** ${impact.sessions?.count ?? 0}${impact.sessions?.ids?.length ? ` (${impact.sessions.ids.map((i) => `\`${mdEscape(i)}\``).join(', ')})` : ''}`)
  lines.push(`- **Timeline events:** ${impact.eventCount ?? events.length}`)
  lines.push(`- **Tools observed:** ${(impact.tools ?? []).map((t) => `\`${mdEscape(t.name)}\` ×${t.count} (${t.kind})`).join(', ') || '(none)'}`)
  lines.push(`- **Approvals:** asked=${impact.approvals?.asked ?? 0}, decided=${impact.approvals?.decided ?? 0}, pending=${impact.approvals?.pending ?? 0}${impact.approvals?.pendingIds?.length ? ` (${impact.approvals.pendingIds.map((i) => `\`${mdEscape(i)}\``).join(', ')})` : ''}`)
  lines.push(`- **Policy:** sandbox=${(impact.policies?.sandboxModes ?? []).join(',') || '(unset)'}; preset=${(impact.policies?.permissionPresets ?? []).join(',') || '(unset)'}; approval=${(impact.policies?.approvalPolicies ?? []).join(',') || '(unset)'}; danger-full-access=${impact.policies?.dangerFullAccessObserved ? 'observed' : 'not observed'}; approval-never=${impact.policies?.approvalNeverObserved ? 'observed' : 'not observed'}`)
  if (impact.sensitivePaths?.length) lines.push(`- **Sensitive paths referenced:** ${impact.sensitivePaths.map((p) => `\`${mdEscape(p)}\``).join(', ')}`)
  if (impact.networkHosts?.length) lines.push(`- **Network hosts referenced:** ${impact.networkHosts.map((h) => `\`${mdEscape(h)}\``).join(', ')}`)
  if (impact.imTargets?.length) lines.push(`- **IM/recipient targets:** ${impact.imTargets.map((h) => `\`${mdEscape(h)}\``).join(', ')}`)
  if (impact.cuaApps?.length) lines.push(`- **CUA apps referenced:** ${impact.cuaApps.map((h) => `\`${mdEscape(h)}\``).join(', ')}`)
  if (impact.plugins?.count) lines.push(`- **Plugins:** ${impact.plugins.count} entries, ${impact.plugins.installed} installed, ${impact.plugins.flagged} flagged (install-scripts=${impact.plugins.installScripts}, non-registry=${impact.plugins.nonRegistry}${impact.plugins.baseline ? `, baseline +${impact.plugins.baseline.added}/~${impact.plugins.baseline.changed}/-${impact.plugins.baseline.removed}` : ''})`)
  if (impact.evidenceGaps?.length) {
    lines.push('')
    lines.push('**Evidence gaps / caveats:**')
    for (const g of impact.evidenceGaps) lines.push(`- ${g}`)
  }
  lines.push('')
  lines.push('## Timeline')
  lines.push('')
  lines.push('| # | Time (UTC) | Event ID | Action | Actor | Tool / Target | Risk | Summary | Source |')
  lines.push('|---|---|---|---|---|---|---|---|---|')
  events.forEach((ev, idx) => {
    const risk = ev.risk?.level && ev.risk.level !== 'none' ? `${ev.risk.level}${ev.risk.indicators?.length ? ` (${ev.risk.indicators.slice(0, 3).join(', ')}${ev.risk.indicators.length > 3 ? ', …' : ''})` : ''}` : '—'
    const actor = ev.actor ? `${ev.actor.type}:${ev.actor.id ?? ''}` : ''
    const toolTarget = [ev.tool?.name, ev.target].filter(Boolean).join(' → ')
    const source = `${ev.source?.file ?? '?'}${ev.source?.line !== null && ev.source?.line !== undefined ? `:${ev.source.line}` : ''}${ev.source?.seq !== null && ev.source?.seq !== undefined ? ` (seq ${ev.source.seq})` : ''}`
    lines.push(`| ${idx + 1} | ${mdEscape(fmtTime(ev.occurredAt))} | \`${mdEscape(ev.eventId)}\` | ${mdEscape(ev.action?.category)}/${mdEscape(ev.action?.verb)} | ${mdEscape(actor)} | ${mdEscape(toolTarget || '—')} | ${mdEscape(risk)} | ${mdEscape(ev.summary)} | ${mdEscape(source)} |`)
  })
  lines.push('')
  lines.push('## Evidence handling notes')
  lines.push('')
  lines.push('- Raw inputs were read only; their SHA-256 digests before/after collection are recorded in `evidence-index.json`.')
  lines.push('- Every timeline event maps to a source file/line and a SHA-256 of the original record (`source.rawSha256`).')
  lines.push('- Timeline events are hash-chained in `timeline.jsonl` and the pack manifest is Ed25519-signed; run `node bin/dsh-ir.mjs verify <pack>` to re-check.')
  lines.push('- Secrets detected in logs are masked as `[REDACTED:<type>]`; if raw snapshots are included, those files are NOT redacted.')
  lines.push('- Read `manifest.json` `limitations` before drawing conclusions; this pack is not a certification or legal evidence.')
  lines.push('')
  return lines.join('\n')
}

/**
 * @param {{manifest: any}} input
 */
export function renderPackReadme({ manifest }) {
  const inc = manifest.incident
  const files = manifest.files ?? []
  const lines = [
    'DSH IR / FORENSICS INCIDENT PACK',
    '================================',
    '',
    'STATUS: incident-response support artifact. NOT a certification, NOT legal evidence,',
    'NOT proof that source records were authentic or complete. Heuristic indicators only.',
    '',
    `Pack ID     : ${manifest.packId}`,
    `Incident ID : ${inc.incidentId} (${inc.title})`,
    `Severity    : ${inc.severity} (derived: ${inc.severityDerived}); status: ${inc.status}`,
    `Generated   : ${manifest.generatedAt}`,
    `Classification: ${manifest.classification}`,
    `Retention   : ${manifest.retention.retentionDays} days (until ${manifest.retention.retainUntil}; legalHold=${manifest.retention.legalHold})`,
    '',
    'CONTENTS',
    '--------',
    '  manifest.json        Signed pack manifest (schema: incident-pack 0.1.0)',
    '  incident.json        Incident summary, findings, impact (same object as manifest.incident)',
    '  timeline.jsonl       Hash-chained normalized timeline events (one JSON per line)',
    '  timeline.md          Human-readable timeline and findings',
    '  evidence-index.json  Input evidence index (hashes, parse summaries, plugin inventory)',
    '  evidence/snapshot/   Optional byte-exact raw input copies (NOT redacted)',
    '  README.txt           This file',
    '  SHA256SUMS           sha256sum -c SHA256SUMS (covers all files incl. manifest.json)',
    '',
    'SIGNATURE & CHAIN',
    '-----------------',
    `  chainId : ${manifest.integrity.chain.chainId}`,
    `  events  : ${manifest.integrity.chain.eventCount}`,
    `  headHash: ${manifest.integrity.chain.headHash}`,
    `  keyId   : ${manifest.integrity.signature.keyId}`,
    `  signedAt: ${manifest.integrity.signature.signedAt}`,
    '  The Ed25519 public key is embedded in manifest.integrity.signature.publicKeyPem.',
    '  Production verifiers MUST pin the public key out of band; an embedded key only',
    '  proves the pack was not changed after signing.',
    '',
    'VERIFY OFFLINE',
    '--------------',
    '  From the dsh-ir project root:',
    `    node bin/dsh-ir.mjs verify <this-pack-dir>`,
    '  Or with a pinned public key:',
    `    node bin/dsh-ir.mjs verify <this-pack-dir> --pubkey <trusted-public-key.pem>`,
    '  Check file hashes directly:',
    '    sha256sum -c SHA256SUMS',
    '',
    'Verification checks: JSON schemas, timeline chain, manifest signature, every file hash,',
    'SHA256SUMS coverage, incident.json/manifest equality, evidence-index hash and raw snapshot',
    'hashes, and that inputs were reported unchanged during collection.',
    '',
    'IMPORTANT CAVEATS',
    '-----------------',
  ]
  for (const l of manifest.limitations ?? []) lines.push('  - ' + l)
  lines.push('')
  lines.push(`Files in pack: ${files.length}`)
  for (const f of files) lines.push(`  ${f.path} (${f.role})`)
  lines.push('')
  return lines.join('\n')
}

/** README for an enterprise audit-evidence compatible export. */
export function renderAuditReadme({ pack, incidentPack, mappingDoc = 'schema/mapping-to-audit-evidence.md' }) {
  const lines = [
    'DSH AUDIT EVIDENCE PACK (exported from a dsh-ir incident pack)',
    '==============================================================',
    '',
    'TEMPLATE / SUPPORT ARTIFACT — NOT a certification, audit opinion, or legal evidence.',
    'Schema: audit-evidence-pack 0.1.0 (from the sibling dsh-ee-audit-evidence MVP).',
    'The chain and signature are computed at export time and only prove the pack has not',
    'changed since export; they do not prove source records were authentic or complete.',
    '',
    `Pack ID        : ${pack.packId}`,
    `Source incident: ${incidentPack.manifest.incident.incidentId} (${incidentPack.manifest.incident.title})`,
    `Generated      : ${pack.generatedAt}`,
    `Organization   : ${pack.organization.name} (${pack.organization.environment})`,
    `Events         : ${pack.events?.length ?? pack.eventsCount ?? 0}`,
    `Period (UTC)   : ${pack.scope.period.from} -> ${pack.scope.period.to}`,
    `Classification : ${pack.classification}`,
    `Retention      : ${pack.retention.retentionDays} days (until ${pack.retention.retainUntil}; legalHold=${pack.retention.legalHold})`,
    `headHash       : ${pack.integrity.chain.headHash}`,
    `keyId          : ${pack.integrity.signature.keyId}`,
    '',
    'CONTENTS',
    '--------',
    '  manifest.json   Signed audit-evidence pack (audit-evidence-pack 0.1.0)',
    '  events.jsonl    Normalized audit events, same order as manifest.events',
    '  README.txt      This file',
    '  SHA256SUMS      sha256sum -c SHA256SUMS',
    '',
    'VERIFY',
    '------',
    '  Sibling enterprise MVP (dsh-ee-audit-evidence):',
    '    node ../enterprise/scripts/verify-pack.mjs manifest.json',
    '  dsh-ir built-in check:',
    '    node bin/dsh-ir.mjs verify-audit <this-dir>',
    '',
    'MAPPING',
    '-------',
    `  Field-level mapping and control coverage notes: ${mappingDoc}`,
    '  Control coverage references AUD-01/AUD-02/AUD-03 control IDs from the sibling',
    '  mapping/control-mapping.yaml (dengbao 8.1.4.3 a)/b), iso27001 A.8.15, soc2 CC7.2).',
    '  Derived heuristic findings stay in the incident pack; only source-derived events',
    '  are emitted here as audit events.',
    '',
    'CAVEATS',
    '-------',
  ]
  for (const l of pack.limitations ?? []) lines.push('  - ' + l)
  lines.push('')
  return lines.join('\n')
}
