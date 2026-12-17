import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { zstdCompressSync } from 'node:zlib'
import { decodeLogBuffer, parseSessionBuffer, parseSessionText, KNOWN_SESSION_EVENT_TYPES } from '../lib/parse-session.mjs'
import { parseApprovalText, normalizeDecision, parseTimeMs } from '../lib/parse-approvals.mjs'
import { FIXTURE_DIR, fixturePath } from './helpers.mjs'

const s1 = readFileSync(fixturePath('sessions/session-sir-2026-12-10-web.jsonl'), 'utf8')

test('parses the synthetic DSH v4 session log', () => {
  const parsed = parseSessionText(s1, { sourceId: 'src_session_002', displayPath: 'web.jsonl' })
  assert.equal(parsed.format, 'dsh-session-v4-jsonl')
  assert.equal(parsed.header.id, 'sess-sir-2026-12-10-web')
  assert.equal(parsed.header.version, 4)
  assert.equal(parsed.header.createdAt, '2026-12-10T09:00:00.000Z')
  assert.equal(parsed.header.cwd, '/home/analyst/work/vendor-review')
  assert.equal(parsed.headerLine, 1)
  assert.equal(parsed.events.length, 25)
  assert.equal(parsed.stats.seqValid, true)
  assert.equal(parsed.stats.malformed, 0)
  assert.equal(parsed.diagnostics.length, 0)
  // Physical line numbers are 1-based and include the header.
  assert.equal(parsed.events[0].line, 2)
  assert.equal(parsed.events[0].seq, 0)
  assert.equal(parsed.events[0].time, Date.parse('2026-12-10T09:00:01Z'))
  // Raw record hash is stable for the exact JSONL line.
  assert.match(parsed.events[0].lineSha256, /^[0-9a-f]{64}$/)
  assert.equal(parsed.events.at(-1).type, 'turn/end')
  assert.equal(parsed.events.at(-1).seq, 24)
})

test('records gaps, duplicate seq, malformed lines, unknown events, and missing headers as diagnostics', () => {
  const malformed = [
    '{"type":"turn/start","seq":0,"time":1796893200000,"data":{"turn":1}}',
    '{"type":"tool/call","seq":1,"time":1796893201000,"data":{"turn":1,"step":1,"callId":"c1","name":"bash","arguments":"{}"}}',
    'not-json-at-all',
    '{"type":"tool/result","seq":3,"time":1796893203000,"data":{"turn":1,"step":1,"message":{"role":"tool","source":{"kind":"tool","callId":"c9"},"toolCallId":"c9","content":[]}}}',
    '{"type":"tool/result","seq":3,"time":1796893203500,"data":{"turn":1,"step":1,"message":{"role":"tool","source":{"kind":"tool","callId":"c1"},"toolCallId":"c1","content":[]}}}',
    '{"type":"future/event","seq":7,"time":1796893207000,"data":{"x":1},"ignorable":false}',
    '{"type":"turn/end","seq":8,"time":1796893208000,"data":{"turn":1,"reason":{"kind":"interrupted"}}}',
  ].join('\n') + '\n'
  const parsed = parseSessionText(malformed, { sourceId: 'src_session_001', displayPath: 'bad.jsonl' })
  assert.equal(parsed.header, null)
  const kinds = parsed.diagnostics.map((d) => d.kind)
  assert.ok(kinds.includes('header-missing'))
  assert.ok(kinds.includes('malformed-line'))
  assert.ok(kinds.includes('seq-gap'))
  assert.ok(kinds.includes('seq-duplicate'))
  assert.ok(kinds.includes('unknown-event-type'))
  assert.equal(parsed.stats.malformed, 1)
  assert.equal(parsed.stats.seqValid, false)
  assert.equal(parsed.stats.unknownTypeCount, 1)
  // Events before/after malformed rows are still preserved with their physical line numbers.
  assert.equal(parsed.events.find((e) => e.seq === 1).line, 2)
  assert.equal(parsed.events.find((e) => e.type === 'future/event').line, 6)
  // Unknown event marked non-ignorable yields a warning; known types do not.
  const futureDiag = parsed.diagnostics.find((d) => d.kind === 'unknown-event-type')
  assert.equal(futureDiag.severity, 'warning')
  assert.equal(futureDiag.ignorable, false)
})

test('missing time falls back cleanly and is reported', () => {
  const txt = '{"type":"session","version":4,"id":"s1","createdAt":1796893200000,"isSeeded":false,"delegationDepth":0}\n' +
    '{"type":"turn/end","seq":0,"data":{"turn":1,"reason":{"kind":"completed"}}}\n'
  const parsed = parseSessionText(txt)
  assert.equal(parsed.events.length, 1)
  assert.equal(parsed.events[0].time, null)
  assert.ok(parsed.diagnostics.some((d) => d.kind === 'time-missing'))
})

test('known event vocabulary matches DSH 0.3.0-rc.3 core set', () => {
  // The rc.3 known-event-types.ts set has 65 entries, identical to rc.2's set (checked 2026-12-17).
  assert.equal(KNOWN_SESSION_EVENT_TYPES.size, 65)
  assert.ok(KNOWN_SESSION_EVENT_TYPES.has('approval/asked'))
  assert.ok(KNOWN_SESSION_EVENT_TYPES.has('approval/decided'))
  assert.ok(KNOWN_SESSION_EVENT_TYPES.has('tool/call'))
  assert.ok(KNOWN_SESSION_EVENT_TYPES.has('tool/result'))
  assert.ok(!KNOWN_SESSION_EVENT_TYPES.has('cua/consent-granted'), 'plugin/CUA events are intentionally outside the core known set')
})

test('decodes concatenated zstd frames (DSH .jsonl.zstd layout)', () => {
  const lines = s1.split('\n')
  const half = Math.floor(lines.length / 2)
  const frameA = zstdCompressSync(Buffer.from(lines.slice(0, half).join('\n') + '\n'))
  const frameB = zstdCompressSync(Buffer.from(lines.slice(half).join('\n')))
  const compressed = Buffer.concat([frameA, frameB])
  const decoded = decodeLogBuffer(compressed)
  assert.equal(decoded.compression, 'zstd')
  assert.match(decoded.text, /sess-sir-2026-12-10-web/)
  const parsed = parseSessionBuffer(compressed, { sourceId: 'src_session_003', displayPath: 'web.jsonl.zstd' })
  assert.equal(parsed.header.id, 'sess-sir-2026-12-10-web')
  assert.equal(parsed.events.length, 25)
  assert.equal(parsed.compression, 'zstd')
  assert.match(parsed.decodedSha256, /^[0-9a-f]{64}$/)
})

test('approval log parser pairs raw events and compact records, flags pending/malformed', () => {
  const raw = [
    '{"type":"approval/asked","id":"a1","toolName":"bash","callId":"c1","reason":"test","sessionId":"s1","seq":1,"time":1796893200000}',
    '{"type":"approval/decided","id":"a1","outcome":"allowed-once","sessionId":"s1","seq":2,"time":1796893201000}',
    '{"type":"approval/asked","id":"a2","toolName":"read","callId":"c2","sessionId":"s1","seq":3,"time":1796893202000}',
    '{"approvalId":"a3","toolName":"im_send_file","callId":"c3","reason":"send","requestedAt":"2026-12-10T09:00:05Z","outcome":"rejected","decidedAt":"2026-12-10T09:00:06Z","decidedBy":"user:alice","policy":"ask"}',
    '{"approvalId":"a4","toolName":"web_fetch","requestedAt":"2026-12-10T09:00:07Z"}',
    '{"type":"approval/decided","id":"a5","outcome":"weird"}',
    '{broken',
  ].join('\n') + '\n'
  const parsed = parseApprovalText(raw, { sourceId: 'src_approval_001', displayPath: 'approval.jsonl' })
  assert.equal(parsed.approvals.length, 5)
  const byId = new Map(parsed.approvals.map((a) => [a.approvalId, a]))
  assert.equal(byId.get('a1').decision, 'allowed-once')
  assert.equal(byId.get('a1').pending, false)
  assert.equal(byId.get('a1').decidedAtIso, '2026-12-10T09:00:01.000Z')
  assert.equal(byId.get('a2').pending, true)
  assert.equal(byId.get('a3').decision, 'rejected')
  assert.equal(byId.get('a3').decidedBy, 'user:alice')
  assert.equal(byId.get('a4').pending, true)
  assert.equal(byId.get('a5').decision, 'pending')
  assert.ok(parsed.diagnostics.some((d) => d.kind === 'malformed-line'))
  assert.ok(parsed.diagnostics.some((d) => d.kind === 'unknown-outcome'))
})

test('time and decision normalizers accept epoch ms, epoch seconds and ISO strings', () => {
  assert.equal(parseTimeMs(1796893200000), 1796893200000)
  assert.equal(parseTimeMs('1796893200'), 1796893200000)
  assert.equal(parseTimeMs('2026-12-10T09:00:00Z'), 1796893200000)
  assert.equal(parseTimeMs('not-a-date'), null)
  assert.equal(normalizeDecision('allowed').decision, 'allowed-once')
  assert.equal(normalizeDecision('denied').decision, 'rejected')
  assert.equal(normalizeDecision(null).decision, 'pending')
})

test('fixture sessions directory contains two synthetic logs', () => {
  const ops = readFileSync(join(FIXTURE_DIR, 'sessions', 'session-sir-2026-12-10-ops.jsonl'), 'utf8')
  const parsed = parseSessionText(ops)
  assert.equal(parsed.header.id, 'sess-sir-2026-12-10-ops')
  assert.ok(parsed.diagnostics.some((d) => d.kind === 'seq-gap'), 'ops fixture intentionally has seq 20 missing')
  assert.ok(parsed.diagnostics.some((d) => d.kind === 'unknown-event-type' && d.type === 'cua/consent-granted'))
})
