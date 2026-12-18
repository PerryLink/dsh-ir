# 映射：dsh-ir incident pack → dsh-ee-audit-evidence `audit-evidence-pack` v0.1.0

> 目标 schema：sibling MVP `../enterprise/schema/audit-evidence-pack.schema.json`（本仓副本：`schema/audit-evidence-pack.v0.1.0.schema.json`）。
> 实现：`node bin/dsh-ir.mjs export-audit --pack <incident-pack> --out <audit-dir>`。输出 `manifest.json`、`events.jsonl`、`README.txt`、`SHA256SUMS`。
> 已验证：`../enterprise/scripts/verify-pack.mjs` 对导出包 `RESULT: VALID`（见 `docs/VERIFICATION-2026-12-15.md`）。

## 1. 映射原则

1. **不伪造来源**：incident 时间线事件来自 DSH 会话/审批/插件清单，以及可选 `--audit-log` 提供的 dsh-audit-log 记录；导出时保留 `eventId`、`occurredAt`、原始 `recordId/sourceSeq`，不把启发式 finding 伪装成原始审计事件。
2. **不把派生发现混入事件**：`prompt_injection`/`tool_exfiltration`/`plugin_supply_chain`/`cua`/`im`/`remote_sharing` 等 findings 与 `impact` 留在 incident pack（有签名）；`export-audit` 只导出源事件。理由：审计事件应可回溯到源记录；风险判定是分析结论，需人工签字。
3. **脱敏一致**：`parameters.redacted` 恒为 `true`；保留 allowlist values 与 raw args 的 SHA-256；`result.summary` 丢弃（enterprise schema 无此字段）；密钥不进入 audit pack。
4. **完整性同配方**：链/签名与 enterprise 完全一致：
   - `hash_i = SHA-256( prevHash_i + "\n" + canonicalJson(event_i without integrity.hash) )`，genesis = 64 个 `0`；
   - `signature.value = base64(Ed25519(canonicalJson(pack without integrity.signature.value)))`；
   - 链/签名在**导出时**计算，只证明导出后未改；不证明源记录真实/完整。
5. **控制项引用真实 mapping**：`controlCoverage` 只使用 sibling `../enterprise/mapping/control-mapping.yaml` 中存在的 controlId（见 §5）；不宣称超出证据的合规结论。

## 2. 包级字段映射（incident-pack manifest → audit-evidence-pack）

| audit-evidence 字段 | 来源/规则 |
|---|---|
| `schemaVersion` | `"0.1.0"` |
| `packType` | `"audit-evidence-pack"` |
| `packId` | `ep_<YYYYMMDD>_<sha256(incident.packId)[:10]>`（或 `--pack-id ep_...`），匹配 `^ep_[a-z0-9][a-z0-9_-]{7,63}$` |
| `generatedAt` | `--generated-at`（示例固定）或导出时 UTC；影响 `recordedAt`、retention |
| `generator` | `{name:"dsh-ir", version:"0.1.0", runId: incident.packId, operator: incident.generator.operator, tool:"bin/dsh-ir.mjs export-audit"}` |
| `organization` | incident `organization`（name/tenantId/environment/contact）；可用 `--organization-name/--tenant-id/--environment/--contact` 覆盖；`environment` 仅 `production|staging|lab` |
| `scope.description` | 注明「mapped from incident pack <packId> (incident <incidentId>); DSH host only; no dsh-ee control-plane data」 |
| `scope.systems` | `["dsh"]` |
| `scope.hosts` | incident `scope.hosts`（空则 `(unspecified host)`） |
| `scope.period` | `from = min(事件 occurredAt, generatedAt)`；`to = max(max(事件 occurredAt), generatedAt)`，保证事件在窗内且 `retainUntil > to` |
| `scope.frameworks` | `["GB/T 22239-2019 L3 (general requirements)", "ISO/IEC 27001:2022 Annex A", "SOC 2 TSC (2017, 2022 PoF)"]` |
| `scope.exclusions` | incident `scope.exclusions` +「派生 heuristic findings 不导出」+「dsh-ee/EDR/网络抓包/内存磁盘未采集」 |
| `classification` | incident `classification`（internal/confidential/restricted） |
| `export.format` | `"jsonl+json"` |
| `export.packageFormat` | `"directory"`（如需 tar.gz/zip 由组织打包，再按哈希校验） |
| `export.encoding` | `"UTF-8"` |
| `export.compression` | `"none"` |
| `export.redaction` | `{applied:true, profile:"dsh-ir-<incident redaction profile>", rules: [...]}` |
| `export.files` | `events.jsonl`（role events）、`README.txt`（role readme）；`SHA256SUMS` 另行覆盖 `manifest.json` |
| `retention` | `{policyId:"ret-audit-evidence-v1", class:"audit-evidence", retentionDays: max(180, incident retentionDays 或 --retention-days), retainUntil: max(generatedAt+days, period.to+1d), legalHold: incident legalHold, basis:[CSL 180 天、等保 8.1.4.3 c/8.1.5.4 d、建议 1095 天], disposalMethod: ...}` |
| `integrity.chain` | 对映射后的 `events[]` 重新链（`chainId = audit_chain_<packId>`） |
| `integrity.signature` | Ed25519；`--signing-key` 或临时密钥（示例）；`keyId = --key-id` 或 `ephemeral-<date>`；`signedAt = generatedAt` |
| `integrity.verification` | `command`: enterprise `verify-pack.mjs manifest.json` 或 `dsh-ir verify-audit <dir>`；`notes`: 不证明源记录真实 |
| `events[]` | 见 §3；数量与顺序 = incident `timeline.jsonl`（50 个示例事件） |
| `controlCoverage[]` | 见 §5（7 条；全部 eventIds = 全部映射事件） |
| `limitations` | 11+ 条：非认证/非法证、导出时完整性、仅 DSH 主机、派生发现不导出、审批限制、DSH 主机缺口、插件清单范围、脱敏、控制覆盖≠合规结论、时钟、签名密钥；临时密钥额外说明 |

## 3. 事件字段映射（incident timeline event → audit-evidence event）

| audit-evidence 字段 | 来源/规则 |
|---|---|
| `eventId` | **原样保留** incident `eventId`（两 schema 同 `^ev_[a-z0-9][a-z0-9_-]{7,63}$`）；便于 incident ↔ audit 双向追溯 |
| `occurredAt` | incident `occurredAt`（RFC 3339 UTC） |
| `recordedAt` | incident `recordedAt`（采集/生成时间，= incident generatedAt） |
| `principal` | incident `actor`：`type`→`principal.type`、`id`→`id`、`username`→`username`、`sessionId`→`sessionId`；无 actor 时 `unknown/unknown:actor`；不添加 IP/token 等未采集字段 |
| `action.category` | incident `action.category`（两 schema 同枚举：tool_execution/approval/configuration/plugin_distribution/model_access/other 等） |
| `action.verb` | incident `action.verb`（均满足 `^[a-z][a-z0-9_.:/-]*$`；未知事件为 `event.<type>`） |
| `action.description` | incident `action.description`（截断 300） |
| `tool` | incident `tool` 非空时：`name`、`callId`、`sandboxMode`（按时间线顺序跟踪最近 `sandbox/mode`；未观察=unknown）、`approvalPolicy`（来自 `approval.policy`）、`target`（截断 180）；不填 plugin/extension/version（incident 未记录；未来可从插件事件补强）。incident `tool=null` → `null`。`tool_execution` 事件必有 tool |
| `parameters.redacted` | 恒 `true`（incident 输出已脱敏；raw 快照不进入 audit 导出） |
| `parameters.summary` | incident `parameters.summary`（截断 400） |
| `parameters.values` | incident `parameters.values`（allowlist values / 脱敏预览；无 raw 密码） |
| `parameters.sha256` | incident `parameters.sha256`（raw arguments 的 SHA-256；无 raw args 时省略） |
| `parameters.source` | incident `parameters.source`（platform_record/correlated_tool_call/redacted_by_collector/not_available） |
| `result.status` | incident `result.status`（success/failure/denied/cancelled/unavailable/unknown；approval/decided 按 outcome 映射） |
| `result.errorCode` | incident `result.errorCode`（如 `APPROVAL_REJECTED`、`EXIT_6`） |
| `result.summary` | **丢弃**（enterprise schema 无此字段） |
| `approval.required` | incident `approval.required` |
| `approval.approvalId` | incident `approval.approvalId`；`required=true` 缺失时回退 `approval:<eventId>`（不应发生） |
| `approval.policy` | incident `approval.policy`（ask/never/not-applicable/unknown；未知规范化） |
| `approval.decision` | incident `approval.decision`（allowed-once/approved/rejected/cancelled/unavailable/pending/not-required/not-applicable） |
| `approval.decidedBy` | incident `approval.decidedBy`（仅独立审批日志有；DSH 会话审批通常缺省，因 DSH 不记录作答者） |
| `approval.decidedAt` | incident `approval.decidedAt`（ISO；approval/decided 事件） |
| `approval.reason` | incident `approval.reason`（截断 300；脱敏后） |
| `resource` | `tool.callId` 存在 → `{type:"tool-call", id: callId}`；否则 `target` 存在 → `{type:"package"（插件事件）|"target", id: target}`；否则 `{type:"session", id: sessionId ?? eventId}` |
| `source.system` | `"dsh-host"` |
| `source.component` | `approval_event`：会话内 → `dsh-user-approval`；独立 approval 日志（无 sessions 路径）→ `dsh-approval-log`；`session_event` → `dsh-session`；`export_artifact` → `dsh-profile-manifest`；`audit_log` → `dsh-audit-log` |
| `source.productVersion` | incident manifest `sources.dshVersion`（缺失=unknown） |
| `source.recordType` | 映射：`session_event` → 若 `action.category=approval` 则 `approval_event` 否则 `session_event`；`approval_event` → `approval_event`；`audit_log_record` → `audit_log`；`plugin_manifest`/`host_metadata` → `export_artifact` |
| `source.recordId` | `session_event`：`<sessionId>#seq:<seq>`；无 seq 时 `<sessionId/file>#line:<line>` 或 `#<eventId>`；`approval_event`：会话内 `<sessionId>#seq:<seq>`，独立记录若有 approvalId 则 `approval:<approvalId>`（或 `<sessionId>#approval:<id>`）；`audit_log`：有 session + seq 时 `<sessionId>#seq:<seq>`，否则 `<sessionId/file>#line:<line>` 或 `#<eventId>`；`export_artifact`：`artifact:<target 或 eventId>` |
| `source.sourceSeq` | 原 session seq（若存在）；独立审批日志的 seq 也保留 |
| `source.collectedAt` | incident `recordedAt`（采集时间） |
| `retention` | 每事件 `{class:"audit-evidence", retainUntil:<包级 retainUntil>, legalHold:<incident legalHold>}` |
| `integrity` | `chainEvents()` 分配 `seq/prevHash/hash` |
| 未映射 | incident `risk`、`summary`、`target`（用于 resource/tool.target）、`notes`、findings/impact：保留在 incident pack，不进入 audit 事件 |

## 4. 源映射对照（DSH 原始记录 → incident 事件 → audit 事件）

| DSH 原始 | incident 事件 | audit-evidence |
|---|---|---|
| `session` header | `configuration/session.metadata`（`source.recordType=session_event`） | `session_event`，`recordId=<sessionId>#header` |
| `tool/call` | `tool_execution/tool.call` | `tool_execution`，`tool.name/callId/sandboxMode/approvalPolicy`，`parameters.sha256` |
| `tool/result` | `tool_execution/tool.result` | `tool_execution`，`result.status/errorCode`，`parameters.summary`（丢弃 `result.summary`） |
| `approval/asked` | `approval/approval.requested`，`decision=pending` | `approval_event`，`approval.required=true`、`decision=pending` |
| `approval/decided` | `approval/approval.decided`，`decision=outcome` | `approval_event`，`approval.decision=allowed-once/rejected/cancelled/unavailable`；`result.status` 对应 success/denied/cancelled/unavailable |
| `permission/preset` / `sandbox/mode` / `approval/policy` | `configuration/policy.*` | `configuration`，值在 `parameters.values`，`target` 在 `action` 可读 |
| `user/message` / `assistant/message` | `model_access/message.user` / `.assistant` | `model_access`，`tool=null`，预览脱敏/截断 |
| `cua/*`（未知/插件事件） | `configuration/cua.*` 或 generic | `configuration`/`other`，`tool=null`，原始 data 摘要 |
| dsh-audit-log `cua.operation` | `tool_execution/cua.operation`，`source.recordType=audit_log_record`，`tool.kind=cua` | `audit_log`，`component=dsh-audit-log`，result.status=unknown（settle 不代表成功），参数含 method/app/windowId/useSystemInput |
| dsh-audit-log `cua.approval` | `approval/cua.approval`，`source.recordType=audit_log_record` | `audit_log`，`component=dsh-audit-log`，approval.required=true/decision 映射，参数含 requestId/questionId/subject/remember/outcome（无自由文本） |
| dsh-audit-log 其它记录（permission-rules/auto-review/custom） | `authorization/*`、`approval/*` 或 `audit.<type>` | `audit_log`，`component=dsh-audit-log`，parameters 含脱敏 evidence/detailHash |
| 独立 approval（raw 或 compact） | `approval/approval.requested`（+`decided`） | `approval_event`，`source.component=dsh-approval-log`（compact 无 seq 时）或 `dsh-user-approval` |
| profile / `node_modules` manifests | `plugin_distribution/plugin.profile` / `plugin.observed` / `plugin.removed` | `plugin_distribution`，`source.recordType=export_artifact`，`resource.type=package`，参数含 manifest 哈希/脚本/flag |
| 未识别插件事件 | `other/event.<type>` | `other/event.<type>`，`tool=null` |

## 5. 控制项覆盖（controlCoverage）

只引用 sibling `mapping/control-mapping.yaml` 中存在的 ID（enterprise 校验器会逐条核对）：

| framework | controlId | 对应 mapping 行 | 本导出的证据 | 注意 |
|---|---|---|---|---|
| `dengbao` | `8.1.4.3 a)` | AUD-01（审计覆盖） | 全部 DSH 主机 session/tool/approval/plugin 事件 | 不覆盖 dsh-ee 控制面；DSH 主机集中审计缺口仍在 |
| `dengbao` | `8.1.4.3 b)` | AUD-02（字段完整性） | 全部事件（时间/主体/动作/结果/来源/审批） | 无请求 ID/trace ID；审批不记录作答者；工具参数靠 callId 关联 |
| `dengbao` | `8.1.4.3 c)` | AUD-03（防篡改） | 导出时 SHA-256 链 + Ed25519 签名 | 只证明导出后未改；需 headHash 外锚/WORM/固定公钥 |
| `iso27001` | `A.8.15` | AUD-01/02/03 | 全部事件 | 日志记录证据，不是完整 ISMS 证据 |
| `iso27001` | `A.5.33` | AUD-03/04/05 | 全部事件 + pack 链/签名 | 记录保护依赖外部存储/WORM/保留策略 |
| `soc2` | `CC7.2` | AUD-01/02/03 | 全部事件 | 监控/事件证据；不替代组织流程 |
| `soc2` | `CC7.3` | AUD-01/03 | 全部事件 | 事件评估；派生发现不导出，需人工判断 |

> 这与 enterprise 的诚实口径一致：当前产品能力下没有 `supported` 控制项；本导出只是**DSH 主机侧证据补充**，不改变 dsh-ee/DSH 产品缺口。派生 findings 与 impact 留在 incident pack（有签名），用于人工评估与复盘，不冒充审计事件。

## 6. 不映射/差异清单

- **dsh-ee 控制面审计**（登录/用户/角色/发布审核等）：不在 incident pack；需另行采集 dsh-ee `audit_logs`，按 enterprise 文档合并。
- **派生 findings/impact/risk indicators**：不进入 audit 事件；见 §1。
- **原始快照**：不进入 audit 导出；audit pack 只含脱敏事件/README/manifest/SHA256SUMS。
- **`result.summary`、`event.summary`、`event.target`（独立字段）**：audit schema 无对应字段；摘要写入 `parameters.summary`，target 写入 `tool.target/resource.id`。
- **`tool.plugin/extension/version`**：incident 工具事件未记录（插件清单事件有 name/version）；未来可从插件事件/审计补充。
- **控制面/主机元数据**：`productVersion` 取 manifest `sources.dshVersion`；主机名在 `scope.hosts` / `principal` 不展开；不自动写入 IP/token。
- **保留期类别**：incident 用 `incident-evidence`；audit 导出用 `audit-evidence`（enterprise 枚举），天数/日期/legalHold 继承。
- **`recordedAt`**：用 incident 采集时间（`manifest.generatedAt`），不是导出时间；`source.collectedAt` 同；`generatedAt` 为导出时间。
- **签名密钥**：示例/未传 `--signing-key` 时为临时密钥；生产必须固定公钥并外带 pin；`verify-audit --pubkey` 支持 pin。

## 7. 校验

```bash
# 1) 生成
node bin/dsh-ir.mjs export-audit --pack examples/incident-pack --out /tmp/audit-export \
  --signing-key /secure/keys/ir-signing.key --key-id ir-key-2026 \
  --generated-at 2026-12-15T10:05:00Z

# 2) 本仓校验器
node bin/dsh-ir.mjs verify-audit /tmp/audit-export --pubkey /secure/keys/ir-signing.pub.pem

# 3) sibling enterprise 校验器（schema/链/签名/导出文件/SHA256SUMS/controlCoverage vs mapping）
node ../enterprise/scripts/verify-pack.mjs /tmp/audit-export/manifest.json

# 4) 原始哈希
( cd /tmp/audit-export && sha256sum -c SHA256SUMS )
```

`verify-audit` 校验：enterprise schema（本仓副本）、事件链、Ed25519 签名、语义（唯一 eventId/时间窗/保留期/审批必填/工具事件必填 tool）、controlCoverage（ID 属于 AUD-01/02/03 支持集合、eventIds 存在）、export 文件哈希/大小、`events.jsonl` 与 `manifest.events` 一致、`SHA256SUMS` 覆盖、元数据/limitations。

**测试中的兼容性验证**：`tests/export-audit.test.mjs` 在 sibling `../enterprise/scripts/verify-pack.mjs` 存在时直接调用它，断言 6 项 PASS（schema/chain/signature/semantics/controlCoverage/export）+ `RESULT: VALID`；不存在时跳过并在测试诊断中说明。本轮实测结果见 `docs/VERIFICATION-2026-12-15.md`。

## 8. 同步与维护

- `schema/audit-evidence-pack.v0.1.0.schema.json` 是 sibling enterprise schema 的只读副本；若 enterprise schema 升级（版本/字段变化），需：更新副本 → 更新本映射 → 重跑 `npm test` + enterprise 校验器。
- `VALID_CONTROLS`（`lib/verify-audit.mjs` 与 `lib/export-audit.mjs`）当前仅包含 AUD-01/02/03 涉及的 7 个 controlId；若扩展 controlCoverage，先核对 `../enterprise/mapping/control-mapping.yaml` 与映射行。
- 事件 `eventId` 保持与 incident pack 一致；若未来新增事件类型，需同时更新 incident schema、audit 映射（§3/§4）与测试。
- 不修改 sibling enterprise 文件；双方独立校验，靠共享 schema/配方与测试对齐。
