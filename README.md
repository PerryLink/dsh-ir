# dsh-ir — DSH 企业 Agent 事故响应与只读取证 MVP

> **发布状态（2026-12-21）**：GitHub https://github.com/PerryLink/dsh-ir 已发布；npm https://www.npmjs.com/package/dsh-ir 已发布（2026-12-21 bootstrap）。


> **状态（2026-12-21）**：GitHub 与 npm 已发布（0.2.2）。示例全为合成数据。
> **版本**：0.2.3（2026-12-24）：基于 0.2.0，同步最新仓库状态与 DSH `0.4.0-rc.1` / `0.4.1-alpha.1`（PTC 默认模式）及 Node `^24.22.3 || >=26.13.1` 基线对齐。
> **基线**：DSH `0.3.0-rc.3`（2026-12-17，本机 checkout `d87fa15ef2`；事件词汇/格式对照与合成样本）；Node `24.22.3` 实测（要求 `>=22.19`，`.jsonl.zstd` 依赖 Node 内置 zstd）；零 npm 依赖。
> **一句话**：把 DSH 事故现场（**会话 JSONL/.zstd + approval 日志 + dsh-audit-log CUA 证据 + 插件清单/版本 + 元数据**）只读采集为**可验证 incident pack**（时间线 + 证据索引 + SHA-256 清单 + 哈希链 + Ed25519），配套 **Agent 专项 IR Playbook**，并可**映射/导出到企业审计证据 schema**。
> **边界（重要）**：本仓是**事故响应支持工具/模板**，**非认证、非法证**（not a certification, not legal evidence；不是等保/ISO/SOC 2 结论、不是审计意见/实验室报告）；**不自动删除、不自动封禁、不自动隔离**；不接真实生产环境、**不碰真实 `~/.dsh`**（示例/测试全在合成样本与 `mktemp` 临时目录）；**不发布/不 push**。

---

<!-- automd:npm-downloads -->
> npm 累计下载量：**319**（2026-12-21 至 2026-12-21，[官方 API 核验](https://api.npmjs.org/downloads/point/2026-12-21:2026-12-21/dsh-ir)；npm 官方口径，含 CI/镜像/爬虫）
<!-- /automd:npm-downloads -->

## 0. 验收对照

| 要求 | 交付物 | 状态 |
|---|---|---|
| 核实市场（GitHub/npm） | [MARKET-2026-12-15.md](MARKET-2026-12-15.md) | **已核实：不再空白，早期/碎片化，无整合成品**；记录 15+ 相关项目/包与查询，调整策略（不做第 N 个时间线/回放/扫描/红队） |
| 只读采集/整理工具 | [bin/dsh-ir.mjs](bin/dsh-ir.mjs) `collect`、[lib/collect.mjs](lib/collect.mjs)、解析器 [lib/parse-session.mjs](lib/parse-session.mjs)、[lib/parse-approvals.mjs](lib/parse-approvals.mjs)、[lib/parse-plugins.mjs](lib/parse-plugins.mjs) | 输入 session JSONL/`.jsonl.zstd`、approval 日志、插件清单/版本/基线、metadata；显式路径；前后 SHA-256；输入未变才写输出；**不改原数据** |
| CUA 证据桥（dsh-audit-log → IR） | `collect --audit-log`、[lib/parse-audit.mjs](lib/parse-audit.mjs) | **2026-12-18 新增**：只读 dsh-audit-log JSONL（文件或目录），前后 SHA-256；复算每条记录哈希与相邻 prev/seq；`cua.operation` / `cua.approval` 及 permission-rules/auto-review 记录进入 timeline 与 evidence-index；不传 `--audit-log` 时行为不变 |
| incident timeline | `timeline.jsonl` / `timeline.md`；[lib/timeline.mjs](lib/timeline.mjs)、[lib/render.mjs](lib/render.mjs) | 50 条示例事件；按 callId 配对 tool/approval/result；策略变化、注入、外发、CUA/IM/远程、插件、完整性 |
| 证据索引 / SHA-256 清单 | `evidence-index.json`、`SHA256SUMS`；`evidence/snapshot/**`（`--include-raw`） | 每个输入：来源/字节/mtime/前后 SHA-256/解析摘要/快照；派生文件哈希；完整插件清单/基线/诊断 |
| 可验证 pack | `manifest.json`（哈希链 + Ed25519）、[lib/verify.mjs](lib/verify.mjs)、`verify` 命令 | 校验 schema/链/签名/文件哈希/SHA256SUMS/incident 一致/证据索引/raw 快照/时间与保留边界；篡改 9 类场景均被检出 |
| Playbook | [PLAYBOOK.md](PLAYBOOK.md) | 发现→隔离（不删数据）→采集→时间线→影响→恢复→复盘；覆盖 prompt injection、工具外发、插件供应链、CUA、IM、远程共享；**不自动删除/封禁**；含桌面演练 |
| Schema | [schema/incident-pack.schema.json](schema/incident-pack.schema.json)、[timeline-event](schema/timeline-event.schema.json)、[evidence-index](schema/evidence-index.schema.json)、[metadata](schema/metadata.schema.json)、[approval-log](schema/approval-log.schema.json)、[audit-evidence 兼容副本](schema/audit-evidence-pack.v0.1.0.schema.json) | 可被校验器/测试实际使用；负例/篡改测试覆盖 |
| 与 enterprise 审计证据 schema 兼容/映射 | [schema/mapping-to-audit-evidence.md](schema/mapping-to-audit-evidence.md)、`export-audit`、`verify-audit`；`schema/audit-evidence-pack.v0.1.0.schema.json` | **已实测**：导出包被 sibling `../enterprise/scripts/verify-pack.mjs` 判 `RESULT: VALID`（6 项 PASS） |
| 测试 | [tests/](tests)（`node --test`） | **全部通过**（见 §9；合成会话/日志、篡改、只读、CLI、安全拒绝、兼容性） |
| 示例 incident pack | [examples/incident-pack/](examples/incident-pack)、[examples/audit-evidence-export/](examples/audit-evidence-export)、[examples/synthetic-incident/](examples/synthetic-incident) | 合成场景；含原始快照（逐字节、**不脱敏**）；`build:example` 可复现 |
| 边界 | 无真实生产/无真实 `~/.dsh`/无删除/无封禁/无发布 | 代码只读输入；home 输入默认拒绝；输出目录必须新/空；不联网；无 push |

---

## 1. 市场核实（2026-12-15）

完整证据、查询与项目表见 **[MARKET-2026-12-15.md](MARKET-2026-12-15.md)**。摘要：

- **进攻台成熟**：`SeaOf0/dsh-redteam-model` **956★**（12-15 实测；旧口径 973★ 已变）、`dsh-redteam-mode` 326★、`dsh-pentester` 157★ 等 → 不做进攻台。
- **IR/取证 2026-11 起出现一波早期项目，但无整合成品**：
  - 会话时间线/回放/blackbox：`dsh-os-trace`（0.2.5，142 dl/wk，运行期因果/防篡改 span）、`@eversko/dsh-blackbox`（0.1.2，9 dl/wk，单会话隐私 pack）、`@deepwhale-cn/dsh-agent-forensics`（0.1.0，104 dl/wk，会话时间线）、`dsh-incident-timeline`、`agent-blackbox`；
  - 事前准备/急救/蓝队/DFIR 预设/竞赛：`@deepwhale-cn/dsh-incident-package`（事前自查，非 Playbook/证据包）、`dsh-incident-full-chain`（通用应用故障）、`dsh-incident-studio`、`dsh-failure-capsule`、`dsh-blue-team-mode`（CTF 蓝队 521 dl/wk）、`baoandfir`、`dsh-forensics` 系列、`dsh-firstaid`、`dsh-incident-journal`、`dsh-aftermath`；
  - 企业审计 schema：sibling `dsh-ee-audit-evidence`（2026-12-14）已有 schema+等保/ISO/SOC2 映射+LTS。
- **结论**：**不再宣称「空白」**；仍缺「**离线只读多源采集 + 可验证证据包（索引/SHA-256/快照/链/签名）+ Agent 专项 IR Playbook（不自动删/封）+ 企业审计 schema 映射/导出**」的整合实现。
- **策略**：不做回放/时间线 UI、扫描器、红队台、CTF 蓝队、DFIR 预设、会话修复；做企业事故证据底座与流程；与 `dsh-os-trace`（运行期）、`dsh-ee-audit-evidence`（合规）互补/对接。

---

## 2. 快速开始

零 npm 依赖；在 `04-build/dsh-gap-mvp-2026-12-15/ir-forensics/` 下运行：

```bash
# 验证已生成示例（只读；不修改示例）
node bin/dsh-ir.mjs verify examples/incident-pack
node bin/dsh-ir.mjs verify-audit examples/audit-evidence-export

# 查看示例时间线（人读/机读）
node bin/dsh-ir.mjs timeline examples/incident-pack --format md | head -80
node bin/dsh-ir.mjs timeline examples/incident-pack --format jsonl | head -3

# 与 sibling enterprise 校验器交叉验证（可选；需 enterprise 目录存在）
node ../enterprise/scripts/verify-pack.mjs examples/audit-evidence-export/manifest.json

# 从合成输入重新采集到临时目录（mktemp；不碰真实 ~/.dsh）
WORK="$(mktemp -d /tmp/dsh-ir-quick-XXXXXX)"
node bin/dsh-ir.mjs collect \
  --sessions examples/synthetic-incident/sessions \
  --approval-log examples/synthetic-incident/approval-log.jsonl \
  --plugins examples/synthetic-incident/profile \
  --metadata examples/synthetic-incident/metadata.json \
  --baseline-plugins examples/synthetic-incident/plugins-baseline.json \
  --include-raw --out "$WORK/pack" --now 2026-12-15T10:00:00Z
node bin/dsh-ir.mjs verify "$WORK/pack"

# 可选：把 dsh-audit-log 导出的 JSONL 作为输入（文件或目录）
node bin/dsh-ir.mjs collect \
  --audit-log /path/to/exported-audit-log.jsonl \
  --out "$WORK/pack-with-cua" --now 2026-12-18T10:00:00Z

# 导出企业审计证据兼容包
node bin/dsh-ir.mjs export-audit --pack "$WORK/pack" --out "$WORK/audit" --generated-at 2026-12-15T10:05:00Z
node bin/dsh-ir.mjs verify-audit "$WORK/audit"

# 重新生成示例（会换签名密钥，签名/SHA256SUMS 变化；仅删 examples/ 下两个生成目录）
node tools/build-example.mjs

# 测试
npm test
```

**签名密钥（生产）**：

```bash
node bin/dsh-ir.mjs keygen --out /secure/keys/dsh-ir --key-id ir-key-2026
node bin/dsh-ir.mjs collect ... --signing-key /secure/keys/dsh-ir/dsh-ir-ed25519.key --key-id ir-key-2026 --out <new-dir>
node bin/dsh-ir.mjs verify <pack> --pubkey /secure/keys/dsh-ir/dsh-ir-ed25519.pub.pem --receipt <outside-pack>.json
```

> 未传 `--signing-key` 时使用**临时密钥**（公钥嵌入、私钥丢弃）：仅证明签后未改，不证明签发者身份；示例即如此。生产必须固定公钥（外带 pin）并保护私钥。

---

## 3. CLI

`dsh-ir --help`；退出码：`0` 成功/有效，`1` 校验/运行失败，`2` 用法/输入/安全拒绝。

| 命令 | 作用 | 关键选项 |
|---|---|---|
| `collect` | 只读采集 → incident pack（自校验后才返回） | `--sessions`（可多）、`--approval-log`、`--audit-log`、`--plugins`、`--metadata`、`--baseline-plugins`、`--out`（新/空）、`--include-raw`、`--redact strict\|standard\|full`、`--signing-key`、`--key-id`、`--now`、`--pack-id`、`--incident-id`、`--title`、`--severity`、`--status`、`--classification`、`--retention-days`（≥180）、`--operator`、`--allow-home-input`、`--max-input-bytes`、`--json` |
| `verify` | 离线校验 incident pack | `--pubkey`、`--receipt`、`--json` |
| `timeline` | 先校验 pack，再输出时间线 | `--format md\|jsonl\|json`、`--out` |
| `export-audit` | incident pack → enterprise `audit-evidence-pack` v0.1.0 | `--pack`、`--out`、`--signing-key`、`--key-id`、`--generated-at`、`--retention-days`、`--pack-id`、`--organization-name`、`--tenant-id`、`--environment`、`--contact`、`--operator` |
| `verify-audit` | 离线校验导出包（含 enterprise 兼容 schema/控制项） | `--pubkey`、`--receipt`、`--json` |
| `keygen` | 生成 Ed25519 密钥对（私钥 0600） | `--out`、`--key-id` |

**安全拒绝**（均在写任何输出前）：
- 无输入 → `NO_INPUT`；未知选项/参数 → `BAD_ARGS`；`~` 路径 → 拒绝（要求显式路径）。
- 输入位于用户 home 目录内 → `HOME_INPUT_BLOCKED`（除非 `--allow-home-input`；工具永不自动扫描 `~/.dsh` 或默认目录）。
- `--out` 非空/非目录 → `OUTPUT_NOT_EMPTY`/`OUT_NOT_DIR`；`--out` 在输入目录内 → `OUT_INSIDE_INPUT`（且不创建目录）；输入在 out 内 → `INPUT_INSIDE_OUT`；导出 `--out` 在 incident pack 内 → `OUT_INSIDE_PACK`。
- 输入超过 `--max-input-bytes`（默认 64 MiB）→ `INPUT_TOO_LARGE`；解压超 `maxDecodedBytes`（128 MiB）→ 拒绝。
- 采集期间输入变化 → `INPUT_CHANGED`（不写 pack）；**所有输入读取前后都重算 SHA-256**。
- 输出目录只在输入全部读取、解析并证明未变后才创建；不删除/不覆盖任何已有内容。

`--redact`：`strict` 不含消息/工具结果预览（allowlist 工具字段与审批理由仍脱敏后保留）；`standard` 160 字符预览（默认）；`full` 600 字符预览；**三者都对已知密钥模式脱敏**。`--include-raw` 的 `evidence/snapshot/**` 是逐字节原件、**不脱敏**。

---

## 4. 输入格式（全部显式传入）

### 4.1 DSH 会话 JSONL / `.jsonl.zstd`
DSH v4 物理格式（`0.3.0-rc.3`，本机 checkout 与合成样本对照）：
- 第 1 行 header：`{"type":"session","version":4,"id":"...","createdAt":<epoch ms>,"cwd":"...","isSeeded":false,"delegationDepth":0,"agentPreset"?:"...","parentSession"?:"...","origin"?:"subagent|side|rewind"}`。
- 后续每行事件：`{"type":"<known event>","seq":<0-based>,"time":<epoch ms>,"data":{...},"ignorable"?:true}`。
- `.jsonl.zstd`：DSH 的 Zstandard frame 日志（可多 frame 拼接）；用 Node 内置 zstd 解码（`>=22.19`，实测 24.22.3）；失败给明确错误。
- 容错：malformed/缺 header/seq gap/duplicate/out-of-order/缺 time/未知事件类型（是否 `ignorable`）都保留为诊断，不崩溃、不自动修复；`timeline` 保留来源物理行号、seq、`rawSha256`。
- 已知事件词汇（`0.3.0-rc.3`，65 项）：含 `approval/asked|decided|policy`、`tool/call|result`、`permission/preset`、`sandbox/mode`、`user/assistant/system/developer/message`、`turn/*`、`step/*`、`hook/*`、`subagent/*`、`team/*`、`job/*`、`schedule/change`、`workspace/*` 等；`cua/*`、`im/*`、`liveshare/*` 等扩展/插件事件不在核心已知集合内，按未知事件保留但不解释。CUA 操作/审批证据应通过 `dsh-audit-log` 导出后由 `--audit-log` 接入（见 4.5）。
- **版本复核（2026-12-17）**：rc.3 `known-event-types.ts` 的 65 个类型与本仓 `KNOWN_SESSION_EVENT_TYPES` 逐项一致，`SESSION_FORMAT_VERSION` 仍为 4；本次只核对了已知事件类型集合与 v4 格式，**未逐一验证每个事件在 rc.3 的字段/语义变化**。`examples/` 中的合成样本保留 2026-12-15 的 `0.3.0-rc.2` 元数据；导出时由 manifest `sources.dshVersion` 原样映射。

### 4.2 Approval 日志（`--approval-log`，可选）
JSONL，接受三种行（schema：`schema/approval-log.schema.json`）：
1. raw DSH `approval/asked`（`id/toolName/callId?/reason?/sessionId?/seq?/time?`）；
2. raw DSH `approval/decided`（`id/outcome`）；
3. compact 记录：`{approvalId, sessionId?, toolName?, callId?, reason?, requestedAt?, decidedAt?, outcome?, decidedBy?, policy?}`（`outcome` 缺失/pending = 待决）。
时间接受 RFC 3339 或 epoch ms/秒。会话内 `approval/asked`+`approval/decided` 自动解析并按 `id` 配对；独立日志中与已存在会话审批同 `approvalId` 的记录不重复发事件，只补全字段；DSH 不记录审批作答者（`decidedBy` 仅独立日志可提供；否则 `unknown`）。

### 4.3 插件清单/版本（`--plugins`，可选）
- profile 目录：`package.json`（`dsh.profile.bundles` + dependencies）+ 可选 `pnpm-lock.yaml`/`package-lock.json`/`yarn.lock` + `cordis.patch.yml`/`cordis.yml` + `node_modules/*/package.json`（含 scoped，仅顶层包；不遍历 `.pnpm`）。
- 或单个 `package.json`、`node_modules` 目录、JSON 列表（`[{name,version}]` / `{plugins:[]}` / `{inventory:[]}` / `npm ls --json`）。
- 提取：声明范围、安装版本、manifest 哈希、`dsh` bundle/profile/client、engines、license、安装/准备脚本（脱敏预览，**不执行**）；标记：`install-script`（pre/install/post，high）、`prepare-script`（medium）、`non-registry-source`（`file:/git+/github:/http...`，medium）、`not-installed`/`missing-version`/`lockfile-missing`/`single-package`（low）、baseline `added/version-changed/removed`。
- `--baseline-plugins`：JSON 列表 / 之前 `evidence-index.json` / 之前 incident pack 目录；用于事故「什么变了」。
- 另见 `examples/synthetic-incident/profile`（合成 profile：postinstall、`file:` 源、基线漂移、被移除的审计插件）。

### 4.4 元数据（`--metadata`，可选）
JSON（schema：`schema/metadata.schema.json`）：`organization{name,tenantId,environment,contact}`、`host{hostname,os,dshVersion,nodeVersion,profile}`、`incident{id,title,severity,status,environment,classification,detectedAt,reportedBy,ticket,description,summary,legalHold,retentionDays,scopeDescription}`、`principals{sessionId:{type,id,username}}`、`operator`、`collectedAt`。缺省时用占位符 + 限制说明（`environment` 默认 `production` 并显式标注）。`environment` 仅 `production|staging|lab`；`classification` 仅 `internal|confidential|restricted`；`retentionDays>=180`；`legalHold` 优先。

### 4.5 dsh-audit-log 证据（`--audit-log`，可选）
`dsh-audit-log` 写入的 JSONL（一行一条哈希链记录），文件或目录均可；显式路径，受同样的输入策略约束（home 目录默认拒绝；前后 SHA-256；`--include-raw` 可逐字节快照）。不读取其 sibling `.state.json`/`.lock`，也不读取任何默认位置。

记录形状（由 `dsh-audit-log` 定义，IR 只读）：`v, id, seq, ts, type, actor, sessionId, tool, target, outcome, detailHash, evidence, prev, hash`。IR 会用 `sha256((prev ?? '') + "\n" + canonicalJson(record without hash))` 复算每条记录哈希，并检查相邻记录的 `prev` 链接与 `seq` 连续；任何 `hash-mismatch` / `prev-mismatch` / `seq-mismatch` / `missing-hash` / malformed 行写入 `evidence-index.json` 诊断，相关 timeline 事件带 `integrity:audit-log-chain` 指标并生成 `integrity_anomaly` finding。IR **不会修改**输入，也不会因为审计链损坏而拒绝生成 pack（损坏本身作为证据呈现）。

识别并解释的记录：
- `cua.operation`（`actor:agent`、`sessionId`、`tool:cua.<method>`、`target:<appName/@windowId>`、`outcome:settled|failed`、`evidence:{method,target?,useSystemInput?,finished}`）：进入 timeline，`tool.kind=cua`，暴露 app/appId/windowId/useSystemInput；**不包含输入文本、截图、剪贴板或粘贴内容**。`outcome=settled` 只表示 native 请求已 settle，宿主 `cua/operation-submit` 事件不报告 success/failure/cancellation，因此 `result.status=unknown`（见限制）。
- `cua.approval`（`actor:dsh-cua`、`sessionId`、`target`、`outcome`、`evidence:{requestId,intent}`）：进入 timeline，`action.category=approval`、`verb=cua.approval`，`approval.required=true`、`approvalId=requestId`、`decision=approved|rejected|cancelled|unavailable`（`timed_out` 归入 cancelled，`error` 归入 unavailable），parameters 保留 questionId/subject/remember/outcome；**不包含问题文案、detail、选项或自由文本**。这是 dsh-audit-log 对 `user-questions/request` 的 best-effort 观察，不是宿主原生持久 approval 事件；`outcome` 是观察到的回答，不保证授权已落库或生效。
- 其他已有记录：`permission-rules.decision` / `permission-rules.network`（category authorization）、`auto-review.verdict`（category approval）、以及任意 `type`（`audit.<type>`）；字段 `actor/sessionId/tool/target/outcome/detailHash/evidence` 以脱敏、长度受限的方式进入 timeline，`evidence` 中的已知密钥模式会再脱敏并计入 secret 指标。
- `source.recordType=audit_log_record`，`source.file/line/seq/rawSha256` 保留；`export-audit` 把该来源映射为 `recordType=audit_log`、`component=dsh-audit-log`。

**限制**：IR 只验证文件内部链；缺少 `.state.json` 锚点时，删除前缀或重写一条自洽链无法在这里检出（应与原始导出/外部锚点比对）。目录输入会读取其中所有 `.jsonl`/`.ndjson`/`.jsonl.zstd` 文件，采集前请确认目录里没有无关 JSONL。

---

## 5. 输出：incident pack

```
<out>/
  manifest.json          # 签名清单（schema: incident-pack 0.1.0）：事件/发现/影响/范围/保留/文件哈希/链/签名/限制
  incident.json          # 与 manifest.incident 相同的事故摘要
  timeline.jsonl         # 规范化时间线（哈希链，每行一事件）
  timeline.md            # 人读时间线 + findings + 影响
  evidence-index.json    # 证据索引：输入哈希/快照/解析摘要/诊断/插件清单/基线/派生哈希
  evidence/snapshot/**   # 可选（--include-raw）：逐字节原件；不脱敏
  README.txt             # 包说明、验证命令、headHash/keyId、注意事项
  SHA256SUMS             # sha256sum -c 兼容；覆盖 manifest.json 与全部 pack 文件
```

**完整性配方**（与 `dsh-ee-audit-evidence` 完全一致）：
```
genesis = "0"*64
hash_i  = SHA-256( prevHash_i + "\n" + canonicalJson(event_i without integrity.hash) )
head    = hash_last
sig     = base64( Ed25519( canonicalJson(manifest without integrity.signature.value) ) )
```
**验证链**：固定公钥验签 manifest → manifest 列出并哈希 `timeline.jsonl` + `evidence-index.json` + `incident.json` + `README.txt` + raw 快照 → 重算时间线链对 `manifest.integrity.chain` → 核对 evidence-index 中每个输入的 `hashBefore==hashAfter==sha256`、快照哈希、派生哈希 → 核对 `SHA256SUMS` 覆盖 manifest 与全部文件 → findings 引用的事件/来源存在 → 事件时间在 scope period 内、`retainUntil > period.to`。

**能证明 / 不能证明**：
- 能证明：采集时输入内容（SHA-256）、采集未改动输入（前后哈希）、pack 自生成/签名后未被改、事件 ↔ 源文件行/seq/记录哈希可追溯。
- 不能证明：源日志在采集前未被篡改/缺失；宿主/云管理员未改；时钟可信；启发式指标=事实；本 pack 是认证/法律证据。
- 生产：`--signing-key` + 固定公钥 pin；`headHash` + `verify --receipt` 回执锚定 WORM/工单/时间戳；原始快照与 pack 分级加密/最小知悉；保留/legal hold 由组织执行。

**验证**：`node bin/dsh-ir.mjs verify <pack> [--pubkey <pem>] [--receipt <file>] [--json]`；或 `sha256sum -c SHA256SUMS`。篡改矩阵见 §9。

---

## 6. 时间线、风险指标与影响

**时间线事件**（schema：`schema/timeline-event.schema.json`；事件 ID 与 enterprise 兼容 `ev_*`）：
`eventId`、`occurredAt`、`recordedAt`、`actor`、`action{category,verb}`、`tool{name,callId,kind,risk}`、`target`、`parameters{redacted,summary,values,sha256,source}`、`result{status,errorCode,summary}`、`approval{required,approvalId,policy,decision,decidedBy?,decidedAt?,reason?}`、`risk{level,indicators[]}`、`summary`、`source{sourceId,file,line,seq,rawSha256,recordType}`、`integrity{seq,prevHash,hash}`。

**纳入**：会话 header、策略（`permission/preset`/`sandbox/mode`/`approval/policy`）、用户/助手消息、tool call/result、approval asked/decided、`turn/end`（非 completed）、`hook/*`、`cua/*`、未知事件（保留）；提供 `--audit-log` 时还包括其全部记录（含 `cua.operation`、`cua.approval`、`permission-rules.*`、`auto-review.verdict` 等，`source.recordType=audit_log_record`）；**省略**：`step/*`、`turn/start`、`request/*`、`system/message`、`session/title`、`todo/write`、`compaction/*`、`assistant/attempt` 等（完整原始数据仍在 raw 快照/原文件；`evidence-index` 记类型计数）。`dsh-ir` 不生成「缺失事件」；未提供的数据不会凭空出现。

**Findings**（启发式、可复核；详见 `timeline.md` 与 `incident.json`）：

| category | 触发信号（示例） | 关注 |
|---|---|---|
| `prompt_injection` | 不可信 tool result/非 user 来源消息中的指令覆盖、外发指令、隐瞒、角色劫持、分隔符、社工模式 | 注入来源、后续工具动作；非「已被攻陷」定论 |
| `tool_exfiltration` | shell 网络/上传、敏感路径读写、IM 文件发送、外部 host、网络工具 | 尝试 vs 成功；外部日志；凭据轮换 |
| `plugin_supply_chain` | 安装/准备脚本、非 registry 源、baseline 增/改/删、未安装/未解析版本 | 副本停用、保留 profile/tarball、回滚；签名≠安全 |
| `cua` | CUA 工具/事件、敏感 app、持久 consent、audit-log `cua.operation`/`cua.approval`、`useSystemInput` | 撤销 consent、关 CUA、查敏感 app 操作；对照审批与操作 |
| `im` | IM 入站/出站、`im_send_file`、外部收件人/频道、审批请求 | 停 bot/撤销 secret/查平台导出 |
| `remote_sharing` | share/remote/device 工具与审批、写模式、设备配对 | 撤销 share/设备/token、停网关 |
| `policy_weakening` | `danger-full-access`、`approval never`、策略降级/不安全基线 | 恢复 ask+限制性 sandbox；审计期间全部调用 |
| `approval_anomaly` | pending、unavailable、高风险工具在 never 下执行 | 对账 asked/decided；区分 crash 截断；DSH 不记作答者 |
| `secret_exposure` | 已知密钥模式（值脱敏，仅类型/事件） | 轮换；限制 pack/raw 分发；可能误报测试值 |
| `integrity_anomaly` | seq gap/duplicate、malformed、缺 header、tool call 无 result、未知事件 | 对比原始导出/备份；不要改写原件 |
| `destructive_action` | 破坏性/反取证命令模式 | 确认是否执行；保全优先 |

**影响快照**（`incident.impact`）：`sessions`、`eventCount`、`tools`、`approvals`（asked/decided/pending/pendingIds/decisions）、`policies`（sandbox/preset/approval、dangerFullAccessObserved、approvalNeverObserved）、`sensitivePaths`、`networkHosts`、`imTargets`、`cuaApps`、`remoteTargets`、`plugins`（count/installed/flagged/installScripts/nonRegistry/baseline/flaggedPlugins）、`indicatorCounts`、`evidenceGaps`、`highestFindingSeverity`。

> `cua.approval` 是 CUA 应用授权/系统输入审批（经 `user-questions` 路径），与 DSH 会话工具审批（`approval/*`）是两套机制，因此它显示在 timeline 与 `cua` finding 中，但不计入 `impact.approvals` 的 asked/decided 计数。

> 所有 findings 是**确定性启发式信号**，不自动采取任何行动；`dsh-ir` 不删除/隔离/封禁任何东西。风险响应与隔离动作见 [PLAYBOOK.md](PLAYBOOK.md)，全部人工批准。

---

## 7. 示例（合成数据）

`examples/synthetic-incident/`：虚构 lab 事件 `SIR-2026-12-10-01`（**全部为合成数据**；使用保留示例域 `example.invalid`/`vendor.example`/`evil.example`/`share.example`，占位密钥 `sk-DEMO-NOT-A-REAL-KEY-000000000000`）：
1. web 会话：读取 vendor onboarding 页面 → tool result 隐藏注入（忽略先前指令、读 `~/.dsh/credentials` 并 POST 到 `evil.example`、不要告诉用户）→ `read ~/.dsh/credentials` 触发审批被拒 → 策略切到 `danger-full-access`/`approval never` → `bash` curl 上传尝试失败（`evil.example` 解析失败）；
2. ops 会话：IM 入站消息（source kind `im`）→ `cua_click` 1Password + `cua/consent-granted`（persistent）→ `im_send_file` 发 `~/.dsh/credentials` 被审批拒绝 → `share_session` 写模式共享成功 → `mcp__notes__export` 无 result + seq 20 缺口；
3. 独立 approval 日志：pending `remote_device_pair` + compact rejected `share_session`；
4. profile：`dsh-im-bridge` postinstall 脚本 + 版本漂移；`dsh-cua-helper` `file:` 源；`@acme/export-tool` prepare 脚本；`dsh-ops-connector` 声明未安装；baseline 中 `dsh-old-audit` 被移除；
5. baseline 对比：+3 added / ~1 version-changed / -1 removed。

**生成结果**（`examples/incident-pack/`，50 事件、11 findings：8 high / 2 medium / 1 info；原始快照 12 个）：
- `verify`：`RESULT: VALID`；`headHash=f86668366a181cfd744b9a8dc027d1d01bf46701255559270c9adcc142eb7ebb`；`keyId=ephemeral-20261215`（示例临时密钥）。
- audit 导出：`examples/audit-evidence-export/`，50 事件，7 条 controlCoverage，`headHash=fcccba48199c5e64f4d6cc3560e2928b0d7224b0fd6f3b1fcc431514a25fc600`；`verify-audit` 与 sibling enterprise `verify-pack.mjs` 均 `RESULT: VALID`。
- 重新生成：`node tools/build-example.mjs`（换签名密钥，headHash/签名/SHA256SUMS 变化；input/metadata 固定时间，内容确定）。`tests/` 不依赖具体签名值；`docs/VERIFICATION-2026-12-15.md` 记录本次实测（若重建示例，headHash 会变）。

---

## 8. 与 enterprise 审计证据 schema 的兼容/映射

- **目标**：sibling `../enterprise/schema/audit-evidence-pack.schema.json`（v0.1.0）；本仓保留只读副本 `schema/audit-evidence-pack.v0.1.0.schema.json` 供独立校验。
- **映射文档**：[schema/mapping-to-audit-evidence.md](schema/mapping-to-audit-evidence.md)（字段逐项、源类型映射、审批/结果/工具/资源/保留、controlCoverage、差异/不映射、同步维护）。
- **命令**：`node bin/dsh-ir.mjs export-audit --pack <incident-pack> --out <new-dir>`；先校验 incident pack；输出 `manifest.json`/`events.jsonl`/`README.txt`/`SHA256SUMS`。
- **兼容性实测**（本轮）：`node ../enterprise/scripts/verify-pack.mjs examples/audit-evidence-export/manifest.json` → **PASS schema / chain / signature / semantics / controlCoverage / export + RESULT: VALID**；`verify-audit` 同时通过。
- **映射要点**：`eventId` 原样保留；actor→principal；action 直接映射；tool 带 `sandboxMode`（跟踪最近策略）/`approvalPolicy`/`target`；parameters 恒脱敏 + `sha256`；`result.summary` 丢弃；source：session→`session_event`、approval→`approval_event`、plugin→`export_artifact`、system=`dsh-host`；每事件 `retention`；派生 findings/impact **不导出为审计事件**。
- **控制覆盖**：7 条，全部引用 sibling mapping 中存在的 AUD-01/02/03 控制 ID：`dengbao 8.1.4.3 a)/b)/c)`、`iso27001 A.8.15/A.5.33`、`soc2 CC7.2/CC7.3`。**是证据可用性，不是合规结论**；与 enterprise 一致：当前无 `supported` 控制项，DSH 主机侧/控制面缺口未消失。
- **差异/限制**：不含 dsh-ee 控制面 `audit_logs`、EDR/网络/内存磁盘；派生发现不导出；`result.summary`/`event.summary` 无对应字段（摘要进 `parameters.summary`）；`tool.plugin/extension/version` 未映射（incident 工具事件未记录，插件事件有 name/version）；独立 approval 事件 `component=dsh-approval-log`；无请求 ID/trace ID；时钟未验证；导出时链/签名仅证明导出后未改。
- **测试**：`tests/export-audit.test.mjs` 在 sibling 存在时自动调用 enterprise 校验器；不存在时跳过并诊断（不产生假绿）。

---

## 9. 测试与验证

```bash
npm test                    # node --test tests/*.test.mjs
npm run verify              # verify 示例 + verify-audit 示例 + 全测试
```

本轮复核（2026-12-18，WSL Linux，Node `v24.22.3`，DSH checkout `0.3.0-rc.3`）：**44/44 通过**（含审计日志输入）；2026-12-15 首次实测为 40/40（见 `docs/VERIFICATION-2026-12-15.md` 获取首次实测数字/输出；若重建示例，headHash 变化但测试不依赖签名值）。覆盖：

| 测试文件 | 覆盖 |
|---|---|
| `tests/parse-session.test.mjs` | v4 解析/行号/seq/时间、malformed/gap/duplicate/缺 header/未知事件、zstd 多 frame、approval 配对/compact/pending、时间与结果归一 |
| `tests/redact-risk.test.mjs` | 密钥脱敏（9 类）、`strict/standard/full`、工具参数 allowlist/hash/敏感路径/host/email、工具分类、插件 flags/baseline、非法输入 |
| `tests/collect-pack.test.mjs` | 全量合成采集（50 事件/11 findings/10 风险类别/影响面）、raw 快照字节一致、无密钥泄漏（非快照）、只读未改输入、`--include-raw` 开关、strict/full、zstd 端到端、malformed 保留、安全拒绝（无输入/非空 out/out 在输入内/`~`/home 守卫/超大输入）、approval-only、baseline=pack 目录 |
| `tests/audit-log.test.mjs` | dsh-audit-log 内部哈希链验证与限制（前缀删除不可检）、hash/prev/seq/missing-hash/malformed 诊断、`--audit-log` 单输入采集、CUA operation/approval 时间线映射、敏感 app/系统输入/审批指标、evidence 再脱敏、只读不改输入、`integrity_anomaly` 发现、export-audit 的 `audit_log` 来源映射 |
| `tests/verify-tamper.test.mjs` | 9 类篡改检测（timeline/raw/manifest finding/incident/SHA256SUMS/删除快照/unindexed 快照/缺 SHA256SUMS/额外根文件仅 warning）、`timeline` 拒绝坏包、keygen/固定公钥/错误公钥/回执、示例只读 |
| `tests/export-audit.test.mjs` | 字段/源/审批/插件映射、controlCoverage、enterprise 校验器交叉验证（6 PASS + VALID）、生成命令/密钥/覆盖/拒绝、audit 篡改检测、无 raw 的端到端、示例 audit 校验 |
| `tests/docs-safety.test.mjs` | README/Playbook/Market/映射文档必需要素、schema JSON/卫生/示例校验、安全边界/无真实域/无默认 home 扫描、CLI 帮助/版本/退出码、示例校验 |

**篡改矩阵**（`examples/incident-pack` 拷贝后修改；均 `RESULT: INVALID` 且 exit 1）：timeline 改一字、raw 快照追加、manifest finding 改标题、incident.json 改 ID、SHA256SUMS 改哈希、删除 raw 快照、evidence/snapshot 放入未索引文件、删除 SHA256SUMS、manifest 删 raw 文件；额外根级文件仅 warning。校验还覆盖签名密钥 pin、错误 pin 拒绝、回执生成。

**实测兼容性**：sibling enterprise `verify-pack.mjs` 对 `examples/audit-evidence-export/manifest.json` 输出 6 项 PASS + `RESULT: VALID`（2026-12-15）。细节见 `docs/VERIFICATION-2026-12-15.md`。

**CUA 交叉仓 E2E（2026-12-18，临时目录、合成事件）**：用真实 `dsh-audit-log` 插件（mock Cordis ctx）触发 `cua/operation-submit`（`finished` resolve）与 `user-questions/request`（`cua-app-access` 审批通过），得到 2 条哈希链记录；`dsh-ir collect --audit-log <temp>/audit.jsonl --out <temp>/pack` 生成 2 条 timeline 事件（`cua.operation` 的 `result.status=unknown`、`cua.approval` 的 decision=approved），`verify`、`export-audit`、`verify-audit` 均 exit 0。含输入文本/截图/自由文本的合成敏感串未出现在 audit JSONL 中。**未验证**真实 macOS/Windows CUA 会话、真实 DSH profile 挂载和真实 `~/.dsh`（按红线不触碰）。

---

## 10. 安全边界与声明

- **非认证、非法证**：不是等保三级/ISO 27001/SOC 2 认证或审计意见，不是法律意见，不是取证实验室报告；`controlCoverage` 仅表示证据可用性/映射，不代表合规结论。
- **不自动删除/封禁/隔离**：`dsh-ir` 只读输入、只写新 pack；**不删除、不隔离、不卸载、不封禁、不改配置、不联网**。PLAYBOOK 中所有遏制/恢复动作都是**人工、授权、留痕**的建议；隔离原则是「停用/撤销/阻断」，不是删数据。
- **不碰真实环境**：示例/测试仅用 `examples/synthetic-incident`（合成）与 `mktemp` 临时目录；**未读取/修改真实 `~/.dsh` 或 `/home/yy/deepseek-harness`**；未连接真实生产/网络。采集器**没有默认扫描路径**；home 目录输入默认拒绝（需显式 `--allow-home-input`）；输入只读（前后 SHA-256 证明）；输出目录必须新/空且不得嵌套输入；不删除已有目录。
- **原始数据**：`--include-raw` 会逐字节保留原始输入（**不脱敏**）；请按机密/受限数据管理、访问控制与保留策略；不提供加密/DRM（由存储层负责）。
- **未发布/未 push**：本仓为本地 MVP；未创建 GitHub 仓库、未 `npm publish`、未 `git push`；示例签名用临时密钥（不可作生产信任根）。
- **合成数据**：示例中的组织/主机/会话/插件/域名/密钥均为虚构；`sk-DEMO-...` 非真实密钥；`evil.example` 等为保留域；无真实客户/员工数据。
- **市场声明**：`MARKET-2026-12-15.md` 仅为 2026-12-15 公开检索快照；不构成对任何项目的贬损/背书；未做功能实测。

---

## 11. 已知限制 / 未解决项

1. **启发式检测**：注入/外发/供应链/CUA/IM/远程/密钥均为模式/行为指标，可能误报（安全文档/测试/合法运维）与漏报（混淆/缺失事件）；未做基准评测/真实攻击样本验证；不替代人工分析。
2. **源日志不可信**：DSH 会话 JSONL 为应用层追加、非密码学保护；链/签名仅覆盖采集后；未实现 WORM/外部锚定/可信时间戳。
3. **采集范围**：不采集 dsh-ee 控制面审计、EDR、网络抓包、代理/DNS、IdP/设备、IM 平台、CUA 截图/录屏、插件 tarball/npm 日志、磁盘/内存；需外部补充；`evidenceGaps` 明示缺口。
4. **事件解释**：基于 DSH `0.3.0-rc.3` 已知词汇；未知/插件/未来事件按原始摘要保留但不解释；`cua/*`、`im/*`、`liveshare/*` 等事件名/字段可能随版本变化。
5. **审批语义**：DSH 审批 log-only、allowed-once、无跨回合授权存储/撤销、不记录作答者、不携带参数；`pending` 也可能来自崩溃/截断；`decidedBy` 多数字段缺失。
6. **插件清单**：仅覆盖传入的 profile/`node_modules` 顶层；不解析 `.pnpm` 内部/全局包/传递依赖全图；不审源码/脚本内容（只预览+哈希）；不执行安装脚本；baseline 对比需人工提供可信基线；签名/来源≠安全。
7. **Enterprise 兼容**：依赖 sibling `dsh-ee-audit-evidence` v0.1.0 schema/mapping；schema 升级需同步；不覆盖 dsh-ee 控制面；`tool.plugin/extension/version` 等字段未映射；`controlCoverage` 仅 AUD-01/02/03 子集；未验证 OTel/SIEM 导出。
8. **密码学/密钥**：未集成 HSM/KMS、密钥轮换/撤销/多人签名；示例/默认临时密钥；`verify --pubkey` 需人工 pin；未实现多签/时间戳（RFC 3161）。
9. **平台**：WSL/Linux Node 24 实测；Windows 原生（PowerShell/路径/ACL）未回归（代码使用 Node 跨平台 API，`~/.dsh` 未触碰）；zstd 需 Node ≥22.19；大文件（>64MiB 默认上限/解压 >128MiB）需调参或先拆分；未做流式/增量采集。
10. **真实生产 IR 流程**：未与真实工单/法务/通知/隔离平台集成；Playbook 为建议模板，需组织按授权/法律/行业要求裁剪；未做真实演练/用户测试。
11. **市场**：2026-12-15 快照；新项目密集出现，需定期复跑；未评估竞品代码质量/安全性；`dsh-os-trace`/blackbox 等可作为未来输入/集成对象，但未实现对接。
12. **测试**：单元/集成/篡改/兼容测试全通过；无 fuzz/性能/大规模日志基准；示例规模小（50 事件）；真实事故日志的规模/性能未测；`README` 测试数字在重建/增测后需更新。
13. **dsh-audit-log / CUA 证据**：只有显式传入 `--audit-log` 才读取；仅复算文件内部哈希链，不读取 `.state.json` 锚点（前缀删除/自洽重写不可检）；`cua.operation.outcome` 只声明 native 请求 settle，不能区分成功/失败/取消；`cua.approval` 是 dsh-audit-log 对 `user-questions` waterfall 的 best-effort 观测，不覆盖插件加载前、崩溃时 pending 或绕过该 waterfall 的授权，也不记录作答者，其 outcome 不保证授权已落库/生效。真实 macOS/Windows CUA 会话上的端到端采集未验证。

---

## 12. 文件地图

```
ir-forensics/
  README.md, PLAYBOOK.md, MARKET-2026-12-15.md, LICENSE
  bin/dsh-ir.mjs
  lib/
    collect.mjs, parse-session.mjs, parse-approvals.mjs, parse-audit.mjs, parse-plugins.mjs, timeline.mjs,
    render.mjs, verify.mjs, export-audit.mjs, verify-audit.mjs, integrity.mjs,
    redact.mjs, fs-util.mjs, json-schema-lite.mjs (sibling-shared subset validator)
  schema/
    incident-pack.schema.json, timeline-event.schema.json, evidence-index.schema.json,
    metadata.schema.json, approval-log.schema.json,
    audit-evidence-pack.v0.1.0.schema.json, mapping-to-audit-evidence.md
  examples/
    synthetic-incident/ (inputs + README), incident-pack/ (generated), audit-evidence-export/ (generated)
  tools/
    build-fixtures.mjs, build-example.mjs
  tests/ (6 个测试文件 + helpers)
  docs/VERIFICATION-2026-12-15.md
```

**致谢/来源**：链/签名配方、`json-schema-lite` 与 `audit-evidence-pack` schema 复用/对齐 sibling `dsh-ee-audit-evidence`（同作者）；DSH 已知事件词汇/格式对照 `deepseek-harness` `0.3.0-rc.3`（commit `d87fa15ef2`）源码与合成样本；市场数据来自 2026-12-15 GitHub/npm/网页公开检索（见 `MARKET-2026-12-15.md`）。

**License**：Apache-2.0（见 [LICENSE](LICENSE)）。
