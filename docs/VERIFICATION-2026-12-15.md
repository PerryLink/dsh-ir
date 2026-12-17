# 验证证据（2026-12-15）

> **2026-12-17 复核（DSH `0.3.0-rc.3`）**：`npm test` 40/40 通过；`known-event-types.ts` 的 65 个已知事件类型与 rc.2 一致，`SESSION_FORMAT_VERSION` 仍为 4。本文其余数字/哈希为 2026-12-15 在 rc.2 上生成的合成示例记录，未重新生成。

> 本文件记录 `dsh-ir` MVP 在本机的实际验证结果（非认证/非法证；示例为合成数据；未触碰真实 `~/.dsh` 或 `/home/yy/deepseek-harness`；未发布/未 push）。
> 环境：WSL2 Linux，Node `v24.22.3`，工作目录 `04-build/dsh-gap-mvp-2026-12-15/ir-forensics/`；日期 2026-12-15（Asia/Shanghai）。
> 注意：示例用临时签名密钥；`node tools/build-example.mjs` 重建会改变签名/SHA256SUMS，且若时间线策略/指标变更会改变 `headHash`。以下为本次生成的实测值。

## 1. 回归测试

```bash
node --test tests/*.test.mjs
```

结果：**40 tests / 40 pass / 0 fail**，耗时约 11 秒（`tests/` 6 个测试文件：parse-session、redact-risk、collect-pack、verify-tamper、export-audit、docs-safety；全部使用合成输入与 `mktemp` 临时目录）。

覆盖摘要：

| 文件 | 要点 |
|---|---|
| `tests/parse-session.test.mjs` | DSH v4 解析、行号/seq/哈希、malformed/gap/duplicate/缺 header/未知事件、zstd 多 frame、approval 配对/compact/pending、时间/结果归一 |
| `tests/redact-risk.test.mjs` | 9 类密钥脱敏、strict/standard/full、工具参数 allowlist/hash/敏感路径/host/email、工具分类、插件 install-script/non-registry/baseline、非法输入 |
| `tests/collect-pack.test.mjs` | 50 事件/11 findings/10 风险类别、raw 快照逐字节、非快照无明文密钥、输入只读（哈希/mtime 不变）、raw 开关、strict/full、zstd 端到端、malformed 保留、9 类安全拒绝（无输入/非空 out/out 在输入内/`~`/home/文件过大/输入在 out 内）、approval-only、baseline=pack 目录 |
| `tests/verify-tamper.test.mjs` | 9 类篡改检测（见 §3）、`timeline` 拒绝坏包、keygen/固定公钥/错误公钥/回执、示例只读 |
| `tests/export-audit.test.mjs` | 字段/源类型/审批/插件映射、controlCoverage、enterprise 校验器 6 PASS + VALID、密钥/覆盖/拒绝、audit 篡改、无 raw 端到端、示例 audit 校验 |
| `tests/docs-safety.test.mjs` | README/Playbook/Market/映射必需要素、schema 卫生与示例校验、schema 副本同步、无默认 home 扫描、安全拒绝单元、合成域/占位密钥、CLI 帮助/版本/退出码 |

## 2. 示例生成与校验

```bash
node tools/build-example.mjs
```

生成：

- `examples/incident-pack/`：`packId=ip_20261215_sir_lab_001`，`generatedAt=2026-12-15T10:00:00.000Z`，`events=50`，`findings=11`（8 high / 2 medium / 1 info），`raw snapshots=12`，`input files=12`。
  - `headHash=f86668366a181cfd744b9a8dc027d1d01bf46701255559270c9adcc142eb7ebb`
  - `keyId=ephemeral-20261215`（临时密钥；公钥嵌入；**生产不可用**）
  - findings：`F-01 high cua`、`F-02 high im`、`F-03 high plugin_supply_chain`、`F-04 high policy_weakening`、`F-05 high prompt_injection`、`F-06 high remote_sharing`、`F-07 high secret_exposure`、`F-08 high tool_exfiltration`、`F-09 medium approval_anomaly`、`F-10 medium integrity_anomaly`、`F-11 info plugin_supply_chain`。
  - 时间窗口：`2026-12-10T09:00:00.000Z` → `2026-12-15T10:00:00.000Z`；保留 1095 天，至 `2029-12-14T10:00:00.000Z`，`legalHold=true`。
- `examples/audit-evidence-export/`：`packId=ep_20261215_2fcc7875f9`，`generatedAt=2026-12-15T10:05:00.000Z`，`events=50`，`controlCoverage=7`，`headHash=fcccba48199c5e64f4d6cc3560e2928b0d7224b0fd6f3b1fcc431514a25fc600`，`keyId=ephemeral-20261215`。

### 2.1 incident pack 校验

```text
$ node bin/dsh-ir.mjs verify examples/incident-pack
PASS schema.manifest
PASS files.integrity
PASS timeline.chain
PASS signature
PASS incident.consistency
PASS evidence.index
PASS semantics.time
PASS checksums
PASS redaction.consistency
PASS metadata
WARN signature verified with the embedded public key; pin the key out of band in production
packId=ip_20261215_sir_lab_001 incident=SIR-2026-12-10-01 events=50 findings=11 headHash=f86668366a181cfd744b9a8dc027d1d01bf46701255559270c9adcc142eb7ebb keyId=ephemeral-20261215
RESULT: VALID
```

`sha256sum -c SHA256SUMS`：`manifest.json`、`timeline.jsonl`、`timeline.md`、`incident.json`、`evidence-index.json`、`README.txt` 与 12 个 raw 快照全部 `OK`（共 18 项）。

### 2.2 企业审计证据兼容导出校验

```text
$ node bin/dsh-ir.mjs verify-audit examples/audit-evidence-export
PASS schema
PASS chain
PASS signature
PASS semantics
PASS controlCoverage
PASS export
PASS metadata
WARN signature verified with the embedded public key; pin the key out of band in production
packId=ep_20261215_2fcc7875f9 events=50 controls=7 headHash=fcccba48199c5e64f4d6cc3560e2928b0d7224b0fd6f3b1fcc431514a25fc600 keyId=ephemeral-20261215
RESULT: VALID
```

```text
$ node ../enterprise/scripts/verify-pack.mjs examples/audit-evidence-export/manifest.json
pack: examples/audit-evidence-export/manifest.json
PASS schema
PASS chain
PASS signature
PASS semantics
PASS controlCoverage
PASS export
packId=ep_20261215_2fcc7875f9 events=50 headHash=fcccba48199c5e64f4d6cc3560e2928b0d7224b0fd6f3b1fcc431514a25fc600 keyId=ephemeral-20261215
checked at 2026-12-15T10:36:22.250Z; export dir .../examples/audit-evidence-export; export files 2
RESULT: VALID
```

- 交叉验证说明：`tests/export-audit.test.mjs` 在本仓测试中实际调用 sibling `../enterprise/scripts/verify-pack.mjs`；2026-12-15 实测 6 项 PASS + `RESULT: VALID`。
- controlCoverage 的 7 个 ID 均由 enterprise `mapping/control-mapping.yaml` 校验通过：`dengbao 8.1.4.3 a)/b)/c)`、`iso27001 A.8.15/A.5.33`、`soc2 CC7.2/CC7.3`（对应 AUD-01/02/03）。
- `sha256sum -c SHA256SUMS`：`manifest.json`、`events.jsonl`、`README.txt` 全部 `OK`。

## 3. 篡改检测矩阵

对 `examples/incident-pack` 拷贝到临时目录后分别篡改；`node bin/dsh-ir.mjs verify <copy> --json`：

| 场景 | 结果（exit） | 关键错误 |
|---|---|---|
| timeline 改一字（`read`→`READ`） | INVALID (1) | `files: hash mismatch for timeline.jsonl`、`chain: events[9]: integrity.hash mismatch` |
| raw 快照追加内容 | INVALID (1) | `files: hash mismatch/size mismatch for evidence/snapshot/...` |
| manifest finding 改标题 | INVALID (1) | `signature: Ed25519 signature verification failed`、`incident.json does not match manifest.incident` |
| incident.json 改 ID | INVALID (1) | `files: hash mismatch for incident.json`、`incident.json does not match` |
| SHA256SUMS 改一行 | INVALID (1) | `SHA256SUMS: hash mismatch ...` |
| 删除 raw 快照 | INVALID (1) | `files: missing evidence/snapshot/...`、`evidence-index: snapshot missing` |
| `evidence/snapshot` 放入未索引文件 | INVALID (1) | `evidence/snapshot contains unindexed file` |
| 删除 SHA256SUMS | INVALID (1) | `SHA256SUMS missing` |
| manifest 删去 raw 文件条目 | INVALID (1) | `signature: Ed25519 signature verification failed`、`manifest.files does not list raw snapshot` |
| 根目录新增说明文件（未改签名内容） | VALID (0) + WARN | `pack contains unindexed file ...`（仅警告，不影响已签名内容） |
| 固定公钥 verify（正确） | VALID (0) | 回执 `pinnedKey=true` |
| 固定公钥 verify（错误 key） | INVALID (1) | `embedded public key does not match pinned public key` |
| `timeline` 读取被篡改 pack | 拒绝 (1) | `pack failed verification; refusing to print timeline` |

audit 导出篡改：改 `events.jsonl` → `events.jsonl does not match manifest.events`/hash；改 manifest event → chain/签名失败；删除 SHA256SUMS → 失败（见 `tests/export-audit.test.mjs`）。

## 4. 只读/安全验证

- 采集前后：测试对 fixture 全部文件比对 `sha256` 与 `mtime`，**全部未变**；`evidence-index.json` 每个输入 `hashBefore == hashAfter == sha256` 且 `unchanged=true`；raw 快照哈希 == 输入哈希。
- 非快照文件扫描：`examples/incident-pack` 中除 `evidence/snapshot/**` 外，**未出现**示例占位密钥 `sk-DEMO-...`；timeline 中显示为 `[REDACTED:api-key]`；占位密钥**仅**保留在 raw 快照（`--include-raw`，文档已明确不脱敏）。
- 安全拒绝：无输入、非空输出目录、`--out` 位于输入目录内、`~` 路径、home 目录输入（未显式允许）、超 `--max-input-bytes`、导出 out 位于 incident pack 内，均返回 exit 2，且**不创建/不修改**目标（`--out` 在输入内时目录不会创建）。
- 采集器无默认 home/`~/.dsh` 扫描：源码检查 + 测试断言；`fs-util` 仅在 guard 中读取 `homedir()`，用于拒绝 home 输入。
- 未发现对真实 `~/.dsh`、真实生产环境或网络的访问；所有测试输入/输出位于 `examples/` 或 `mktemp` 临时目录。

## 5. 合成数据与示例范围

- 示例场景：web 会话注入→读 `~/.dsh/credentials` 被拒→策略降级→curl 外发失败；ops 会话 IM 入站→CUA 1Password/consent→`im_send_file` 被拒→写模式共享→缺 result + seq gap；独立审批 pending + 拒绝；插件 postinstall/`file:` 源/baseline 漂移/移除审计插件。
- 所有域名均为保留示例域（`example.invalid`、`vendor.example`、`evil.example`、`share.example`）；邮件仅 `example.invalid`/`external.example`；`sk-DEMO-NOT-A-REAL-KEY-000000000000` 仅用于脱敏/检测测试。
- 未包含真实客户/员工/生产数据；未调用真实 LLM；未做真实网络外联。

## 6. 本轮未覆盖 / 未验证

- Windows 原生（PowerShell/ACL/路径）与 macOS 未回归；超大日志（>64MiB/解压 >128MiB）未测；无 fuzz/性能基准。
- 未与真实 `dsh-os-trace` spans、blackbox `.dshpack`、dsh-ee `audit_logs` 联动（仅设计互补/映射）。
- 未做真实事故演练或用户测试；Playbook 为建议模板，法律/合规要求需组织确认。
- 未发布 GitHub/npm、未 push（本地 MVP；示例用临时密钥）。
- 市场核实为 2026-12-15 检索快照（见 `MARKET-2026-12-15.md`）；未对竞品做功能实测/代码审计。
