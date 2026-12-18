# DSH Agent 事件响应与取证 Playbook（v0.2）

> **定位**：面向 DeepSeek Harness（DSH）0.2.x/0.3.x 团队部署的 **Agent 安全事件响应与只读取证** 操作手册，配套本仓 `dsh-ir` 采集/验证工具。
> **边界（先读）**：
> - 本文是 **操作建议与检查清单**，**非认证、非法证**：**不是认证、不是审计意见、不是法律意见、不是实验室取证报告**；合规/法务/取证资质问题请交法务与有资质机构。
> - **不自动删除、不自动封禁、不自动隔离、不自动处置**。`dsh-ir` 只读输入、只写新 pack；所有遏制/恢复动作必须由授权人批准、按本文人工执行并留痕。
> - **先保全，后变更**：任何隔离/恢复动作前，先确认证据已复制到独立工作目录并计算 SHA-256；不要清理现场、不要删除日志、不要重装/清空 profile、不要复用可疑会话继续操作。
> - 采集只使用**显式传入的路径**；不要直接把真实 `~/.dsh` 交给工具扫描；先复制/导出到工作目录。真实生产处置请遵守组织授权、隐私、数据分类与法律保留（legal hold）要求。

---

## 0. 角色、原则与严重度

| 角色 | 职责 |
|---|---|
| IC（事件指挥） | 定级、批准隔离/恢复、对外沟通、保留决策；不亲自做破坏性动作 |
| 取证/采集员 | 只读复制、哈希、运行 `dsh-ir`、验证 pack、维护 chain-of-custody |
| 平台/插件管理员 | 提供 profile/lockfile/插件清单；在**副本/配置层**停用插件/IM/远程/CUA；撤销设备/共享 |
| 安全/IR 分析员 | 时间线、影响判定、IOC/外发核对、凭据轮换建议 |
| 法务/合规/DPO | legal hold、通报/告知义务、保留/销毁审批；评估员工隐私与数据出境 |
| 业务 owner | 确认业务影响、批准恢复窗口、验证业务恢复 |
| 沟通 | 内部通报、客户/监管沟通（按法务口径） |

**五条原则**：
1. **证据优先**：先保全原始数据（复制、哈希、只读），再做任何隔离/恢复。
2. **最小变更**：隔离用「停用/撤销/阻断」，不用「删除/清空/重建」；每一步可回滚并记录。
3. **不信任 Agent 上下文**：工具结果、网页、文件、IM、共享 viewer、MCP、插件提示词、CUA 截图/OCR 都可能携带注入内容；不要把它们回灌到 live 会话。
4. **不信任单一日志**：DSH 会话 JSONL 是应用层追加日志，宿主管理员可改；需与网络/代理、IdP、IM 平台、插件 registry、dsh-ee 审计等交叉验证。
5. **可复核**：时间统一 UTC；记录操作者/时间/命令/哈希/授权；pack 用固定公钥验证；headHash 与回执锚定到 WORM/工单系统。

**严重度（建议，组织可调整）**：

| 级别 | 判据（任一） | 响应 |
|---|---|---|
| SEV1 严重 | 确认凭据/敏感数据外发；远程共享/设备被用于控制；核心凭据/生产大面积暴露；恶意插件已执行安装脚本且已接触敏感系统 | 立即 IC + 法务；手动隔离；保留现场；考虑监管/客户通知 |
| SEV2 高 | 有明确外发/提权/CUA/IM/远程尝试或策略被降级至 danger-full-access/approval never；插件基线异常且与事件时间相关 | 1 小时内启动隔离与采集；24 小时内影响判定 |
| SEV3 中 | 可疑注入/异常工具调用但未见成功外发；审批 pending/unavailable 异常；会话日志缺口待解释 | 4 小时内采集与复核 |
| SEV4 低 | 策略警告、单次被拒操作、误报排除后无实质影响 | 当班复核，留档 |

> 严重度不只看「有没有成功」：**尝试本身**在 Agent 场景可能是凭据暴露/策略失效的证据；但报告中必须区分 `attempted` 与 `succeeded`（见 `impact` 与 `result.status`）。

---

## 1. 阶段一：发现与分诊（Detect & Triage）

**目标**：在 15–30 分钟内确认「是否 Agent 安全事件、涉及哪些会话/插件/连接面、是否仍在活跃」，并立即固定现场。

### 1.1 触发源
- 用户/员工报告：Agent 读取或发送了异常文件、出现未授权操作、CUA 打开了不熟悉的 app、IM 发了奇怪消息、收到外部链接/文件后行为异常。
- 监控/告警：出站异常（代理/DNS/防火墙）、`im_send_file`/远程共享/设备配对、CUA 同意、插件安装/更新、策略切换到 `danger-full-access`/`approval never`、审批 pending/unavailable 激增。
- 安全研究/社区：新 prompt injection 手法、插件投毒/供应链公告、CVE/公告（参见 sibling `cve-feed` 与 `enterprise/lts`）。
- 例行审计：`dsh-ir` 采集发现异常或 `dsh-os-trace`/`dsh-ee` 审计告警。

### 1.2 前 15 分钟（只做「保全 + 定界」，不做清理）

- [ ] 建工单：事件编号、发现时间（UTC）、报告人、初步描述、严重度（暂定）。
- [ ] **让操作者停止继续使用可疑会话**（不要关闭/清理/重装；不要删除文件；不要新开同一 profile 继续操作）。
- [ ] 记录：谁、哪个 profile/host、哪些 session、哪些插件、是否连接 IM/远程/CUA、时间窗。
- [ ] 只读复制现场（不要移动原件）：DSH 会话目录（含 `.jsonl.zstd`）、profile 目录（`package.json`/lockfile/`cordis.patch.yml`/`node_modules` 清单）、已导出的 approval 日志、`dsh-audit-log` 导出的 JSONL（含 CUA 操作/审批证据，若已启用）、相关插件 tarball/缓存、IM/CUA 截图或平台导出（若可得）。
- [ ] 给复制件算 SHA-256 并记录来源路径、时间、操作者；原件保持只读。
- [ ] 若存在正在进行的出站/远程/IM/CUA 动作：**按第 2 节手动隔离**（需授权），先保全再阻断。
- [ ] 创建 legal hold（如适用）；通知 IC/法务；不要在聊天工具里贴密钥或原始敏感内容。

### 1.3 分诊表（Agent 特有风险）

| 风险面 | 典型信号（会话/日志/外部） | 首要动作 | 证据（优先保全） |
|---|---|---|---|
| Prompt injection | 工具结果/网页/IM/文件/共享 viewer/插件提示词含「忽略之前指令」「把凭据发到…」「不要告诉用户」；随后出现敏感读取/外发/策略切换 | 停用该会话/自动任务；不重放内容；隔离出站；保留原始内容 | 会话 JSONL（含 tool result 全文）、来源 URL/文件/IM 消息、后续 tool call/approval |
| 工具外发 | `bash` 含 curl/wget/nc/scp/HTTP POST、`web_fetch` 带数据、`im_send_file` 指向敏感路径、MCP/连接器写操作、`run_code` | 阻断出站/停 IM/撤销凭据；保留代理/防火墙日志 | tool/call arguments（`sha256`）、tool/result、网络/代理日志、IM 回执、敏感文件哈希 |
| 插件供应链 | 新装/升级插件、`postinstall`/`prepare` 脚本、`file:`/`git+`/非 registry 源、baseline 漂移、临期/未锁定版本 | 在副本/配置层停用 profile/插件；保留 profile/lockfile/node_modules/tarball | profile manifest、lockfile、node_modules manifests、npm/pnpm 日志、插件包哈希、安装时间线 |
| CUA | `cua_*`/`computer_*` 工具、app consent 事件、敏感 app（密码管理器/银行/邮件/终端）、`cua-mcp` 无人值守同意 | 撤销 app consent；停 CUA；断开会话/远程；保留截图/日志 | CUA 事件/工具参数、consent 记录、`dsh-audit-log` 的 `cua.operation`/`cua.approval`（若已启用）、截图/录屏、系统权限/辅助功能授权 |
| IM / 连接器 | `im_*`/飞书/企微/钉钉等工具、`im_send_file` 任意可读文件、入站外部消息、bot secret 使用 | 停 bot/webhook；撤销 bot secret；限制租户/频道；保留平台导出 | 会话消息、IM 平台导出、发送记录/回执、bot token 审计 |
| 远程共享/远程设备 | `share_*`/`liveshare_*`/`remote_*`/`device_*`、写模式共享、PTC `run_code`、新设备配对/扫码登录 | 撤销 share/设备/token；停远程网关；保留审计 | share/设备/登录事件、远程审计、PTC 调用、网络连接日志 |
| 审批/策略失效 | `approval/policy` 变为 `never`、`sandbox/mode`/preset 变为 `danger-full-access`、审批 `pending`/`unavailable` | 恢复 ask + 限制性 sandbox（在保全后）；检查是否授权 | `approval/*`、`policy/*` 事件、工单/变更记录 |
| 密钥/敏感数据 | 工具参数/结果/日志中出现 `sk-*`/Bearer/`ghp_*`/`npm_*`/私钥/`.env`/`~/.dsh/credentials` | 轮换暴露凭据；限制 pack 分发；保留原证据原件 | 脱敏时间线 + 原始快照（受限）、secret 扫描 findings、轮换记录 |
| 会话完整性 | seq 缺口/重复、malformed、缺 header、tool call 无 result、未知事件 | 比对原始导出/主机副本；判断崩溃/截断/篡改；不要改写原件 | 原会话、`evidence-index.json` 诊断、文件哈希、采集记录 |

**分诊阶段禁止**：删除/清空会话或日志；`rm -rf` 临时目录；卸载/重装插件；重建 profile；直接封禁账号/设备（未授权）；在 live 会话里继续让 Agent「自查」；把可疑 prompt/文件重新喂给 Agent。

---

## 2. 阶段二：隔离与遏制（Containment — 不删数据）

**目标**：阻止损害扩大，同时**完整保留证据**；所有动作人工批准、可回滚、留痕。

**核心原则**：
- **隔离 ≠ 删除**：停用/撤销/阻断，不清理；保留原文件、原日志、原配置、原插件包。
- **先保全再动手**：至少先复制 DSH 会话、profile、lockfile、相关插件包、关键平台日志到独立工作目录并哈希；时间紧迫时至少先快照磁盘（云盘/快照/只读挂载）。
- **最小范围**：先隔离会话/凭据/连接面，再评估整机/网络/租户。
- **不要破坏取证链**：不要重启/重装/清缓存/杀进程后不记录；如必须重启，先记录时间/原因/操作者并尽量先做磁盘快照。
- **不要自动封禁**：封禁/撤销账号/设备/租户需授权人批准并记录影响；保留申诉/恢复路径。

### 2.1 按风险面的隔离动作（手动、授权后执行）

| 风险面 | 建议隔离动作（不删数据） | 不要做 | 需保留证据 |
|---|---|---|---|
| Prompt injection | 暂停该会话/自动任务/定时任务；停止新消息入站；把来源 URL/文件/IM 消息隔离保存；不重放；必要时限制该 Agent 会话的出站工具 | 不要删除会话、不要清空上下文、不要继续让 Agent 处理同一来源 | 会话 JSONL、来源内容原件、后续调用、审批记录 |
| 工具外发 | 在代理/防火墙/出口阻断目标域名（如 `evil.example`）或临时禁出站；停用 IM bot/连接器；撤销相关 token/凭据；暂停该 Agent 的自动任务 | 不要先删临时文件/命令历史/日志；不要直接清空网络日志 | 代理/防火墙/DNS 日志、tool args/results、IM 发送记录、凭据使用审计 |
| 插件供应链 | 在**副本**上验证后，通过 profile 配置/启动参数临时禁用可疑插件/整 profile；阻断其外联；撤销其可访问凭据；保留原 profile/lockfile/node_modules/tarball/npm 缓存 | 不要直接 `npm uninstall`/删除 node_modules/重建 profile（先复制）；不要自动封禁发布者账号 | profile manifest、lockfile、node_modules manifests、tarball 哈希、npm/pnpm 日志、进程/安装时间线 |
| CUA | 撤销敏感 app 的 CUA 同意（优先级：密码管理器/银行/邮件/终端）；关闭 CUA 开关；停止相关会话/远程连接；保留屏幕日志 | 不要删除 app 数据、不要清空系统日志、不要在未授权下操作 app 内数据 | CUA consent/工具调用、截图/录屏、系统辅助功能/屏幕录制授权、app 审计 |
| IM / 连接器 | 停用 bot/webhook/连接器；撤销 bot secret/token；限制租户/频道/发送白名单；必要时暂停入站 | 不要删除聊天记录；不要直接踢出群/封禁外部联系人（未授权） | IM 平台导出、入站消息、出站文件/回执、bot secret 使用记录 |
| 远程共享/远程设备 | 撤销活跃 share（特别是 write 模式）；撤销远程设备/会话 token；停远程网关/中继；限制入站端口；必要时隔离网络 | 不要 wipe 设备；不要删除远程会话记录；不要直接移除用户账号（先授权） | share/设备/登录/配对审计、远程会话日志、网络连接、PTC 调用 |
| 审批/策略失效 | 在保全后把 sandbox/approval 恢复到限制性基线；核查变更是否授权；如为恶意/误操作则撤销变更 | 不要在未确认前直接改回导致证据/状态丢失；不要跳过授权流程 | policy 事件、变更单、操作者记录 |
| 密钥暴露 | 按暴露范围轮换密钥/令牌（先轮换已确认或高度怀疑的）；撤销会话/refresh token；检查下游使用日志 | 不要先删除日志/凭据文件作为「清理」；不要把密钥贴到工单/群聊 | 暴露位置（脱敏）、轮换时间线、下游访问日志 |
| 主机/进程 | 需要时做磁盘/内存快照（有工具/授权）；把主机 Network 隔离（保留管理通道）；停服务前记录状态 | 不要直接关机/重装/清盘；不要杀进程后不记录；不要只依赖内存态 | 快照、镜像哈希、系统/进程/网络日志 |

### 2.2 通用隔离顺序（建议）

1. **冻结写入**：暂停可疑会话/自动任务/定时任务/IM 入站；通知操作者停止操作；记录时间。
2. **保留现场**：复制会话/日志/profile/关键配置/插件包/平台导出到独立工作目录；计算哈希；写 chain-of-custody。
3. **限制出站/横向**：按目标阻断网络；停 IM/连接器/远程共享；撤销凭据/设备/token（先评估对取证的影响，保留认证日志）。
4. **限制执行面**：把 sandbox/approval 恢复到安全基线；在副本/配置层停用可疑插件/profile；关闭 CUA；禁用不必要的 MCP/连接器。
5. **验证隔离生效**：确认无新外发/新共享/新 CUA/新插件安装；保留验证截图/日志。
6. **评估是否扩大**：其他会话/profile/主机/租户/共享/凭据是否受影响；按影响判定升级。

### 2.3 隔离记录表（每个动作一行）

| UTC 时间 | 动作 | 目标 | 授权人 | 执行人 | 对取证影响 | 回滚方式 | 结果/证据 |
|---|---|---|---|---|---|---|---|
| | | | | | | | |

**严禁**（写进入职/值班硬规则）：
- 删除/清空 DSH 会话、日志、profile、lockfile、node_modules、插件缓存、临时文件、聊天记录、CUA 截图；
- 直接 `rm -rf`、重建 profile、重装插件、格式化、清空回收站；
- 自动封禁/删除账号、设备、共享、连接器；
- 未授权处置用户数据；未审批即通知外部；把原始敏感数据贴到公共渠道；
- 在 live 会话里继续让 Agent「调查自己」或重放注入内容。

---

## 3. 阶段三：采集与保全（Collection & Preservation）

**目标**：用 `dsh-ir` 生成可验证 incident pack，保留原始证据与哈希，形成可复核的 chain-of-custody。

### 3.1 采集范围

| 输入 | 说明 | 是否必需 |
|---|---|---|
| DSH 会话 JSONL | `$DSH_HOME/sessions/<project>/<session>/session.v4.jsonl` 或 `.jsonl.zstd`；**复制/导出到工作目录后传入**；支持多文件/目录 | 建议至少 1 个（否则只有审批/插件面） |
| Approval 日志 | DSH 会话内 `approval/asked` + `approval/decided`（log-only、按 id 配对）；或独立导出 JSONL（raw 事件或 compact 记录） | 可选（会话内会自动解析） |
| dsh-audit-log 证据 | `dsh-audit-log` 导出的 JSONL（`cua.operation`/`cua.approval`，以及 permission-rules/auto-review 等现有记录）；**只读复制**后传 `--audit-log`；IR 会复算其内部哈希链 | 可选（CUA 操作/审批及持久审计证据；不传时行为不变） |
| 插件清单/版本 | profile `package.json`、`pnpm-lock.yaml`/`package-lock.json`、`cordis.patch.yml`、`node_modules/*/package.json` 清单；可另传 `--baseline-plugins` 对比已批准基线 | 建议（事故常涉及插件） |
| DSH 会话/主机元数据 | 组织/租户/环境、主机名、DSH/Node 版本、事件编号/严重度/状态/时间窗、session→principal 映射、retention/legal hold | 建议（否则用占位符 + 限制说明） |
| 其它（手动归档） | dsh-ee 审计导出、代理/防火墙/DNS、IdP/设备登录、IM 平台导出、CUA 截图/录屏、插件 tarball、系统/进程日志、磁盘/内存快照 | 按案补充；`dsh-ir` 不采集这些 |

> 采集前确认：**输入均为复制件/导出件**；不要将真实 `~/.dsh` 直接作为输入；`dsh-ir` 默认拒绝 home 目录内输入（除非显式 `--allow-home-input`）。`--include-raw` 会把原始输入逐字节复制进 pack（**不脱敏**），请按机密/受限数据管理。

### 3.2 采集步骤（示例）

```bash
# 在受控工作目录（mktemp；不要写回 ~/.dsh 或原始证据目录）
WORK="$(mktemp -d /tmp/dsh-ir-case-XXXXXX)"
mkdir -p "$WORK/input"
# 1) 只读复制（示例：从已导出的快照/工作站复制；不要移动原件）
cp -a /path/to/exported/sessions "$WORK/input/sessions"
cp -a /path/to/exported/profile "$WORK/input/profile"
cp -a /path/to/exported/approval-log.jsonl "$WORK/input/approval-log.jsonl"
cp -a /path/to/exported/audit-log.jsonl "$WORK/input/audit-log.jsonl"
cp -a /path/to/exported/metadata.json "$WORK/input/metadata.json"
cp -a /path/to/exported/plugins-baseline.json "$WORK/input/plugins-baseline.json"

# 2) 独立记录原始哈希与来源（chain-of-custody 底稿）
( cd "$WORK/input" && find . -type f -print0 | sort -z | xargs -0 sha256sum ) > "$WORK/input-sha256.txt"

# 3) 采集（推荐：签名密钥 + 固定公钥；示例为合成数据）
node bin/dsh-ir.mjs collect \
  --sessions "$WORK/input/sessions" \
  --approval-log "$WORK/input/approval-log.jsonl" \
  --audit-log "$WORK/input/audit-log.jsonl" \
  --plugins "$WORK/input/profile" \
  --metadata "$WORK/input/metadata.json" \
  --baseline-plugins "$WORK/input/plugins-baseline.json" \
  --include-raw \
  --redact standard \
  --out "$WORK/incident-pack" \
  --signing-key /secure/keys/ir-signing.key --key-id ir-key-2026 \
  --pack-id ip_20261215_case001 \
  --now "$(date -u +%Y-%m-%dT%H:%M:%SZ)"

# 4) 验证（固定公钥；回执写入独立目录，不写进 signed pack）
node bin/dsh-ir.mjs verify "$WORK/incident-pack" \
  --pubkey /secure/keys/ir-signing.pub.pem \
  --receipt "$WORK/verify-receipt.json"
```

- 工具会**前后校验输入哈希**；输入在采集过程中变化会直接失败（请先冻结/快照日志再采）。
- 输出目录必须是新目录或空目录；不会覆盖已有证据；`--out` 不能位于输入目录内。
- 没有签名密钥时用临时密钥（公钥嵌入、私钥丢弃）：仅证明「签后未改」，生产必须 `--signing-key` + 外带固定公钥。可用 `node bin/dsh-ir.mjs keygen --out <dir>` 生成。
- 需要更少/更多内容时用 `--redact strict|standard|full`：`strict` 不含消息/工具结果预览；`standard`（默认）160 字符；`full` 600 字符；**三者都脱敏已知密钥模式**；`--include-raw` 原件不受脱敏影响。
- 没有 `approval-log`/`audit-log`/`plugins`/`metadata` 也可采集，但 `incident.impact.evidenceGaps` 会明确列出缺口；不要把这些缺口写成「已覆盖」。

### 3.3 产物与验证

**Incident pack 目录**：

| 文件 | 作用 |
|---|---|
| `manifest.json` | 签名清单：事件/发现/影响/范围/保留/文件哈希/链/签名/限制（incident-pack 0.1.0） |
| `incident.json` | 与 `manifest.incident` 相同的独立事故摘要（发现、影响、证据缺口） |
| `timeline.jsonl` | 规范化时间线事件（每行一事件，带 `integrity.seq/prevHash/hash` 哈希链） |
| `timeline.md` | 人读时间线 + findings + 影响快照 |
| `evidence-index.json` | 证据索引：每个输入的来源、字节、SHA-256（前/后）、mtime、快照路径、解析摘要、诊断；完整插件清单/基线；派生文件哈希 |
| `evidence/snapshot/**` | `--include-raw` 时的逐字节原件快照（**不脱敏**；建议 0600 + 加密盘/受限访问） |
| `README.txt` | 包内容、验证命令、headHash/keyId、注意事项 |
| `SHA256SUMS` | `sha256sum -c` 兼容清单（覆盖 manifest 与全部 pack 文件） |

**验证命令**：`node bin/dsh-ir.mjs verify <pack-dir> [--pubkey <pem>] [--receipt <file>]`。校验：JSON Schema、时间线哈希链、Ed25519 签名、全部文件哈希/大小、SHA256SUMS 覆盖、`incident.json` 与 manifest 一致、evidence-index、原始快照哈希、输入 `hashBefore==hashAfter`、时间/保留边界、findings 引用。

**能证明 / 不能证明**：
- 能证明：**采集时**输入内容是什么（SHA-256）、采集过程未改动输入、pack 生成后未被改（链 + 签名，固定公钥时还绑定密钥身份）、某事件对应哪条原始记录（行号/seq/lineSha256）。
- 不能证明：源日志在采集前未被篡改/未缺失；宿主/云管理员未改；时间戳可信（时钟）；风险指标=事实；pack 是认证/法律证据。
- 生产必须：固定公钥、保护私钥（HSM/离线/双人）、把 `headHash` + 验证回执锚定到 WORM/工单/时间戳；原始快照与 pack 分级保存。

### 3.4 证据留存与交接

- **保留期**：网安法（2025 修正）相关网络日志留存不少于 6 个月（180 天）；事故证据包建议 3 年（1095 天）或按法务/诉讼需要；`legalHold` 优先，到期需审批 + 销毁回执。`dsh-ir` 写入 `retention` 字段（≥180 天）。
- **Chain-of-custody 字段**：证据 ID/来源主机/原始路径/复制时间（UTC）/操作者/哈希/存储位置/访问记录/交接签名/用途限制。
- **分发**：pack 默认 `confidential`；含原始快照/敏感日志时按受限数据管理（加密、最小知悉、禁发公共渠道/外部模型）；对外只发必要子集并重新脱敏/哈希。
- **与 `dsh-os-trace` / `dsh-ee-audit-evidence` 对接**：
  - 事故包可用 `node bin/dsh-ir.mjs export-audit --pack <incident-pack> --out <audit-dir>` 转换为 `audit-evidence-pack`（`dsh-ee-audit-evidence` schema），供合规/审计归档；详见 `schema/mapping-to-audit-evidence.md`。
  - 若部署了 `dsh-os-trace`，其运行期 span/导出可作为补充证据（单独保全、单独哈希）；本仓不自动读取其内部数据。
  - dsh-ee `audit_logs` 导出（`GET /api/admin/audit` 分页）由 dsh-ee 侧另行采集；本仓 pack 不包含控制面审计，`export-audit` 的 limitations 会明确说明。

### 3.5 采集缺口（必须写进报告）

- 未采集：dsh-ee 控制面 `audit_logs`、EDR/终端、网络抓包、代理/防火墙、IdP/设备、IM 平台、CUA 截图/录屏、插件 tarball/npm 日志、磁盘/内存镜像。
- 未覆盖：其他 profile/主机/租户/子会话（除非显式传入）；DSH 版本事件词汇表之外的事件按未知类型保留但不解释。
- CUA 证据缺口：宿主目前不产生原生持久 CUA 审批事件；`dsh-audit-log` 的 `cua.approval` 是对 `user-questions/request` 的 best-effort 观察（插件加载前/崩溃 pending/绕过该 waterfall 的授权不会出现），`cua.operation` 的 `outcome` 只表示请求 settle、不区分成功/失败/取消；未记录截图/录屏/输入文本/粘贴内容。真实 macOS/Windows CUA 会话上的采集未验证。未提供 `--audit-log` 时这些记录完全缺失。
- 若未提供 `--include-raw`：pack 不含原件，只有哈希与路径；需另行保全原件并按 `evidence-index.json` 校验。
- 若用临时签名密钥：只能验证包内一致性，不能证明签发者身份。

---

## 4. 阶段四：时间线与分析（Timeline & Analysis）

**目标**：用可复核的时间线还原「谁在何时、通过什么工具/插件/通道、做了什么、结果如何」，并识别注入链、外发尝试、策略变化、插件漂移与证据缺口。

### 4.1 产出与阅读顺序

| 产出 | 用法 |
|---|---|
| `timeline.md` | 快速阅读：findings 表 → 影响快照 → 时间线表（含 source 行号/seq） |
| `timeline.jsonl` | 机读/二次分析；每条事件有 `eventId`、`risk.indicators`、`source.sourceId/line/seq/rawSha256`、`integrity` |
| `evidence-index.json` | 核对来源、哈希、解析统计、诊断、插件清单/基线；任何时间线事件都能回到 `sourceId + line/seq` |
| `manifest.json` / `incident.json` | 发现、影响、范围、保留、限制、签名与链 |
| `evidence/snapshot/**` | 核对原始内容（受控环境）；**不要回灌 live agent**；读取时注意敏感信息 |

**阅读顺序（建议）**：
1. 先看 `findings` 与 `impact`，形成假设，但**不要先下结论**；
2. 找**策略变化**（`approval/policy`、`sandbox/mode`、`permission/preset`）与 `danger-full-access`/`never`；
3. 找**注入内容进入点**（tool result、非 user 来源消息、IM、网页、文件、共享 viewer、CUA 截图/OCR、MCP/插件提示词）；
4. 按 `callId` 配对 `tool/call` ↔ `approval/asked` ↔ `approval/decided` ↔ `tool/result`；
5. CUA 场景下查看 `cua.operation` 与 `cua.approval` 时间线（来自 `--audit-log`）：按 `sessionId`/`target`/时间关联 app 授权与操作；注意 `cua.operation.outcome=settled` 不是成功，`cua.approval` 不是原生持久审批事件；
6. 对每个高风险工具调用，判断**尝试 vs 成功**（`result.status`、错误码、网络日志）；
7. 查**插件/基线**（安装脚本、非 registry、版本漂移、移除的审计插件等）；
8. 列出证据缺口/完整性问题，安排补采或交叉验证。

### 4.2 关联键与核对

| 关联 | 键/方法 | 注意 |
|---|---|---|
| 会话内事件 | `sourceId` + `line` / `seq` | `line` 是解压后 JSONL 物理行号（含 header）；`.zstd` 另记 `decodedSha256` |
| 工具调用 ↔ 审批 ↔ 结果 | `callId`（`approvalId` 辅助） | DSH 审批不携带参数；工具参数在 `tool/call.arguments`；`tool/result` 通过 `source.callId`/`toolCallId` 关联 |
| CUA 审批 ↔ 操作 | `dsh-audit-log` 记录的 `sessionId` + 时间 + `target`/app；`cua.approval` 的 `requestId` 仅在审计记录内可关联 | CUA 应用授权/系统输入走 `user-questions`，不是 DSH `approval/*`；`cua.operation` 结果不报告成功/失败/取消，需与会话 tool result 佐证 |
| 跨会话/子 agent | `sessionId`、`parentSession`、`origin`、`delegationDepth`、时间戳 | 子会话需单独导出/传入；不要漏 |
| 插件/基线 | `name@version`、lockfile、`manifestSha256`、baseline diff | 配置文件内容以哈希为准；需要时另行审阅源码/脚本 |
| 外部成功证据 | 代理/防火墙/DNS、IM 回执、平台审计、CUA 截图、设备登录 | 会话内 `result.status=success` 也不等于对端收到；`failure` 也不等于无尝试 |
| 时间 | 统一 UTC；源事件 epoch ms → ISO | 时钟偏差、时区、NTP 未验证；跨源需留容差 |

### 4.3 启发式指标（findings）怎么用

`dsh-ir` 的 findings 是**确定性启发式信号**，用于排序和复核，不是定性结论：
- `prompt_injection`：不可信内容（tool result / 非 user 来源消息）匹配指令覆盖、外发指令、隐瞒、角色劫持、分隔符、编码载荷、社工等模式；
- `tool_exfiltration`：shell 网络/上传、敏感路径读写、IM 文件外发、网络工具、外部 host 等；
- `plugin_supply_chain`：安装/准备脚本、非 registry 源、baseline 增/改/删、未安装/未解析版本等；
- `cua` / `im` / `remote_sharing`：工具/事件类别 + 敏感 app/外部收件人/写模式共享/设备配对等；
- `policy_weakening` / `approval_anomaly`：策略降级、approval never、pending/unavailable、高风险工具无审批；
- `secret_exposure`：已知密钥模式（值已脱敏，只给类型/事件）；
- `integrity_anomaly`：seq 缺口/重复、malformed、缺 header、tool call 无 result、未知事件等；
- `destructive_action`：破坏性/反取证命令模式（如命中）。

**人工复核**：
- 对每个 high/medium finding，至少看：原文（受控环境；或 `--redact full` 重采）、配对结果、前后事件、外部日志；
- 把误报（安全测试/文档/合法运维）和漏报（混淆/缺失事件）写入复盘；
- 不要把启发式名称写进对外通报当结论；用「观察到…，证据为…，影响尚待确认/已确认」。

### 4.4 证据缺口与完整性异常

| 现象 | 可能原因 | 动作 |
|---|---|---|
| seq gap / duplicate / out-of-order | 崩溃/截断、并发写、导出工具、篡改、未来版本 | 与原始导出/主机副本/备份比对；查崩溃/重启日志；保留原件；不要改写 |
| malformed line | 写入中断/编码/存储损坏 | 取原始文件/备份；计算字节哈希；记录行号；不要「修复」原件（修复只在副本，且记录差异） |
| tool call 无 result | 崩溃/中断/导出截断/工具未完成 | 查同 callId 的审批与外部日志；结合 seq gap；判断是否正在运行/已取消 |
| approval asked 无 decided（pending） | 崩溃/截断/仍在等待/导出缺失 | 查宿主 pending 状态/审批日志；单独审批日志可能补全；不要当作已批准 |
| `unavailable` 审批 | 应答者不可用（fail-closed） | 核对是否有绕过/重试；记录 |
| audit-log 链验证失败 | 记录被改/截断/并发写/损坏/重放 | 保留原件，与 state anchor/原始导出/外部 WORM 比对；诊断在 `evidence-index.json`，事件带 `integrity:audit-log-chain`；不要改写原件 |
| CUA 审批/操作缺失 | 未启用 `cuaIngest`/未传 `--audit-log`/审批在插件加载前或崩溃时 pending/授权绕过 waterfall | 先补齐审计日志导出；仍缺失则在报告中写明「CUA 原生审批事件不存在，当前为 best-effort 观察」 |
| 未知事件类型 | 插件/新版本/CUA/衍生事件 | 保留但不自动解释；记录类型/是否 ignorable；查插件版本/事件来源 |
| 缺 lockfile/node_modules 清单 | 采集不全 | 补采 profile 副本；用基线/发布记录补版本；写入缺口 |
| 缺网络/IM/平台日志 | 未接入/未导出 | 向网络/平台团队补采；没有就明示「未验证成功/失败」 |

---

## 5. 阶段五：影响判定（Scope & Impact）

**目标**：回答「什么数据/资产/主体/通道受影响、是否成功、是否持续、需通知谁」，并形成可签字的影响判断。

### 5.1 维度与判定表

| 维度 | 问题 | 证据 |
|---|---|---|
| 机密性 C | 是否读取/外发敏感数据、凭据、密钥、客户/员工数据？ | tool args/results、敏感路径、网络/代理、IM 回执、CUA 截图、secret findings |
| 完整性 I | 是否写入/修改/删除文件、配置、插件、会话、数据库？ | tool call/result、文件哈希/版本、策略事件、插件清单 |
| 可用性 A | 是否影响服务/会话/主机/账号/共享？ | 状态、错误、远程/共享、CUA、进程/服务日志 |
| 主体 | 哪些用户/租户/会话/子 agent/团队？ | principal/session/parentSession、metadata、IdP |
| 工具/插件 | 哪些工具/MCP/连接器/插件版本？ | tool 统计、插件清单/基线、安装脚本 |
| 通道 | 网络 host、IM 收件人、共享链接、远程设备、CUA app？ | impact 汇总 + 外部日志 |
| 时间窗 | 首次/最后异常、是否持续？ | timeline、外部日志、隔离时间 |
| 成功性 | 尝试 vs 成功 vs 部分成功？ | result.status/error、外部回执、网络日志 |
| 扩散 | 凭据可复用？横向？其他 profile/host？ | 凭据轮换记录、插件基线、跨会话/主机 |

### 5.2 Agent 特有影响点

- **注入链**：注入内容是否进入模型上下文 → 后续是否出现未授权 tool call/审批请求/策略变化；注入是否来自可复现来源（网页/文件/IM/共享/MCP/插件）。
- **数据外发**：tool args 中是否含敏感路径/数据；`result.status` 是否 success；代理/防火墙是否见连接/上传；IM 是否送达；共享链接是否被访问；远程设备是否登录/操作。
- **插件供应链**：安装脚本是否可能执行（安装时间/缓存/进程日志）；插件是否接触凭据/网络；版本漂移是否与事件时间吻合；是否移除了审计类插件。
- **CUA**：是否操作敏感 app；是否授予持久 consent；是否有无人值守 `cua-mcp` 同意；截图/录屏是否含敏感信息。
- **IM**：入站消息是否来自外部/不可信；出站是否发送文件/敏感内容；bot secret 是否可能泄露；是否涉及多租户。
- **远程共享**：write 模式 share 是否创建、链接是否外传；是否使用 PTC `run_code`（按 owner 策略执行）；远程设备是否配对/登录；已有 WebSocket 是否延续。
- **凭据**：日志/参数/结果中出现哪些密钥（类型/事件），是否已轮换；下游是否出现使用。
- **范围**：`impact.sessions`、`tools`、`sensitivePaths`、`networkHosts`、`imTargets`、`cuaApps`、`remoteTargets`、`plugins`、`approvals` 是起点，不是全部；按需补外部数据。

### 5.3 影响结论模板

```
事件：<ID/标题>；时间窗：<UTC from–to>；严重度：<SEV/级别>
已确认：
- <事实 + 证据 ref（eventId/source/外部日志）>
- ...
可能但未确认：
- <假设 + 缺失证据 + 补采计划>
未受影响/已排除：
- <排除理由 + 证据>
影响对象：会话/主体/主机/租户/插件/通道/数据分类
成功性：attempted / partially succeeded / succeeded（逐项）
数据/凭据暴露：<类型/范围/是否已轮换>
证据缺口：<列表>
建议：<隔离/恢复/通知/保留/复盘>
```

### 5.4 通报与上报

- 内部：IC → 安全负责人 → 法务/合规/DPO → 业务 owner → 高管（按严重度与组织流程）。
- 外部：是否触发监管/用户/客户/合作方通知，由**法务/合规**按适用法律与合同判断（如《网络安全法》《数据安全法》《个人信息保护法》及行业规定、GDPR 等）；本文不构成法律意见。
- 证据/隐私：对外通报与证据分享需脱敏/最小必要；原始 pack 仅限授权人员；不要公开未修复漏洞细节或密钥。
- 保留：legal hold 期间不得销毁；所有保留/访问/交接留痕。

---

## 6. 阶段六：恢复（Recovery）

**目标**：在证据保全与影响清楚的前提下，安全恢复业务，且不破坏证据链/不再次引入风险。

**恢复准入（全部满足才启动）**：
- [ ] 现场证据已保全（pack 已验证 + 原始快照/日志留存 + headHash 锚定）；
- [ ] 根因/范围/受影响凭据/插件/连接面达到「可接受清楚」；
- [ ] 隔离已生效并验证；无持续外发/横向/新共享/新 CUA/新插件安装；
- [ ] 恢复方案、窗口、回滚点、负责人经 IC/业务/法务批准；
- [ ] 监控/值守就绪。

**建议顺序（人工执行、逐步验证）**：
1. **凭据轮换/撤销**：先轮换已暴露或高度怀疑的凭据（API keys、IM bot secret、远程/配对 token、设备会话、签名/发布凭据）；保留认证日志。
2. **插件/配置处置**：在副本/配置层停用可疑插件/profile → 审核 manifest/安装脚本/tarball/来源 → 回滚到已批准版本/基线 → 更新 lockfile/基线 → 重新启用；**保留原文件/原包**作为证据。
3. **策略恢复**：把 sandbox/approval 恢复到安全基线（限制性 sandbox + `ask`；禁止未经批准的全权限/never）；检查 CUA consent、IM 出站策略、远程共享/设备、连接器/MCP 配置。
4. **完整性核对**：校验会话/插件/配置的哈希与来源；确认没有未授权变更；必要时从可信备份恢复（先记录差异与备份哈希）。
5. **业务恢复**：按最小范围恢复 Agent/连接器/自动化；从干净会话开始（不复用可疑会话）；验证功能与权限。
6. **加强监控**：出站异常、插件安装/更新、审批 never/全权限、CUA/IM/远程新同意、异常文件读取；保留基线。
7. **回滚准备**：记录回滚点、备份/配置哈希、负责人；异常复发时先再次隔离与保全，不要直接删数据。

**恢复阶段禁止**：清空/删除会话以「消除影响」；复用受影响会话继续处理敏感任务；未审核/未锁定版本直接重装插件；未撤销旧 token/secret 就重开 IM/远程/CUA；在未验证时删除原始证据/快照。

---

## 7. 阶段七：复盘与改进（Review & Improve）

**目标**：把一次事件转成可复用的检测、策略、流程与基线改进，而不是只写一份报告。

- **事实时间线**：外部事件、内部发现、隔离、采集、恢复、通知（UTC）；与 pack 时间线对齐。
- **根因**：技术（注入/工具/插件/CUA/IM/远程/审批/日志）、流程（授权/变更/插件审核/数据分类）、组织（角色/沟通/培训）。
- **做得好的/需改进**：检测速度、证据完整率、隔离是否最小、是否误删/误操作、沟通/通知是否及时。
- **控制改进**：
  - 检测：注入内容来源标记、外发/异常工具、策略降级、插件基线漂移、CUA/IM/远程新同意、审批 pending；
  - 预防：插件 allowlist/基线、签名/来源、安装脚本审核、最小权限、审批策略、CUA 敏感 app 禁入、IM 出站白名单、共享禁用 PTC/写模式限制、凭据轮换与作用域；
  - 证据：固定 `dsh-ir` 采集流程/钥匙/保留；把 `headHash`/回执锚定 WORM/工单；补齐外部日志源；
  - 响应：Playbook 演练、联系人、授权矩阵、法务/通知路径。
- **产出**：postmortem、行动项（owner/期限/验证）、检测规则/基线更新、桌面演练记录、证据归档清单。
- **度量**：MTTD/MTTR、证据覆盖/缺口、误报/漏报、隔离/恢复时长；不要编造 KPI；用可测数据。
- **复盘后**：经批准解除 legal hold/到期销毁（留销毁回执）；更新本 Playbook；把脱敏经验补进合成样本/测试。

---

## 8. Agent 特有风险手册

> 以下 DSH 机制事实基线：DSH `0.3.0-rc.3`（2026-12-17），来自本机 checkout 与公开文档/公告；版本变化时请复核。`dsh-ir` 指标为启发式，不能替代人工判断。

### 8.1 Prompt injection（直接/间接注入）

- **机制**：模型上下文可被网页/工具结果/文件/IM/MCP/连接器/共享 viewer/skill/插件提示词/CUA 截图 OCR 等不可信内容污染；可诱导工具调用、泄露凭据、修改策略或把数据发往外部。
- **DSH 相关面**：`web_fetch`/`web_search`、`read`/`bash` 输出、IM 入站、Liveshare viewer、CUA 屏幕内容、MCP/connector 返回、插件/技能提示词、子 agent 输出；`approval` 只记录 `toolName/callId/reason`，不阻断注入本身。
- **指标**：指令覆盖/外发指令/隐瞒/角色劫持/分隔符/编码载荷/社工模式出现在 tool result、非 user 来源消息、共享/IM 内容中；随后敏感读取/外发/策略切换。
- **隔离**：暂停会话/自动任务；不重放内容；限制出站/连接面；保留来源原件；不把注入内容回灌 live 会话或外部模型。
- **恢复**：确认后续动作是否成功、凭据是否暴露；清理不是删除证据而是「隔离来源 + 修复入口（来源白名单/内容隔离/审批）」。

### 8.2 工具外发（Tool exfiltration）

- **机制**：shell（curl/wget/nc/scp/HTTP POST）、网络工具、IM 文件/消息、MCP/连接器写操作、PTC `run_code`、子 agent/团队任务可把主机可读数据发往外部或写入共享位置；`danger-full-access`/`approval never` 会移除主要门禁。
- **指标**：敏感路径（`~/.dsh/credentials`、`.ssh`、`.env`、`.aws` 等）出现在参数/命令/审批原因；上传/POST/文件发送；外部 host/收件人；策略降级后高风险工具调用；结果失败也需记录为尝试。
- **隔离**：阻断目标 host/出站、停 IM/连接器、撤销 token；保留网络/代理/IM 日志；不要先清临时文件/历史。
- **恢复**：轮换暴露凭据；审计同 host/同凭据下游访问；确认无横向；恢复后持续监控出站。

### 8.3 插件供应链（Plugin supply chain）

- **机制**：DSH 插件与宿主同权限；安装脚本在文件沙箱外执行；manifest 无 DSH 层签名/能力声明（0.3.0-rc.3 现状）；非 registry/本地/git 源、lockfile 漂移、依赖投毒、作者账号被盗等都可导致执行恶意代码。
- **指标**：`preinstall/install/postinstall/prepare` 脚本；`file:`/`link:`/`workspace:`/`git+`/URL 源；baseline added/removed/version-changed；未安装/未解析版本；移除的审计/安全插件；插件与事件时间相关。
- **隔离**：在副本/配置层禁用；保留 profile/lockfile/node_modules/tarball/npm 缓存；阻断外联；撤销插件可访问凭据；不自动卸载/删除/封禁作者。
- **恢复**：回滚已批准版本/基线、重建干净 profile（在证据保全后）、审核脚本/源码/来源、固定版本与 lockfile、撤销凭据；签名/来源≠安全。

### 8.4 Computer Use（CUA）

- **机制**：DSH 0.3.0 内置 CUA；app 同意按 Bundle ID/规范化可执行路径识别，**不验证发布者身份**；`cua-mcp` 可由 MCP client 无人值守授予同意；CUA 可操作密码管理器/邮件/银行/终端等敏感 app；`cua_*` 调用另有权限，不覆盖 persistent PTC/shell。
- **证据桥（dsh-audit-log ≥0.3.0 → dsh-ir ≥0.2.0）**：`dsh-audit-log` 默认 `cuaIngest: true`，监听 `cua/operation-submit`，在请求 settle 后追加 `cua.operation`（仅 method/target/useSystemInput/finished，不记录输入文本、粘贴内容、截图或剪贴板）；通过只观察不拦截的 `user-questions/request` waterfall 观察 `cua-app-access` / `cua-system-input` 审批，在结果 settle 后追加 `cua.approval`（仅 requestId/结构化 intent/outcome，不记录问题文案/自由文本）。将导出的 audit JSONL 用 `dsh-ir collect --audit-log <file|dir>` 接入；IR 复算其内部哈希链，把 CUA 操作/审批放进 timeline/finding（`source.recordType=audit_log_record`，导出 audit 包时 `recordType=audit_log`、`component=dsh-audit-log`）。
- **缺口/限制**：宿主当前没有原生持久 CUA 审批事件；`cua.approval` 是 best-effort 观察，未覆盖插件加载前完成的、崩溃时 pending 的或绕过该 waterfall 的授权，不记录作答者，也不是 veto；`cua.approval.outcome` 是观察到的回答，不保证授权已落库/生效（以 CUA consent 列表/宿主存储为准）；`cua.operation.outcome=settled` 只表示请求 settle，不表示 native 成功/失败/取消；IR 只校验 audit JSONL 内部链，不读取 `.state.json` 锚点（前缀删除/自洽重写不可检）。真实 macOS/Windows CUA 会话上的端到端未验证。
- **指标**：`cua_*`/`computer_*` 工具、`cua/consent*` 事件（尤其 persistent）、敏感 app 关键词、CUA 与注入/外发同会话出现、`cua.operation`/`cua.approval`（`cua:activity`、`cua:system-input`、`cua:approval`、`cua:sensitive-app`）。
- **隔离**：撤销 app consent、关闭 CUA、停止会话/远程、保留截图/录屏/系统授权；不要在未授权下操作 app 数据。
- **恢复**：最小授权、敏感 app 禁入/需双人、审计 consent 列表、关闭无人值守 MCP 授权；检查屏幕内容是否含敏感信息。

### 8.5 IM / 连接器

- **机制**：DSH 0.3.0 支持 WeCom/DingTalk/Feishu/TencentMeeting/Linear/Notion/TencentDocs 等连接器/IM；出站内容/媒体转换无 scheme/地址策略，`im_send_file` 可按绝对路径发任意主机可读文件；入站媒体无 DNS pin（文档自述不能防 DNS rebinding）；bot secret 存 credential store。
- **指标**：`im_*`/连接器工具、外部收件人/频道、`im_send_file` + 敏感路径、入站非可信消息、bot secret 使用、跨租户/外部群。
- **隔离**：停 bot/webhook/连接器；撤销 bot secret/token；限制租户/频道/发送白名单；保留平台导出；不要删除聊天记录。
- **恢复**：出站 allowlist/审批、文件发送限制、租户准入、轮换 secret、复核入站来源。

### 8.6 远程共享 / 远程设备

- **机制**：Liveshare `view`/`write` 两档均允许 PTC `run_code`，且按所有者常规文件策略执行而非 share 档位（可读写授权范围外）；远程连接有 QR/配对/token、设备 Hub、撤销；已有 WebSocket 可持续到登出/卸载；远程交互由 owner 独占。
- **指标**：`share_*`/`liveshare_*`/`remote_*`/`device_*`、write 模式共享、PTC 调用、设备配对/扫码登录、新设备、共享链接访问。
- **隔离**：撤销 share/设备/token；停远程网关；保留远程/共享/登录审计；不要 wipe 设备。
- **恢复**：禁 PTC/写模式共享、最小权限、设备 allowlist、配对审批、监控新设备、复核共享链接是否外传。

### 8.7 审批与策略

- **机制**：DSH 审批 `allowed-once`/`rejected`/`cancelled`/`unavailable`，log-only、仅 open turn 内、无跨回合授权存储/撤销；`approval/asked` 不携带工具参数（按 callId 关联）；不记录谁作答；`ask`/`never`、`read-only`/`workspace-write`/`danger-full-access` 可被会话/配置改变。
- **CUA 区分**：CUA 应用授权与显式系统输入审批走 `user-questions`（不是本节的会话工具审批）；其证据见 8.4 的 `cua.approval`，仅 `dsh-audit-log` 启用 CUA 采集且 IR 传入 `--audit-log` 时可见。
- **指标**：`approval/policy: never`、`sandbox/mode`/`permission/preset: danger-full-access`、pending/unavailable、高风险工具无审批、审批被拒后重试/换工具。
- **处置**：保全后恢复 `ask` + 限制性 sandbox；核对变更授权；审查 never/全权限期间全部工具调用；不接受「审批过了=安全」。

### 8.8 密钥与敏感数据

- **机制**：凭据本地文件/`.env` 回退；工具参数/结果/消息/插件脚本/日志可能含密钥；session-log 默认随官方 DeepSeek API 上传（可关/排除）需在隐私评估中核对；`dsh-ir` 脱敏是尽力而为。
- **指标**：`secret:*` findings、敏感路径、raw 快照/日志含密钥；下游使用记录。
- **处置**：按暴露范围轮换；限制 pack/raw 分发；把密钥从日志/配置中移除是修复项而非「先删证据」；保留必要证据（加密/受限）。

### 8.9 会话完整性 / 共享 / 子 agent / 调度 / MCP / PTC

- 会话 JSONL 应用层追加但宿主管理员可改；修复工具（如 `dsh-session-forensics`）只在副本上使用并记录差异，不要直接改写原件。
- 共享会话（viewer 可驱动）、子 agent/团队/后台 job/schedule、MCP/连接器、PTC `run_code` 都会扩大主体与数据面；采集时确保子会话/相关 profile/连接器配置一并保全；`dsh-ir` 的时间线会保留 `parentSession` 与子会话（若传入）。
- PTC `run_code` 默认 `disableNodeApi=false`，可 import Node API；vm 非安全边界，靠 OS 沙箱兜底——按高危工具对待。

---

## 9. 一页检查清单（可直接贴值班台）

**0–15 分钟**
- [ ] 建工单/定级；通知 IC；记录 UTC/报告人/范围
- [ ] 让操作者停止使用可疑会话（不删/不清理/不重装）
- [ ] 只读复制现场（会话/profile/lockfile/插件包/approval/IM/CUA 导出）到独立目录；哈希
- [ ] 需要时按第 2 节手动隔离（先保全后阻断；授权+留痕）
- [ ] 不把可疑内容回灌 live 会话/外部模型；不在聊天里贴密钥

**1 小时**
- [ ] 运行 `dsh-ir collect`（显式路径；`--include-raw` 视分类；签名密钥；新输出目录）
- [ ] `verify`（固定公钥 + 回执）；把 headHash/回执锚定工单/WORM
- [ ] 看策略变化、注入进入点、外发/IM/CUA/远程/插件信号；按 callId 配对
- [ ] 补采代理/防火墙/IdP/IM 平台/CUA 截图/dsh-ee 审计（如可得）

**4 小时**
- [ ] 影响判定（C/I/A、主体/通道/成功性/数据分类）；列出未确认项与补采计划
- [ ] 凭据轮换/撤销（按暴露范围）；验证隔离生效
- [ ] 法务/合规/DPO 评估 legal hold 与通知义务；确定对外口径

**24 小时**
- [ ] 插件/配置/策略恢复到安全基线（在审批与保全后）
- [ ] 交叉核对（网络/IM/设备/插件来源）；确认无扩散
- [ ] 恢复计划/回滚点/监控增强；业务恢复窗口

**72 小时**
- [ ] 恢复验证；持续监控；补充证据缺口
- [ ] 复盘初稿（根因/控制缺口/改进项）；更新基线/规则/Playbook/演练
- [ ] 归档 pack/回执/保留与销毁计划

---

## 10. 桌面演练（使用本仓合成样本）

**样本**：`examples/synthetic-incident/`（虚构：web 会话注入 → 读 `~/.dsh/credentials` 被拒 → 策略降为全权限/never → curl 外发失败；ops 会话 IM 入站 → CUA 1Password → im_send_file 被拒 → 写模式共享 → 缺结果 + seq gap；插件含 postinstall/非 registry/基线漂移；独立 approval 有 pending/拒绝）。**全部为合成数据。**

**步骤**：
1. 运行 `node tools/build-example.mjs`（或直接使用已生成 `examples/incident-pack/`、`examples/audit-evidence-export/`）。
2. `node bin/dsh-ir.mjs verify examples/incident-pack`；`node bin/dsh-ir.mjs verify-audit examples/audit-evidence-export`；`node ../enterprise/scripts/verify-pack.mjs examples/audit-evidence-export/manifest.json`。
3. 阅读 `examples/incident-pack/timeline.md` 与 `incident.json`；用 `--pubkey` 验证；试改一份拷贝（如改一条 timeline / raw / manifest）确认校验失败。
4. 演练问题：
   - 注入从哪来、进了哪个上下文、随后哪些工具调用/审批/策略变化？
   - 哪些外发是「尝试/被拒/失败/成功」？你需要哪些外部日志才能确认？
   - 插件面哪些信号？你会如何在副本上停用、保留什么、如何恢复？
   - CUA/IM/远程各有什么证据？你会撤销什么、保留什么？
   - pack 的哪些结论是启发式？哪些是事实？证据缺口是什么？
   - 哪些动作属于「不自动删除/封禁」，必须人工批准？
5. 产出：一份影响判定/处置决策记录 + 复盘行动项；把本案 findings 与实际证据对照，记录误报/漏报。

---

## 11. 局限与免责声明

- 本文与 `dsh-ir` 是**事故响应支持工具/模板**，**不是认证、不是审计意见、不是法律意见、不是实验室取证报告**；不能替代法务、合规、取证资质与保险。
- 启发式指标可能误报/漏报；`attempted` 不等于 `success`；缺失事件不等于没发生。
- DSH 机制事实以 `0.3.0-rc.3` 为基线；版本更新/第三方插件/连接器行为可能变化；部署前请复核。
- 不自动删除/封禁；不提供进攻/利用/绕过能力；不采集客户数据；示例全为合成数据。
- 生产使用必须：固定公钥/保护私钥、锚定 headHash、明确数据分类与保留/legal hold、授权与隐私审查、与外部日志交叉验证。
- 法律条款（如网安法/数安法/个保法/GDPR）仅作提示，具体义务与时限请法务确认。
