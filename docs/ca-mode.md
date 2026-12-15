# CA 模式配置与运维（Windows）

[English](ca-mode.en.md)

CA 模式让 bwssh 不再从 Bitwarden 读取长期私钥，而是：

1. 用 MDM 预置的一次性 token 注册设备，取得 mTLS 设备证书和短时 device token；
2. 首次连接（或证书即将过期）时，为本次目标生成一把**只在内存中的 Ed25519 临时密钥**；
3. 向企业 CA 申请 60–3600 秒的短时用户证书；
4. 由 SSH agent 把证书交给 `ssh`，并用临时私钥完成认证签名；
5. 把签发/拒绝/超时等事件写入本地审计发件箱，签名后批量上传 CA。

契约版本：CA API / 审计事件 **v1.3.0**（`ssh-ca-center`）。当前 CA 模式由 Windows 桌面应用提供；macOS 版仍走 Bitwarden。

> 范围说明：S9 的自动化端到端测试到 **agent 完成签名** 为止（CI 不启动真实 `sshd`），真实 SSH 登录请按文末的[手动验收](#手动-ssh-验收)执行。

## 1. 配置总览

| 位置 | 内容 |
| --- | --- |
| `%LOCALAPPDATA%\BwSshAgent\settings.json` | `Mode` = `CA`，`CaManifestPath` = manifest 路径 |
| manifest（MDM 下发） | CA 地址、固定信任的 TLS CA bundle 及其 SHA-256、targets.json、注册 token 来源、Subject 配置 |
| `targets.json`（MDM 下发） | SSH 目标 → `Target_UUID` / IP / Principal / 跳板机映射 |
| `%LOCALAPPDATA%\BwSshAgent\ca\ca-identity.dat` | DPAPI（CurrentUser）保护的身份 blob：mTLS PFX、device token、设备 UUID |
| `%LOCALAPPDATA%\BwSshAgent\ca\audit-outbox\` | 审计发件箱（Windows 上 DPAPI 保护的 JSONL/JSON） |

`settings.json` 示例：

```json
{
  "Mode": "CA",
  "CaManifestPath": "C:\\ProgramData\\bwssh\\manifest.json"
}
```

也可以在应用内“设置 → 凭据来源”选择 CA，填写 manifest 路径后点“注册 / 重新注册设备”。模式拼写错误时 bwssh **不会**回退到 Bitwarden，而是禁用签名并显示配置错误页。

### 启动与失败关闭

- CA 模式从不要求 Bitwarden 登录。
- manifest 缺失、路径非法、bundle 指纹不匹配、targets 无法解析时，启动直接进入配置错误页，不签发任何证书。
- 没有设备身份、token 过期，或 CA 返回 401/403 时，界面提示“需要注册”；此时所有签名请求失败关闭（`ssh-add -L` 为空）。

## 2. manifest 格式

路径字段相对于 manifest 所在目录解析。示例：

```json
{
  "ca_base_url": "https://ca.corp.example.com",
  "tls_ca_bundle": "ca-bundle.pem",
  "tls_ca_bundle_sha256": "9f2c...64-hex...",
  "targets": "targets.json",
  "targets_sha256": "4a7d...64-hex...",
  "enrollment_token_file": "enroll.token",
  "hostname": "win-alice-01.corp.example.com",
  "device_uuid": "0f1e2d3c-4b5a-6978-8a9b-0c1d2e3f4a5b",
  "profile": {
    "subject_uuid": "c1d2e3f4-a5b6-4c7d-8e9f-0a1b2c3d4e5f",
    "subject_account": "alice@corp.example.com",
    "subject_type": "HUMAN",
    "initiator_ip": "10.10.20.15",
    "initiator_account": "CORP\\alice",
    "approver_device_uuid": "0f1e2d3c-4b5a-6978-8a9b-0c1d2e3f4a5b",
    "ttl_seconds": 300
  }
}
```

| 字段 | 必填 | 说明 |
| --- | --- | --- |
| `ca_base_url` | 是 | 必须是 `https://`，不能内嵌用户名/密码 |
| `tls_ca_bundle` | 是 | PEM，可含多张根证书；相对 manifest 目录 |
| `tls_ca_bundle_sha256` | 是 | 对 bundle **原始字节**计算的 SHA-256，64 位十六进制；不接受 TOFU |
| `targets` | 是 | targets.json 路径 |
| `targets_sha256` | 否（建议必填） | 对 targets.json **原始字节**计算的 SHA-256；填写后不匹配即失败关闭，防止目标映射被替换 |
| `enrollment_token_file` | 二选一 | 一次性 token 文件；读取后立即删除 |
| `enrollment_token_env` | 二选一 | 从环境变量读取一次性 token；两者不能同时配置 |
| `approver_token_file` | 否 | 企业 IdP/MDM 维护的短时 approver JWT 文件（仅当前用户可读）；审批时每次重新读取，不缓存、不写入 |
| `approver_token_env` | 否 | 从环境变量读取短时 approver JWT；与 `approver_token_file` 最多配置一个 |
| `device_uuid` | 否 | MDM 预分配设备 UUID；不填则本机首次注册时生成并持久化 |
| `hostname` | 否 | 注册用主机名；默认 `Environment.MachineName` |
| `profile` | 是 | 审计 Subject 配置，见下表 |

`profile` 字段：

| 字段 | 必填 | 说明 |
| --- | --- | --- |
| `subject_uuid` | 是 | 审计中的真实用户/服务 UUID，**不能等于设备 UUID** |
| `subject_account` | 是 | 例如 `alice@corp.example.com` |
| `subject_type` | 是 | `HUMAN` 或 `SERVICE` |
| `subject_owner_uuid` | SERVICE 必填 | HUMAN 必须不填 |
| `initiator_ip` | 是 | 本机在工作区网络中的 IP（用于审计 `Initiator_IP`） |
| `initiator_account` | 否 | 本机账号名 |
| `approver_device_uuid` | 否 | 审批设备 UUID（仅审计） |
| `ttl_seconds` | 否 | 申请 TTL，默认 300；实现会裁剪到 60–3600 |
| `principals` | 否 | 无 SSH 用户名且目标未配 Principal 时的默认 Principal |

### TLS 信任与固定指纹

- 客户端只信任 `tls_ca_bundle` 中的根证书，使用自定义根做链校验，不回退到 Windows 机器证书库。
- bundle 的 SHA-256 必须与 MDM 下发值逐字节一致（换行、BOM、编码不同都会失败）。
- 签发前请用十六进制小写保存指纹：

  PowerShell：

  ```powershell
  (Get-FileHash -Algorithm SHA256 .\ca-bundle.pem).Hash.ToLowerInvariant()
  ```

  Linux/macOS：

  ```sh
  sha256sum ca-bundle.pem
  ```

### 文件权限

- manifest、targets.json 和 TLS bundle 必须是受信主体可读但**不可被普通用户写入**的文件：
  - Windows：文件本身不能是 symlink/reparse point，祖先目录也不能是 reparse point。文件 ACL 不允许 `Everyone`/`Authenticated Users`/`Users`/`Anonymous` 拥有可替换文件内容的权限（`WriteData`/`AppendData`/`Delete`/`ChangePermissions`/`TakeOwnership` 等）。对**目录**只把可替换目录项的权限视为危险（`Delete`/`DeleteSubdirectoriesAndFiles`/`ChangePermissions`/`TakeOwnership`）；`CreateFiles`/`WriteData`/`CreateDirectories`/`AppendData` 只能在目录内新建条目，不能删除或重命名目录本身，因此 `C:\Users` 继承的 `WD` 和 `C:\ProgramData` 继承的 `AD` 都不会被误判。`Modify`/`FullControl` 是**复合权限**，它们被拒绝是因为其中包含 `Delete`/`ChangePermissions` 等危险原始权限，而不是因为把复合位与原始权限位混为一谈。允许管理员或 SYSTEM 拥有并下发文件，`C:\ProgramData\bwssh\` 是正常部署方式；客户端打开文件后按句柄校验 ACL，并向上遍历所有祖先目录，而不是要求文件所有者等于当前登录用户。
  - Linux/macOS：文件本身不能是 symlink；合法的系统符号链接祖先（例如 macOS `/var` → `/private/var`、`/tmp` 链接）会被解析为真实路径后再校验。祖先目录不允许 group/other 写位，除非该目录带 sticky 位；sticky 祖先必须属于当前用户或 root。**sticky 判定以解析后的真实链为准**：只有解析链上存在 sticky 祖先（例如 `/tmp`）时，才要求 sticky 边界之下（含所有中间目录与信任根**文件本身**）的所有组件属于当前用户或 root，防止其他账号替换其控制的目录项或文件内容；`/tmp` 内的符号链接若解析到外部非 sticky 路径，则只按非 sticky 规则校验，不会因为链接本身位于 `/tmp` 就要求外部路径也属于当前用户/root。非 sticky 祖先只要求 group/other 不可写，因此 root、管理员或 service 账号拥有的 `0755` MDM 目录是允许的——这是**有意的权衡**：该目录的 owner（通常是管理员或 service 账号）仍可重命名或替换自己拥有的目录项，客户端把“由管理员/服务账号拥有并下发”视为可信部署，而不是声称不存在替换风险。由其他用户拥有的符号链接仍会被拒绝，防止链接被重定向（文件 `chmod 644` 或更严格，目录 `chmod 755` 或更严格）。token 仍要求 `0600`。
- bundle 与 manifest/targets 使用同一套“受信配置”规则：允许 MDM 在管理员目录下发，但拒绝不受信主体写入；固定的 `tls_ca_bundle_sha256` 仍然强制。
- Windows：读取前会把 manifest 引用的 token 文件 ACL 收紧到当前账号；token 仅当前用户可读。
- Linux/macOS（测试与排查时）：token 必须是 `0600`，否则直接失败关闭。
- 建议在 manifest 中同时配置 `targets_sha256`，把 targets.json 的内容也固定下来。

### 注册 token 格式

支持两种形式：

1. **不透明 token**：单个字符串（32–8192 个可打印 ASCII 可见字符，即 `0x21`–`0x7E`），不含内部结构。token 会原样放进 HTTP `Authorization` 请求头，因此非 ASCII 字符、控制字符、空白、U+FFFD 替换字符和不可见格式字符都会被拒绝；长度按 Unicode 码点计算，而不是 UTF-16 code unit。
2. **JSON token descriptor**：MDM 需要同时绑定 Subject 时使用：

   ```json
   {
     "token": "opaque-token-value-at-least-32-chars",
     "subject_uuid": "c1d2e3f4-a5b6-4c7d-8e9f-0a1b2c3d4e5f",
     "expires_at": "2026-12-13T12:00:00Z"
   }
   ```

   - `subject_uuid` 可选；提供时必须与 manifest `profile.subject_uuid` 一致，否则本地直接拒绝，不发起注册。
   - `expires_at` 可选；已过期时本地直接拒绝。
   - descriptor 只做本地一致性和过期检查；CA 仍会独立验证 token 本身。
   - 文件编码：UTF-8（可带 BOM），也支持带 `FF FE`/`FE FF` BOM 的 UTF-16LE/BE，便于 PowerShell 5.1 的 `Set-Content -Encoding Unicode` 直接写出 descriptor；截断或非法 UTF-16 会明确报错，且不会删除 token 文件。
   - 两种格式都是一次性的：读取后立即删除文件/清空环境变量，不落日志、不写入设置。
   - 客户端不支持 token 刷新、撤销或重复使用；401/403 或过期后只能由 MDM 重新下发。

> **客户端 token 字符集限制（与契约的已知差异）**：注册 token 和 CA 下发的 device token 都会原样放进 HTTP `Authorization: Bearer` 请求头，因此客户端只接受 **可打印 ASCII 可见字符（`0x21`–`0x7E`、32–8192 个码点）**。CA 返回的 `device_token` 若含非 ASCII、空白或控制字符，客户端会在写入身份前拒绝注册（`device_token is malformed`）；`ca-identity.dat` 中已有的畸形 token 也会被当作不支持的记录忽略并要求重新注册。契约 v1.3.0 目前**没有**对 `device_token` 字符集做规范性描述，此限制是客户端实现约定，已在 `wuyuzaddd/ssh-ca-center` 开 follow-up issue（wuyuzaddd/ssh-ca-center#107）请求补充 description-only 说明（不改契约版本）。

### 注册 token 生命周期

- 由 MDM/CMDB 预置，**一次性**。读取后无论注册成功与否都会删除 token 文件并清空内存中的值。
- CA 返回 401/403 表示 token 已用、过期或绑定错误；需要 MDM 重新下发 token 后再注册，客户端不会自动重试或刷新。
- device token 有独立有效期；过期后 `EnrollmentRequired` 为真，必须重新注册。

## 3. targets.json 格式

CA 模式不会猜测目标 UUID 或 IP；没有匹配项时 SSH 直接失败并提示目标未映射。

```json
{
  "version": 1,
  "targets": [
    {
      "target_uuid": "9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d",
      "hostname": "prod-db-01.corp.example.com",
      "ip": "10.0.30.8",
      "match": ["prod-db-01", "prod-db-01.corp.example.com", "10.0.30.8"],
      "principals": ["deploy"],
      "principal_map": { "alice": "deploy" },
      "transport_hop": {
        "uuid": "1a2b3c4d-6e5f-4a3b-9c8d-7e6f5a4b3c2d",
        "hostname": "bastion-a.corp.example.com",
        "ip": "10.0.40.5",
        "match": ["bastion-a", "jump.corp.example.com"]
      }
    }
  ]
}
```

| 字段 | 必填 | 说明 |
| --- | --- | --- |
| `version` | 是 | 目前只支持 `1` |
| `target_uuid` | 是 | 规范 UUID，必须与 CMDB/CA 一致；禁止自动生成 |
| `hostname` | 是 | 审计与证书用目标主机名（RFC 1123） |
| `ip` | 是 | 审计用目标 IP |
| `match` | 否 | `ssh` 命令行可用的主机名/IP/别名；支持 `host:port`；默认 `[hostname, ip]` |
| `principals` | 否 | 未取得 SSH 用户名时的默认 Principal 列表 |
| `principal_map` | 否 | SSH 用户名 → 证书 Principal，例如 `alice → deploy` |
| `transport_hop` | 否 | `ssh -J` 跳板机映射；有 `-J` 时必须配置 |
| `transport_hop.uuid/hostname/ip` | 是（配置跳板时） | 审计 `TransportHop_*` |
| `transport_hop.match` | 否 | `-J` 参数可用的主机名/IP，默认 `[hostname, ip]` |

匹配规则：

- `match` 大小写不敏感；同一主机名重复映射到不同 `target_uuid` 会直接报配置错误。
- `port` 可写成 `prod-db-01:2222`；默认端口 22。
- `ssh -J` 的跳板主机必须命中 `transport_hop.match`，否则拒绝签发（不会伪造审计字段）。
- Principal 必须是目标账号名，不能是 UUID；证书的 Principal、Key ID、Comment 都不会包含设备 UUID。

## 4. 证书生命周期

1. `ssh` 请求身份列表（`ListAsync`）时，bwssh 从进程链解析目标（支持 `user@host[:port]`、`ssh://`、`-J`）。
2. 目标解析到 `targets.json` 后，生成新的 Ed25519 临时密钥（内存），`POST /v1/certificates` 并轮询 `GET /v1/certificates/{request_id}`（支持 ETag / 304 / 长轮询）。
3. 只有 `ISSUED` 才安装证书；`DENIED` / `EXPIRED` / `CANCELLED` / `FAILED` 都会结束本次申请并在界面显示状态，不安装任何证书。
4. 同一目标、同一连接模式、同一 Principal 集合且证书剩余有效期 > 60 秒时复用，不重复申请。
5. 证书到期前 30 秒不再用于签名；下次连接自动重新申请。
6. 手动/空闲/锁屏锁定会立即销毁所有临时私钥和证书，`ssh-add -L` 变空，签名返回失败。
7. 设备 token 过期或 CA 返回 401/403：销毁全部临时密钥并进入“需要注册”状态，等待 MDM 重新注册。

申请的 TTL 会被裁剪到契约窗口（60–3600 秒）；CA 可以返回更严格的有效期。bwssh 会校验返回证书的 key id、指纹、有效期和 Principal 与响应一致，不一致则丢弃。

## 5. 审计发件箱与上传

- 位置：`%LOCALAPPDATA%\BwSshAgent\ca\audit-outbox\`（`pending.jsonl`、`rejected.jsonl`、`inflight.json`）。Windows 上记录使用 DPAPI 保护；不会写入 token、私钥或证书 blob。
- 记录事件：`REQUEST_RECEIVED`、`CERTIFICATE_ISSUED`、`ISSUANCE_FAILED`、`REQUEST_EXPIRED`、`REQUEST_CANCELLED`（字段遵循 `audit-event.schema.json`，SchemaVersion `1.0`）。
- 上限：5000 条事件 / 4 MiB / 保留 7 天；超限时按时间丢弃最旧事件，损坏记录进入 `rejected.jsonl`（上限 1000 条）。
- 每个批次：
  - `batch_id` 同时作为 `Idempotency-Key`；
  - 使用注册设备的 ECDSA P-256 私钥，对 RFC 8785 规范化后的 `{batch_id, device_uuid, sent_at, events}` 签名；
  - `signature.key_id` = 设备 UUID，算法 `ECDSA_P256`，`batch_hash` = 规范化字节的 SHA-256；
  - 重试沿用同一 `batch_id`，失败后重启不会产生两个不同内容但同 ID 的批次。
- 上传时机：首次连接签发前、每次记录事件后、锁定、退出、每分钟清理。传输失败按指数退避（最多 3 次）；413 会拆分批次后重传。
- CA 侧按 `batch_id` / `event_id` 幂等入库；成功后本地删除对应事件。

## 6. 审批收件箱（Windows）

CA 模式下，仅 `approval_capable=true` 的设备在导航栏显示“审批”页（需要在 manifest 配置 `approver_token_file` 或 `approver_token_env`）。

- 列表：`GET /v1/approvals/pending`，按响应中的 `next_cursor` 取完整分页，并按 `poll_after_seconds`（1–60 秒）自动刷新；详情 `GET /v1/approvals/{request_id}` 按最新 `revision` 刷新。
- 详情展示 Subject、Initiator、Target、TransportHop、App_Context/Source、principals、公钥算法与 SHA-256 指纹（不展示完整公钥/私钥）、risk、revision、到期时间、策略与 `remembered_authorization` 的 matched/scope。界面明确提示“永久批准 ≠ 永久证书”。
- 审批路由：展示 `approver_device_uuid` 与 `approval_fallback_at`。未指定 Approver Device 时显示“默认自己批自己 / 待路由”；指定本机或其他 Approver Device 时显示对应 UUID。指定设备未响应时按服务端 `approval_fallback_at`（以 `server_time` 校准）倒计时，到期后显示 Approval Fallback 已开放，同一 Subject 的其他 GUI Client 可审批。
- 非 GUI Client 或 `approval_capable=false` 的设备无法拉取待审批或提交决策，并显示明确错误；是否具备审批能力只由服务端注册结果决定。
- 决策：`POST /v1/approvals/{request_id}/decision`，必须先通过 Windows Hello 本地门禁；请求固定携带 `approver.auth_method=WINDOWS_HELLO`、由已注册设备密钥对 UTF-8 `request_id + "\n" + decimal(expected_revision) + "\n" + decision` 的签名断言（base64）以及 `Idempotency-Key`。DENY 必须填写原因。客户端永远不发送 `LOCAL_GRANT`。
- single-device 与双人审批强制完全由 CA 执行；客户端不发送也不解析 v1.4.0 不存在的 `required_approvals`/`single_device_mode` 字段，只展示服务端状态与错误。403（路由、fallback 未开放/禁用、跨 Subject、无权限）、409（revision 冲突/已被处理/重复审批）以及服务端拒绝的 single-device/双人规则都会显示明确提示；409 会刷新列表/详情。401/超时/无权限有独立提示。`approver_token_file`/`approver_token_env` 读取的短时 JWT 必须包含 `sub`、`device_uuid`、`amr=WINDOWS_HELLO`、`auth_time`、`aud`、`exp`，TTL ≤5 分钟并与设备 mTLS 证书指纹绑定；bwssh 不落盘、不写日志，也不提供 CA token 签发端点。
- 审批/授权审计事件只由 CA 产生；客户端不伪造 `APPROVAL_*`，原有 Bitwarden 模式不受影响。
- 设备生命周期（契约 v1.4.0）：设备页通过设备令牌 + mTLS 读取 `GET /v1/devices/{device_uuid}` 与 `GET /v1/devices/{device_uuid}/events`，展示 `approval_capable`、`last_seen_at`、`last_approval_at`、`approval_revoked_at`、`revoked_at`/原因、`revision` 以及服务端下发的无审批/无认证活动闲置阈值。v1 没有 heartbeat 写入端点；`last_seen_at`/`last_approval_at` 为空时按 `created_at` 回退并标记未知，恰好等于阈值即视为到期；接近阈值、已撤销或 `approval_capable=false` 时提示重新指定审批设备，并禁用审批入口且说明原因。事件历史只读、按 `next_cursor` 分页、有明确空状态，不展示 token/私钥等敏感材料；审批页每次轮询和决策后都会刷新设备状态，以便在设备撤销或审批能力撤销后立即禁用审批入口。

## 7. LocalGrant 与自动签发（Windows）

设置 → CA 面板显示 LocalGrant 区域。LocalGrant 是客户端本地的免审批授权，不是服务端长期授权，不改变证书 TTL，也不允许离线签发。

- 作用域固定且严格：设备 UUID + 进程实例（镜像路径 + PID + 创建时间）+ Target UUID + 单个 Principal + 请求公钥 SHA-256 指纹；任一不匹配都不会复用。
- 有效期 1–1440 分钟（默认 15，最大 24h）；过期授权本地拒绝并从存储中清理。
- 存储为单个 DPAPI（CurrentUser）保护的 blob（`ca\local-grants.dat`），不含私钥或 bearer token；新进程启动时丢弃旧 blob，授权不跨重启。
- 锁屏、睡眠/挂起、退出、重启、手动撤销、设备撤权会立即清除授权。解锁/恢复需要重新通过 Windows Hello 再认证；启用自动签发还需显式二次确认勾选 + Windows Hello 再认证；不要求每次签发都再认证。
- 启用自动签发且已再认证时，bwssh 使用注册设备的 ECDSA P-256 密钥（SHA-256 上的 ASN.1 DER 签名）对契约规范载荷 `grant_id|device_uuid|process_identity|target_uuid|principal|public_key_fingerprint_sha256|issued_at|expires_at`（UTC RFC3339Nano 时间戳）签名，并在 `POST /v1/certificates` 中携带 `local_grant`。不存在人工 `auto_sign` 响应字段；可观察结果是 `ISSUED` 或 Problem/签发失败原因。
- CA 是审批/授权审计的唯一事实源；bwssh 不产生 `LOCAL_GRANT` / `AUTO_SIGN` 审批审计事件，也不离线签发。

## 8. 故障排查

| 现象 | 可能原因 | 处理 |
| --- | --- | --- |
| 界面提示“需要注册”，`ssh-add -L` 为空 | 没有身份、device token 过期、CA 401/403、token 已用 | 让 MDM 重新下发一次性 token；在“设置”中重新注册；不要复用旧 token |
| 启动进入“配置错误”页 | `Mode` 拼写错误、manifest 路径为空、manifest/targets 不存在或 JSON 非法 | 修正 `settings.json` 的 `Mode`/`CaManifestPath`；查看应用日志中的具体错误 |
| 报 `Pinned TLS CA bundle digest does not match` | bundle 内容或指纹被改动（CRLF/BOM/证书轮换） | 重新下发 bundle，并用原始字节重新计算 SHA-256 后同步 manifest |
| 报 bundle 被非受信主体写入 / 无法读取 | 文件或祖先目录权限过宽、最终文件是链接、链接所有者不可信，或路径不可读 | Windows 收紧 ACL（目录只把 `Delete`/`DeleteSubdirectoriesAndFiles`/`ChangePermissions`/`TakeOwnership` 当作可替换；`CreateFiles`/`CreateDirectories`/`AppendData` 不算；`Modify`/`FullControl` 因包含前者而被拒绝）；Unix 文件 `chmod 644`、祖先目录 `chmod 755`，sticky 目录必须属于当前用户/root，链接必须由可信用户拥有；确认 manifest 路径 |
| 报 `SSH destination ... is not mapped` | 目标不在 targets.json，或使用了未配置的 `-J` | 在 MDM 中补 `match` / `transport_hop`；确认 `host:port` 写法 |
| 报 `does not match the MDM transport hop` | `-J` 与 `transport_hop.match` 不一致 | 修正 targets.json 或使用配置中的跳板机别名 |
| 报 `No SSH user and no MDM principal` | 命令没有用户名且目标没有 `principals` | 使用 `user@host` 或补 targets.json `principals` / `principal_map` |
| 审计积压（`pending.jsonl` 持续增长） | CA 不可达、401/403、持续 5xx | 先恢复网络/重新注册；413 会自动拆分；不要删除 `ca-identity.dat`，否则丢失签名身份 |
| 证书被拒绝/过期 | CA 审批未通过、策略拒绝、超过申请截止 | 查看应用状态与 CA 审计；`DENIED` / `EXPIRED` 不会安装证书，重试会重新申请 |
| 锁屏后签名失败 | 主动锁定销毁临时密钥 | 解锁后重新连接；CA 模式不会缓存私钥 |

诊断建议：

- 应用日志：`%LOCALAPPDATA%\BwSshAgent\app.log`（不会包含 token/私钥）。
- 复现一次连接后查看 CA 侧的 enroll / certificate / audit 记录。
- 客户端可用 `ssh-add -L` 确认当前证书；`ssh-keygen -L -f <cert.pub>` 查看 Principal、有效期、Key ID。
- 若要重新开始注册：停止 bwssh，删除 `%LOCALAPPDATA%\BwSshAgent\ca`（含旧 token 与审计发件箱），再让 MDM 下发新 token。审计未上传的事件会丢失，除非先完成上传。

## 9. 安全说明

- **没有 TOFU**：TLS 只信任 MDM 固定的 bundle，且 bundle 由 SHA-256 固定；主机名不匹配立即失败。
- **临时私钥不落盘**：Ed25519 私钥只在进程内存中；锁定、过期、退出时清零/销毁；不会写入日志、审计、证书或缓存。
- **设备私钥受 DPAPI 保护**：mTLS PFX、device token、设备 UUID 一起存放在 `ca-identity.dat`，只有当前 Windows 用户可解密；文件本身是密文，不包含 PEM/JSON 明文。
- **LocalGrant 存储受 DPAPI 保护并绑定进程**：`ca\local-grants.dat` 为密文，锁屏/退出/撤销即清除，重启后丢弃；授权绑定到精确的设备/进程/目标/Principal/公钥指纹。
- **证书最小化**：短时（默认 5 分钟）、仅目标 Principal；不含设备 UUID；不能用于其他目标（CA 侧策略 + TTL）。
- **审计防篡改**：批次由设备注册密钥签名；`key_id` 绑定设备 UUID；本地仅缓存、不提供用户查询接口。
- **失败关闭**：pin 不匹配、targets 不认识、token 过期、401/403、证书校验不一致时都不签名。
- **网络**：只允许 HTTPS，禁止重定向、Cookie、压缩和凭据内嵌；401/403 不重试。

## 10. 自动化测试范围与手动 SSH 验收

### 自动化（CI）

`tests/BwSshAgent.Core.Tests/CaMockEndToEndTests.cs` 在 Windows x64/arm64 原生 CI runner 上按对应架构构建并运行：

- 启动 loopback `SslStream` HTTPS mock CA，使用自签名根 + 客户端固定 bundle 指纹；
- 注册（无客户端证书）→ 证书申请/轮询（mTLS + Bearer）→ 安装证书 → `AgentService` 签名 → 审计批次上传；
- mock CA 用**注册时的公钥**独立验证审计签名与 RFC 8785 规范字节，并校验 JSON Schema；
- 用真实 `ssh-keygen -s` 签发证书、`ssh-keygen -L` 检查类型/Principal/有效期/Key ID；
- 断言证书与 agent identity 的 Principal/Key ID/Comment 不含设备 UUID；
- 扫描客户端数据目录与日志：无临时私钥、无证书 blob、无 device token 明文，身份文件为 DPAPI/不透明密文；
- 错误指纹的 bundle 在建立 TLS 前失败，且不会发出注册请求。

CI 不启动真实 `sshd`，因此“服务器接受证书并完成登录”属于手动验收。

### 手动 SSH 验收

在一台测试服务器上（可由 CA 管理员操作）：

1. 把 CA 的用户证书公钥放进服务器文件，例如 `/etc/ssh/ca_user_keys.pub`。

   ```text
   # sshd_config
   PubkeyAuthentication yes
   TrustedUserCAKeys /etc/ssh/ca_user_keys.pub
   ```

2. 重载 `sshd`（`sudo systemctl reload sshd`）。
3. 在已注册的 Windows 客户端连接：`ssh alice@prod-db-01`。
4. 用 `ssh -vv alice@prod-db-01` 确认日志中出现
   `Server accepts key: ... ssh-ed25519-cert-v01@openssh.com`，且登录成功。
5. 用 `ssh-add -L` 取得证书，执行 `ssh-keygen -L -f cert.pub`，核对：
   - `Type:` 为 `ssh-ed25519-cert-v01@openssh.com`；
   - `Principals:` 只有目标账号（例如 `deploy`）；
   - `Valid:` 在 TTL 窗口内；
   - `Key ID:` / `Comment:` 不含设备 UUID。
6. 等待证书过期（或把 manifest 的 TTL 调到 60 秒），再次连接：应自动申请新证书并成功。
7. 在 bwssh 中锁定（托盘/菜单栏“锁定”或空闲自动锁定），确认 `ssh-add -L` 为空、`ssh` 无法用旧证书登录；解锁后重新连接可恢复。
8. 在 CA 审计中确认出现对应的 `REQUEST_RECEIVED` / `CERTIFICATE_ISSUED`，且签名可通过 CA 校验。

CA 侧吊销、审批与策略由 CA 服务负责；bwssh 不缓存长期证书，也不实现本地吊销列表。

## 11. 非 CA 模式

默认仍是 Bitwarden 模式，行为、密钥管理、审批、审计与之前完全一致。CA 模式的代码只在 `Mode=CA` 时构造；切换模式不需要迁移现有密码库数据。非 CA 回归由完整测试套件覆盖（`CredentialBackendTests` 及既有 Vault/Agent 测试）。
