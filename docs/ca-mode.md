# CA 模式配置与运维（Windows）

> Windows 安装包、升级/回滚与配置样例：见 [ca-mode-deployment.md](ca-mode-deployment.md)。

[English](ca-mode.en.md)

CA 模式让 bwssh 不再从 Bitwarden 读取长期私钥，而是：

1. 用 MDM 预置的一次性 token 注册设备，取得 mTLS 设备证书和短时 device token；
2. 首次连接（或证书即将过期）时，为本次目标生成一把**只在内存中的 Ed25519 临时密钥**；
3. 向企业 CA 申请 60–3600 秒的短时用户证书；
4. 由 SSH agent 把证书交给 `ssh`，并用临时私钥完成认证签名；
5. 把签发/拒绝/超时等事件写入本地审计发件箱，签名后批量上传 CA。

契约版本：CA API / 审计事件 / 设备生命周期 **v1.5.0**（`ssh-ca-center`，包含 BreakGlass）。当前 CA 模式由 Windows 桌面应用提供；macOS 版仍走 Bitwarden。

> 范围说明：S9/S10 的自动化端到端测试到 **agent 完成签名** 为止（CI 不启动真实 `sshd`），真实 SSH 登录请按文末的[手动验收](#手动-ssh-验收)执行。

## 1. 配置总览

| 位置 | 内容 |
| --- | --- |
| `%LOCALAPPDATA%\BwSshAgent\settings.json` | `Mode` = `CA`，`CaManifestPath` = manifest 路径，`LocalGrantMinutes` = LocalGrant 有效期（1–1440 分钟，默认 15） |
| manifest（MDM 下发） | CA 地址、固定信任的 TLS CA bundle 及其 SHA-256、targets.json、注册 token 来源、可选 approver token 来源、Subject 配置 |
| `targets.json`（MDM 下发） | SSH 目标 → `Target_UUID` / IP / Principal / 跳板机映射 |
| `%LOCALAPPDATA%\BwSshAgent\ca\ca-identity.dat` | DPAPI（CurrentUser）保护的身份 blob：mTLS PFX、device token、设备 UUID |
| `%LOCALAPPDATA%\BwSshAgent\ca\local-grants.dat` | DPAPI（CurrentUser）保护的 LocalGrant 密文（不跨进程保存，锁屏/退出/撤销立即清除） |
| `%LOCALAPPDATA%\BwSshAgent\ca\break-glass.dat` | DPAPI（CurrentUser）保护的 BreakGlass 专用应急 Ed25519 密钥、缓存证书和元数据（跨重启保留；显式清除/撤销时删除） |
| `%LOCALAPPDATA%\BwSshAgent\ca\audit-outbox\` | CA 审计发件箱（Windows 上 DPAPI 保护的 JSONL/JSON） |
| `%LOCALAPPDATA%\BwSshAgent\audit\` | 桌面本地审批/签名审计 JSONL（默认保留 30 天；与 CA 发件箱分开，不上传） |

`settings.json` 示例：

```json
{
  "Mode": "CA",
  "CaManifestPath": "C:\\ProgramData\\bwssh\\manifest.json",
  "LocalGrantMinutes": 15
}
```

S10 的审批收件箱/路由、LocalGrant 自动签发与设备生命周期都在同一 CA 配置下启用；没有额外的服务端地址或 token 签发端点。`approver_token_file`/`approver_token_env` 只提供短时 approver JWT（由企业 IdP/MDM 外部维护），客户端每次审批时重新读取，不缓存、不写盘、不写日志；S10 自动化测试用 mock IdP 签发测试 JWT，生产 IdP 集成不在 S10 范围内。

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

> **客户端 token 字符集约束（契约 v1.5.0 沿用 v1.4.0 的说明）**：注册 token 和 CA 下发的 device token 都会原样放进 HTTP `Authorization: Bearer` 请求头，因此客户端只接受 **可打印 ASCII 可见字符（`0x21`–`0x7E`、32–8192 个码点）**。CA 返回的 `device_token` 若含非 ASCII、空白或控制字符，客户端会在写入身份前拒绝注册（`device_token is malformed`）；`ca-identity.dat` 中已有的畸形 token 也会被当作不支持的记录忽略并要求重新注册。契约已通过 description-only follow-up（wuyuzaddd/ssh-ca-center#107，无版本语义变更）写明该限制。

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

## 5. 审计发件箱、上传与保留期

- 位置：`%LOCALAPPDATA%\BwSshAgent\ca\audit-outbox\`（`pending.jsonl`、`rejected.jsonl`、`inflight.json`）。Windows 上记录使用 DPAPI 保护；不会写入 token、私钥或证书 blob。
- 客户端只记录自身状态迁移：`REQUEST_RECEIVED`、`CERTIFICATE_ISSUED`、`ISSUANCE_FAILED`、`REQUEST_EXPIRED`、`REQUEST_CANCELLED`（字段遵循 `audit-event.schema.json`，SchemaVersion `1.0`）。审批/授权/撤销的权威审计只由 CA 产生；客户端不发送、不伪造 `APPROVAL_*`、`LOCAL_GRANT`、`AUTO_SIGN` 事件，也不在 `REQUEST_RECEIVED`/`CERTIFICATE_ISSUED` 中附带 `Grant_*`/`Auto_Sign` 字段。
- 发件箱上限：**5000 条事件 / 4 MiB / 保留 7 天**；超限时按时间丢弃最旧事件，损坏记录进入 `rejected.jsonl`（上限 1000 条、1 MiB）。
- 每个批次：
  - `batch_id` 同时作为 `Idempotency-Key`；
  - 使用注册设备的 ECDSA P-256 私钥，对 RFC 8785 规范化后的 `{batch_id, device_uuid, sent_at, events}` 签名；
  - `signature.key_id` = 设备 UUID，算法 `ECDSA_P256`，`batch_hash` = 规范化字节的 SHA-256；
  - 重试沿用同一 `batch_id`，失败后重启不会产生两个不同内容但同 ID 的批次。
- 上传时机：首次连接签发前、每次记录事件后、锁定、退出、每分钟清理。传输失败按指数退避（最多 3 次）；413 会拆分批次后重传。
- CA 侧按 `batch_id` / `event_id` 幂等入库；成功后本地删除对应事件。

### 5.1 保留期：本地审计日志 30 天与 CA 发件箱 7 天是两个不同概念

架构中的“本地审计日志 30 天”和“CA 审计发件箱 7 天 / 5000 事件 / 4 MiB”描述的是两个独立存储，不能混用：

| 存储 | 用途/内容 | 保留与上限 | 是否上传 |
| --- | --- | --- | --- |
| `%LOCALAPPDATA%\BwSshAgent\audit\audit-YYYYMMDD.jsonl` | 桌面本地审批/签名历史（包括非 CA 的 Bitwarden 模式），供界面“审计日志”查看 | **30 天**（`AuditLog.RetentionDays`），按天文件，本地清理 | 否 |
| `%LOCALAPPDATA%\BwSshAgent\ca\audit-outbox\` | CA 模式的待上传事件队列，仅含 `REQUEST_RECEIVED`/`CERTIFICATE_ISSUED`/终态事件 | **7 天 / 5000 条 / 4 MiB**（最旧丢弃）；`rejected.jsonl` 1000 条 / 1 MiB | 是，签名后批量上传 CA |

CA 侧对审批、LocalGrant/auto-sign 和设备生命周期的保留由 CA/WORM 负责（架构约定 CA 热存 1 年、WORM 7 年）；客户端发件箱只做 7 天的离线缓冲，成功后即删除。两个本地存储都不包含 token、私钥或证书明文。审计排障时请先确认查看的是哪一个目录。

## 6. 审批收件箱、路由与设备生命周期（Windows）

> **永久批准 ≠ 永久证书**：记住授权只影响本机是否再次弹出提示，不延长或改变 CA 签发的证书 TTL，也不代表服务端长期授权。

CA 模式下，仅 `approval_capable=true` 的 GUI 设备在导航栏显示“审批”页（需要在 manifest 配置 `approver_token_file` 或 `approver_token_env`）。注册响应中的 `client_type` 与 `approval_capable` 只由 CA 决定；本地配置不能把非 GUI 或已撤权设备变成审批设备。

### 6.1 收件箱与决策

- 列表：`GET /v1/approvals/pending`，按响应中的 `next_cursor` 取完整分页，并按 `poll_after_seconds`（1–60 秒）自动刷新；详情 `GET /v1/approvals/{request_id}` 按最新 `revision` 刷新。
- 详情展示 Subject、Initiator、Target、TransportHop、App_Context/Source、principals、公钥算法与 SHA-256 指纹（不展示完整公钥/私钥）、risk、revision、到期时间、策略与 `remembered_authorization` 的 matched/scope，并显示“永久批准 ≠ 永久证书”。
- 决策：`POST /v1/approvals/{request_id}/decision`，必须先通过 Windows Hello 本地门禁；请求固定携带 `approver.auth_method=WINDOWS_HELLO`、由已注册设备密钥对 UTF-8 `request_id + "\n" + decimal(expected_revision) + "\n" + decision` 的签名断言（base64）以及 `Idempotency-Key`。DENY 必须填写原因。客户端永远不发送 `LOCAL_GRANT`。
- `approver_token_file`/`approver_token_env` 读取的短时 JWT 必须包含 `sub`、`device_uuid`、`amr=WINDOWS_HELLO`、`auth_time`、`aud`、`exp`，TTL ≤5 分钟并可绑定设备 mTLS 证书指纹；每次审批重新读取，bwssh 不落盘、不写日志，也不提供 CA token 签发端点。测试用 mock IdP/provider 签发短时 JWT，生产 IdP 集成不在 S10 范围内。
- 401（审批令牌无效/过期）、403、409、422、超时和 CA 不可达都有独立的安全错误提示，不包含 token 或密钥材料。

### 6.2 审批路由、Approval Fallback 与 Single-Device / 双人规则

- 路由展示：界面展示 `approver_device_uuid` 与 `approval_fallback_at`。未指定 Approver Device 时显示“默认自己批自己 / 待路由”；指定本机或其他 Approver Device 时显示对应 UUID，不显示“广播”措辞。
- **15 秒 fallback 窗口**：服务端默认在指定 Approver Device 15 秒未响应后，按策略向同一 Subject 的其他 GUI Client 开放 Approval Fallback（以 `server_time` 校准，按 `approval_fallback_at` 倒计时）。窗口内决定被 CA 以 403 拒绝并显示路由/fallback 明确错误；窗口开放后刷新显示“Approval Fallback 已开放”，同 Subject 的其他 GUI Client 方可审批。是否允许 fallback 及实际窗口由 CA 策略决定，客户端不自行放行。
- **Single-Device Mode 与双人审批**：强制完全由 CA 执行；客户端不发送也不解析 v1.5.0 不存在的 `required_approvals`/`single_device_mode` 字段，只展示服务端状态与错误。403（路由、fallback 未开放/禁用、跨 Subject、无权限、单设备/双人规则拒绝）和 409（revision 冲突/已被处理/重复审批/单设备或双人冲突）都会显示明确提示；409 会刷新列表/详情后让用户按最新 revision 重新操作。
- **非 GUI / 无审批能力**：`client_type` 不是 GUI Client 或 `approval_capable=false` 的设备的拉取与决策在发起网络请求前即被拒绝，并显示明确原因；只有 CA 注册结果能赋予审批能力。

### 6.3 设备生命周期、60/30 天提示与事件流（契约 v1.5.0）

- 设备页通过设备令牌 + mTLS 读取 `GET /v1/devices/{device_uuid}` 与 `GET /v1/devices/{device_uuid}/events`；设备令牌只能查询自身，查询其他设备返回 404。
- 状态展示：`approval_capable`、`last_seen_at`、`last_approval_at`、`approval_revoked_at`、`revoked_at`/原因、`revision`，以及服务端下发的无审批闲置阈值（默认 **60 天** / 5184000 秒）和无认证活动闲置阈值（默认 **30 天** / 2592000 秒）。v1 没有 heartbeat 写入端点，客户端不能伪造心跳或事件。
- 时间回退与提示：`last_seen_at`/`last_approval_at` 为空时按 `created_at` 回退并标记未知；恰好等于阈值即视为到期；接近阈值（到期前 7 天内）、已撤销或 `approval_capable=false` 时提示重新指定审批设备，并禁用审批入口且说明原因。审批页每次轮询和决策后都会刷新设备状态，以便在设备撤销或审批能力撤销后立即禁用审批入口。
- 事件历史：`DEVICE_ENROLLED` / `DEVICE_REVOKED` / `APPROVAL_CAPABILITY_REVOKED`，独立于证书 `AuditEvent`；只读、`next_cursor` 分页（`limit` 1–200，默认 50，newest first）、有明确空状态，只展示安全字段，不展示 token/私钥等敏感材料。
- 审批/授权审计事件只由 CA 产生；客户端不伪造 `APPROVAL_*`、设备生命周期事件或 LocalGrant 审计，原有 Bitwarden 模式不受影响。

### 6.4 BreakGlass 应急缓存与离线激活（契约 v1.5.0）

Windows 应用导航栏的“BreakGlass 应急”页提供状态、申请/手动续期、授权刷新、再认证、离线激活和清除操作。BreakGlass 使用**预签发缓存证书**作为 v1 唯一的离线能力；**不得离线签发新证书，也不能绕过证书或 entitlement 过期窗口**。v1.5/v1 不包含 Emergency CA（无任何端点）；Emergency CA 仅作为可选的 v1.1 产品里程碑（不是契约版本，v1.5/v1 无契约版本或端点；含离线 HSM/智能卡 + Shamir k-of-n + 双人物理授权、TTL ≤15 分钟），不在本版本启用。

- **专用应急密钥与受保护缓存**：使用独立的 Ed25519 应急密钥（不复用设备 mTLS 密钥、每日临时密钥或 LocalGrant 密钥），与缓存证书/元数据一起存放在 `ca\break-glass.dat` 单个 DPAPI（CurrentUser）保护的密文中；文件/目录采用仅当前用户权限，不写明文私钥/证书，不进入日志、模型或 UI（UI 仅展示状态/序列号/有效期/指纹等元数据）。元数据包含 entitlement snapshot/status/窗口、target/principal、原 `request_id`、serial、certificate、fingerprint、`valid_after`/`valid_before`、`last_renewal_at`、`last_reauth_at`。写入使用临时文件 + 加密/权限校验后原子替换；替换失败保留旧缓存。
- **首次签发 / 手动续期**：必须显式确认并通过新鲜的本地再认证（Windows Hello，证明时间 ≤5 分钟）；对 `GET /v1/break-glass/entitlements/{id}`（deviceToken + mTLS）刷新状态后，调用 `POST /v1/certificates`，请求体携带 `certificate_purpose=BREAK_GLASS_CACHE`、`break_glass_entitlement_id`、专用应急公钥、`ttl_seconds`（客户端默认 86400，300–604800）、真实设备/Subject/Initiator/Target/App_Context 审计上下文和 `client.component=bwssh`（不使用 LocalGrant）。轮询 `GET /v1/certificates/{request_id}` 至 `ISSUED`，校验响应 `break_glass_entitlement_id`、serial、有效期、指纹、公钥、Principal 和 entitlement 窗口后原子保存。失败保留旧缓存；成功更新 `last_reauth_at`/`last_renewal_at`。
- **6 小时自动续期**：缓存存在且 CA 可达、应用未锁定/挂起、`last_reauth_at` 小于 24 小时且 entitlement 仍为 `ACTIVE` 时，每 6 小时用新的 `POST /v1/certificates` 请求续期；自动续期不需要用户确认或再次弹出 Windows Hello。失败保留旧缓存并采用有界退避（5 分钟起、指数增长、上限 1 小时），不崩溃、不删除旧缓存。没有独立续期端点，也不发送 `replaces_request_id`。
- **24 小时再认证门槛**：`last_reauth_at` 与缓存元数据一起受保护持久化跨重启；达到/超过 24 小时时自动续期暂停并要求再认证（`RequiresReauth`）。锁屏/注销/挂起清除内存认证状态并暂停自动续期，但保留受保护缓存元数据；解锁/恢复后仍需重新认证或成功执行一次需再认证的操作才会恢复自动续期。`Reauth_Method` 使用真实本地认证方法（`WINDOWS_HELLO` 等），绝不使用 `LOCAL_GRANT`。
- **Entitlement / 设备撤销**：在线刷新 `GET /v1/break-glass/entitlements/{id}` 发现 `REVOKED`/`EXPIRED` 时停止续期；`REVOKED` 还会立即清除可执行缓存（删除应急私钥/缓存证书并清除 agent 条目，保留必要的非可执行元数据以便如实记录离线激活失败事件）；`EXPIRED` 停止续期，已有证书按 `not_after` 自然失效。设备撤销（设备状态刷新中 `revoked_at` 非空，沿用 `clear_break_glass_cache` 语义）和手动“清除”都会彻底删除应急密钥、缓存文件和 agent 条目。entitlement 撤销后的未过期缓存证书序列号由 CA 加入 KRL。
- **清除超时隔离**：`ClearAsync`/`OnDeviceRevokedAsync` 在 `ClearWaitTimeout` 内无法取得操作门时立即递增 generation/epoch 使在途操作无法提交/安装，并原子持久化受保护的 `break-glass.clear-pending` 隔离标记；后续 `BreakGlass` 操作与重启初始化必须完成挂起清理后才可继续，后台/下次调用重试直到 store key/cache/agent 彻底清除后移除标记；调用方收到稳定的 `clear_timeout` 错误并记录诊断。
- **离线激活（服务级编排）**：UI 只提交原因、显式确认和请求，不能伪造 `Reauthenticated=true`；Core `BreakGlassService` 负责校验原因（1–1024 字符，禁止 NUL/CR/LF；非法只返回稳定错误，不产生非法事件）、检查缓存元数据是否存在（不存在/已清除返回稳定错误且不写事件）、校验显式确认并在服务内执行 Windows Hello 本地再认证（新鲜 ≤5 分钟）。失败路径（确认拒绝、再认证失败/取消、缓存元数据存在但缓存过期/未生效、最后已知 entitlement 过期/撤销/未生效、安装/持久化失败）也记录单个 `FAILED` 事件，如实填写 `Reauthenticated`/`Explicit_Confirmed`，`Reauthenticated=true` 时必须携带非 `LOCAL_GRANT` 的 `Reauth_Method`，不携带 `Certificate_Serial`，并填写安全可读的 `Failure_Reason`（不泄漏 token/私钥）。成功时校验证书有效期/entitlement 窗口/最后已知状态，将缓存应急密钥与证书装入 agent（可用于 SSH 签名）并记录单个 `SUCCEEDED` 事件。离线激活不访问 CA，不签发新证书。
- **激活审计与时间链**：单个 `EventType=BREAK_GLASS_ACTIVATION` 事件写入现有 `CaAuditPipeline` 发件箱并随批次由注册设备密钥签名上传（无逐事件签名，不产生 approval/grant 事件）。`EventTime` 为激活/失败发生时间（允许历史时间），`RecordedAt` 为本地写入时间，batch `sent_at` 为补传时间，满足 `EventTime <= RecordedAt <= sent_at`；恢复联网后补传，重放由 `event_id`/`batch_id` 幂等处理。字段遵循 v1.5.0 schema：`Request_Origin=BREAK_GLASS`、`Certificate_Purpose=BREAK_GLASS_CACHE`、`Activation_Mode=OFFLINE`、`Break_Glass_Entitlement_ID`、`Cached_Certificate_Serial`、`PublicKey_Fingerprint_SHA256`、`Activation_Reason`、`Failure_Reason`（仅 FAILED）等；`RequestID` 为原缓存请求 ID。客户端不会写入审批/grant 事件。

> **联调边界**：本票自动化测试使用 mock CA 覆盖 BreakGlass 全部客户端行为；真实 CA 联调（T139）属于显式 manual gate，不在本票自动测试中声称完成。Emergency CA 不在 v1/v1.5 提供任何端点。

## 7. LocalGrant 与自动签发（Windows）

设置 → CA 面板显示 LocalGrant 区域（有效期 `LocalGrantMinutes` 可在设置页调整并保存到 `settings.json`）。LocalGrant 是客户端本地的免审批授权，不是服务端长期授权，不改变证书 TTL，也不允许离线签发；**永久批准 ≠ 永久证书**。

- 作用域固定且严格：设备 UUID + 进程实例（镜像路径 + PID + 创建时间）+ Target UUID + 单个 Principal + 请求公钥 SHA-256 指纹；任一不匹配都不会复用（命中只发生在五元组完全一致的 scope；新进程、新目标、新 Principal 或新临时公钥都视为不命中并需要新授权/审批）。
- 有效期 1–1440 分钟（默认 15，最大 24h）；过期授权本地拒绝并从存储中清理。
- 存储为单个 DPAPI（CurrentUser）保护的 blob（`ca\local-grants.dat`），不含私钥或 bearer token；新进程启动时丢弃旧 blob，授权不跨重启。
- 锁屏、睡眠/挂起、退出、重启、手动撤销、设备撤权会立即清除授权。解锁/恢复需要重新通过 Windows Hello 再认证；启用自动签发还需显式二次确认勾选 + Windows Hello 再认证；不要求每次签发都再认证。清除或再认证失败后自动签发暂停，不会退回“永久批准”。
- 启用自动签发且已再认证时，bwssh 使用注册设备的 ECDSA P-256 密钥（SHA-256 上的 ASN.1 DER 签名）对契约规范载荷 `grant_id|device_uuid|process_identity|target_uuid|principal|public_key_fingerprint_sha256|issued_at|expires_at`（UTC RFC3339Nano 时间戳）签名，并在 `POST /v1/certificates` 中携带 `local_grant`。不存在人工 `auto_sign` 响应字段；可观察结果是 `ISSUED` 或 Problem/签发失败原因。
- CA 审计字段（仅由 CA 写入并可在 CA 审计中观察）：验证通过时写 `APPROVAL_GRANTED`，带 `Approval_Method=LOCAL_GRANT`、`Approval_Device_UUID`/请求 Subject、`ApprovedAt`、`Auto_Sign=true`、`Grant_ID`、`Grant_Type=LOCAL_GRANT`、`Local_Grant_Status=VERIFIED`，并省略仅用于人工审批的 `Approval_Assertion_Verified`/`Approval_Authenticated_At`；验证失败时写 `ISSUANCE_FAILED`，带 `Grant_ID`、`Grant_Type=LOCAL_GRANT`、`Local_Grant_Status=REJECTED:<REASON>`，且 `Auto_Sign` 不能为 `true`。CA 是审批/授权审计的唯一事实源；bwssh 不产生、不上传 `LOCAL_GRANT` / `AUTO_SIGN` 审批审计事件，也不离线签发。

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
| “审计日志”里看不到 CA 待上传事件，或误以为 30 天/7 天冲突 | 两个存储用途不同：本地审计日志 30 天；CA 发件箱 7 天/5000 条/4 MiB | 分别检查 `audit\audit-YYYYMMDD.jsonl` 与 `ca\audit-outbox\pending.jsonl`；详见 §5.1 |
| 审批页不存在或被禁用 | `approval_capable=false`、非 GUI Client、未配置 `approver_token_file`/`approver_token_env`、设备被撤销 | 让 CA 重新指定审批设备并重新注册/刷新；不要通过本地配置绕过服务端能力判定 |
| 审批返回 401 / 令牌错误 | approver JWT 过期、缺少 `sub`/`device_uuid`/`amr=WINDOWS_HELLO`/`auth_time`/`aud`/`exp`、TTL >5 分钟或与 mTLS 证书指纹不匹配 | 让 IdP/MDM 重新下发短时 JWT；确认 manifest 只配置 file/env 之一；客户端不会缓存或记录 token |
| 审批返回 403（路由/fallback/single-device）或 409 | 指定设备未响应且 fallback 未开放、跨 Subject、单设备/双人规则、revision 过期或已被处理 | 按界面提示查看 `approval_fallback_at` 倒计时或刷新最新 revision；规则由 CA 强制，客户端不会覆盖 |
| LocalGrant 自动签发暂停/不命中 | 锁屏/睡眠/退出/撤销后未再认证、未完成二次确认、scope 任一字段变化（进程/目标/Principal/新公钥指纹）或过期 | 解锁后在设置中重新 Windows Hello 再认证；确认精确 scope；锁定/重启会清除授权文件 |
| 设备页显示撤销/接近闲置阈值 | 服务端 60 天无审批或 30 天无认证活动阈值、管理员撤销 `approval_capable` 或设备 | 重新指定审批设备并刷新状态；事件流只读，不能由客户端写入心跳 |
| LocalGrant 被 CA 拒绝（`REJECTED:<REASON>`） | CA 验签/scope/有效期/策略拒绝；本地仍失败关闭且不安装证书 | 查看 CA 审计 `ISSUANCE_FAILED` 的 `Local_Grant_Status` 与原因；修正时钟/授权或让 CA 管理员处理 |
| 证书被拒绝/过期 | CA 审批未通过、策略拒绝、超过申请截止 | 查看应用状态与 CA 审计；`DENIED` / `EXPIRED` 不会安装证书，重试会重新申请 |
| BreakGlass 自动续期暂停/失败 | 超过 24 小时未再认证、锁定/挂起、entitlement `EXPIRED`/`REVOKED`、CA 暂时不可用或续期失败退避 | 在 BreakGlass 页重新 Windows Hello 再认证或刷新授权状态；失败会保留旧缓存，撤销/过期时按提示处理 |
| 离线激活失败 | 原因为空/非法、未勾选确认、Windows Hello 失败或取消、缓存/证书/授权已过期或撤销、无缓存元数据 | 查看 BreakGlass 页状态和错误；有效原因 + 缓存元数据存在时会记录 FAILED 审计事件，非法原因/无元数据不写事件 |
| 锁屏后签名失败 | 主动锁定销毁临时密钥 | 解锁后重新连接；CA 模式不会缓存私钥 |

诊断建议：

- 应用日志：`%LOCALAPPDATA%\BwSshAgent\app.log`（不会包含 token/私钥）。
- 复现一次连接后查看 CA 侧的 enroll / certificate / audit 记录。
- 客户端可用 `ssh-add -L` 确认当前证书；`ssh-keygen -L -f <cert.pub>` 查看 Principal、有效期、Key ID。
- 若要重新开始注册：停止 bwssh，删除 `%LOCALAPPDATA%\BwSshAgent\ca`（含旧 token 与审计发件箱），再让 MDM 下发新 token。审计未上传的事件会丢失，除非先完成上传。

## 9. 安全说明

- **没有 TOFU**：TLS 只信任 MDM 固定的 bundle，且 bundle 由 SHA-256 固定；主机名不匹配立即失败。
- **临时私钥不落盘**：Ed25519 私钥只在进程内存中；锁定、过期、退出时清零/销毁；不会写入日志、审计、证书或缓存。
- **设备私钥受 DPAPI 保护**：mTLS PFX、device token、设备 UUID 一起存放在 `ca-identity.dat`，只有当前 Windows 用户可解密；文件本身是密文，不包含 PEM/JSON 明文。approver JWT、临时私钥、LocalGrant token/私钥不会以明文落盘或写入日志。
- **BreakGlass 应急密钥/缓存受 DPAPI 保护**：`ca\break-glass.dat` 为单个密文 blob，只有当前 Windows 用户可解密；专用 Ed25519 应急私钥和缓存证书绝不明文落盘、不写入日志/UI/模型，不与会话 mTLS、每日临时密钥或 LocalGrant 复用。清除、设备撤销或 entitlement 撤销会清除可执行密钥/缓存/agent 条目；离线激活必须本地再认证与显式确认，不能离线签发或绕过过期窗口。
- **LocalGrant 存储受 DPAPI 保护并绑定进程**：`ca\local-grants.dat` 为密文，锁屏/退出/撤销即清除，重启后丢弃；授权绑定到精确的设备/进程/目标/Principal/公钥指纹。永久批准 ≠ 永久证书。
- **审批与授权审计只来自 CA**：客户端不产生重复或伪造的 `APPROVAL_*` / LocalGrant / auto-sign 事件；仅上传自身请求/签发/终态事件，并保留在本地 7 天/5000 条/4 MiB 发件箱中（与本地桌面 30 天审计日志分开）。
- **证书最小化**：短时（默认 5 分钟）、仅目标 Principal；不含设备 UUID；不能用于其他目标（CA 侧策略 + TTL）。
- **审计防篡改**：批次由设备注册密钥签名；`key_id` 绑定设备 UUID；本地仅缓存、不提供用户查询接口。
- **失败关闭**：pin 不匹配、targets 不认识、token 过期、401/403、审批 403/409、非 GUI、LocalGrant/证书校验不一致时都不签名。
- **网络**：只允许 HTTPS，禁止重定向、Cookie、压缩和凭据内嵌；401/403 不重试。

## 10. 自动化测试范围与手动 SSH 验收

### 自动化（CI）

`tests/BwSshAgent.Core.Tests/CaMockEndToEndTests.cs`（S9）与 `CaS10EndToEndTests.cs`（S10）在 Windows x64/arm64 原生 CI runner 上按对应架构构建并运行，CI 还会执行 Debug/Release publish；macOS CI 暂缓（手工 dispatch 才运行）。

- 启动 loopback `SslStream` HTTPS mock CA，使用自签名根 + 客户端固定 bundle 指纹；注册（无客户端证书）→ 证书申请/轮询（mTLS + Bearer）→ 安装证书 → `AgentService` 签名 → 审计批次上传；
- S10 E2E 使用测试用 mock IdP/provider 签发短时 approver JWT，覆盖收件箱 → APPROVE → CA 签发 → 证书安装 → agent 签名，以及 DENY、超时、409 revision/重复决策；
- 路由/15 秒 Approval Fallback、Single-Device 403/409 错误、非 GUI 与 `approval_capable=false` 拒绝；
- LocalGrant 命中/不命中（scope/新公钥指纹）、锁屏清除、解锁后再认证、CA 审计字段 `Grant_*`/`Auto_Sign`/`Local_Grant_Status`（含 `REJECTED:<REASON>`）由 mock CA 独立产生并校验；客户端上传的审计无审批/grant 事件、无重复事件 ID、无伪造字段；
- 设备状态/事件分页、60/30 天阈值与接近/到期/撤销提示；
- BreakGlass 专用应急密钥与受保护缓存（权限/无明文/替换失败保留旧缓存/清除彻底）、首次签发与手动续期请求体/轮询校验、6 小时自动续期失败退避、24 小时再认证门槛与跨重启持久化、entitlement/设备撤销清理、离线激活成功/失败单事件与完整字段 golden、`EventTime <= RecordedAt <= sent_at` 批次签名上传、重放幂等与无逐事件签名；
- 审计保留：断言本地桌面审计日志 30 天，同时断言 CA outbox 默认 7 天 / 5000 事件 / 4 MiB 上限和丢弃最旧行为；
- mock CA 用**注册时的公钥**独立验证审计签名与 RFC 8785 规范字节，并校验 JSON Schema（契约 v1.5.0 全套 schema 副本）；实际客户端发出的 `AuditEvent` 还须通过共享的 Windows/Linux `golden/client-audit-fields.json` 字段夹具与 golden 审计样例校验，且不得含 `APPROVAL_*` 或 `Grant_*`/`Auto_Sign` 审批/grant 审计字段（CA 为唯一事实源）；
- 用真实 `ssh-keygen -s` 签发证书、`ssh-keygen -L` 检查类型/Principal/有效期/Key ID；
- 断言证书与 agent identity 的 Principal/Key ID/Comment 不含设备 UUID；
- 扫描客户端数据目录、LocalGrant 存储与日志：无临时私钥、无证书 blob、无 device token/token 明文、无私有材料，身份/授权文件为 DPAPI/不透明密文；
- 错误指纹的 bundle 在建立 TLS 前失败，且不会发出注册请求；非 CA（Bitwarden）模式回归由完整测试套件覆盖。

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

## 12. BreakGlass 真实 CA 人工验收门禁

自动化 S12 测试覆盖 CA HTTP/Postgres/mTLS 集成测试，以及 Linux/Windows 客户端对 mock CA（按 contract-v1.5.0 schema 校验）的首次签发、6h 续期、24h 再认证、离线激活成功/失败事件与审计批上传；**真实 CA + Linux/Windows 客户端 + mTLS + 离线激活** 的完整联调是人工验收门禁，未在 CI 运行，也不声称已通过。

**当前状态**：**未执行人工门禁（NOT EXECUTED）**；仅 mock CA 自动化测试已在 CI 覆盖。

执行后须在 S12 handoff 记录以下证据字段：

- 日期（UTC）、操作者、客户端 commit/tag、CA 版本/commit/tag；
- CA base URL、CA bundle SHA-256 指纹与 mTLS 环境说明；
- 设备 UUID、Subject UUID、entitlement ID、target UUID、principal；
- 首次签发与续期的 request ID、缓存证书序列号、应急公钥 SHA-256 指纹；
- 离线激活结果、`BREAK_GLASS_ACTIVATION` 审计 `EventID`、上传 batch ID、CA HTTP 状态与 WORM 导出证据/引用；
- entitlement 撤销返回的 `revoked_cache_certificates` 计数、下一版 KRL 版本/序列号、设备撤销清理结果；
- 环境偏差与已知限制（TPM/OS keystore 可选增强、真实目标机 sshd 验收、macOS 延后、无 Emergency CA 端点）。

1. 启动真实 `ssh-cert-authority`（Postgres + mTLS + 文件/KMS signer），准备 CA bundle、admin token。
2. 在 Windows 客户端完成设备注册（mTLS 证书 + device token）。
3. CA 管理员为该 Subject 创建 ACTIVE `BreakGlassEntitlement`（目标 UUID、TTL 86400、窗口 ≤15 天），客户端 `GET` 查询为 `ACTIVE`。
4. 在线首次签发：Windows BreakGlass 页输入 entitlement/target/principal，显式确认并完成 Windows Hello/本地再认证；确认返回证书含 `break_glass_entitlement_id` 且 `break_glass_cache` 已登记；等待 6h 或手动续期确认成功。
5. 断开 CA 网络；在 BreakGlass 页输入 reason、显式确认、完成本地再认证后离线激活；确认缓存证书可用于真实 SSH，本地审计缓冲产生单条 schema-valid `BREAK_GLASS_ACTIVATION` SUCCEEDED 事件。
6. 恢复网络并上传审计批次；确认 CA 返回 202 无拒绝、事件完整导出到 WORM；重复一次失败激活场景确认 FAILED 事件字段/原因正确。
7. CA 管理员撤销 entitlement，确认 `revoked_cache_certificates` 计数、下一版 KRL 含缓存证书序列号、客户端在线刷新后停止续期并清理可执行缓存；验证设备撤销 `clear_break_glass_cache` 清理本地密钥/缓存/agent。
8. 记录已知限制（TPM/OS keystore 可选增强、真实目标机 sshd 验收、macOS 延后、无 Emergency CA 端点）到 handoff，并填写上述证据字段。

## 11. 非 CA 模式

默认仍是 Bitwarden 模式，行为、密钥管理、审批、审计与之前完全一致；本地桌面审计日志仍为 30 天，不使用 CA 发件箱。CA 模式的代码只在 `Mode=CA` 时构造；切换模式不需要迁移现有密码库数据。非 CA 回归由完整测试套件覆盖（`CredentialBackendTests`、`BitwardenCredentialProviderTests`、`CredentialProviderTests` 及既有 Vault/Agent 测试）。
