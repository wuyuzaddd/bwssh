# Windows 安装、升级、回滚与 CA 模式部署（S13 / T155）

本文档说明 `wuyuzaddd/bwssh` 在 Windows 上的安装包、非 CA 的 Bitwarden
模式保留、CA 模式从零部署、升级与回滚、配置样例和验收边界。协议字段、
审批/设备生命周期/LocalGrant/BreakGlass/审计语义的权威说明仍是
[CA 模式配置与运维](ca-mode.md)（仓库路径 `docs/ca-mode.md`；英文：[ca-mode.en.md](ca-mode.en.md)）；
非密钥样例位于 [`ca-mode-samples/`](ca-mode-samples/README.md)。
macOS 客户端仍为 **deferred/manual**（push/PR CI 不运行；`ci.yml` 仅手动
`run_macos=true` 触发，`release.yml` 在 release published 或手动
`platform=all|macos` 时包含 macOS job），本发布不声称 macOS 绿，也不声称
macOS 支持 CA 模式。

## 1. 安装包与 CI 产物

- Windows 安装包由 GitHub Actions 构建：
  - CI（`.github/workflows/ci.yml`）在 `windows` x64 与 arm64 两个原生
    runner 上运行测试、发布应用、安装 Inno Setup 6、运行
    `./build.ps1 -Version 0.0.0 -Architecture <arch> -Configuration Release`
    生成安装包，并对安装包做静默安装/卸载 smoke：安装后检查
    `bwssh.exe`/`unins000.exe`，静默卸载后断言应用文件与 `unins000.exe`
    已移除，同时预置的 `%LOCALAPPDATA%\BwSshAgent` 数据文件保持原样；
    产物以 `bwssh-win-<arch>-installer` 上传。静默卸载默认不清除数据；
    `--purge` 只在交互确认或显式 `bwssh.exe --uninstall-cleanup --purge`
    时执行，不由该静默 smoke 触发。
  - Release（`.github/workflows/release.yml`）构建并附加
    `bwssh-setup-<version>-x64.exe` / `bwssh-setup-<version>-arm64.exe`；
    该 workflow 的 macOS job 在 release published 或手动
    `platform=all|macos` 时运行（不表示 macOS 已被验证为绿）。
  - Linux CI 运行 Linux 解决方案/测试并执行 `scripts/check_release_docs.py`
    校验本文档、样例、安装包/CI 配置和契约同步。push/PR 的 CI 不运行
    macOS job；`.github/workflows/ci.yml` 的 macOS job 仅在手动
    `workflow_dispatch` 设置 `run_macos=true` 时运行。
- 安装包由 `installer/bwssh.iss` 定义：`PrivilegesRequired=lowest`（按当前
  用户安装到 `%LOCALAPPDATA%\Programs\bwssh`，不需要管理员权限）、
  `AppMutex=BwSshAgent-AppMutex`（安装/升级时关闭占用进程）、可选开机自启。
  安装包**没有代码签名**，首次运行会出现 SmartScreen 提示：确认来源后选择
  “更多信息 → 仍要运行”（英文：More info → Run anyway）。
- 系统要求：Windows 10 2004（build 19041）或更高，x64 或 ARM64；
  安装前关闭正在运行的其他占用 `\\.\pipe\openssh-ssh-agent` 的 OpenSSH
  agent/Bitwarden SSH agent（见 [README](../README.md)）。
- 本仓库本地默认不允许运行 `dotnet build/test`（`scripts/agent-test.sh`
  会拒绝，除非显式设置 `ALLOW_LOCAL_DOTNET=1` 做 CPU 受限验证）；正常验证
  推送分支等待 GitHub Actions CI。请勿提交 `bin/`、`obj/`、`artifacts/`、
  `dist/`、安装包 exe 或任何密钥/token。

## 2. 保留非 CA（Bitwarden）模式

- 默认 `Mode=Bitwarden` 行为完全保留：从 Bitwarden（官方或自建服务器）
  读取密钥、本地审批通知、审计日志、Windows Hello/PIN 解锁、托盘/按需
  启动均不依赖 CA；升级/回滚安装包不会删除 Bitwarden 密码库缓存/设置/
  本地审计。
- CA 模式与 Bitwarden 模式是互斥配置；`Mode` 拼写错误时客户端**不会**
  回退到 Bitwarden，而是禁用签名并显示配置错误页。从不要求 Bitwarden
  登录的 CA 配置、CA 身份/发件箱与 Bitwarden 数据分别存放。
- 非 CA 样例：[settings.bitwarden.example.json](ca-mode-samples/settings.bitwarden.example.json)。

## 3. 前置条件与 CA/目标机

- 已部署可访问的 CA 服务（参见跨组件指南
  [zero-to-deploy.md](https://github.com/wuyuzaddd/ssh-ca-center/blob/main/docs/zero-to-deploy.md)
  和 CA 仓库文档），wire 契约基线为 `contract-v1.5.0`（contract-v1.5.3
  docs-only tag，无字段变化）。
- MDM/CMDB 准备并下发到本机受限目录（例如管理员/SYSTEM 管理的
  `C:\ProgramData\bwssh\`）：
  - `manifest.json`：`ca_base_url`（必须 https）、固定 TLS 信任 bundle
    `ca-bundle.pem` 及其 SHA-256（64 位小写十六进制，不接受 TOFU）、
    `targets.json` 及可选 `targets_sha256`、`enrollment_token_file` 或
    `enrollment_token_env`、可选 `approver_token_file`/`approver_token_env`、
    `hostname`、可选 `device_uuid`、`profile`。
  - `targets.json`：目标 UUID/主机名/IP/匹配别名/Principal 与可选
    `transport_hop`；不能自动猜测 Target，未映射目标拒绝签发。
  - 一次性 enrollment token 文件（仅当前用户/管理员可读，权限收紧；注册后
    客户端立即删除文件，不得写日志/提交仓库）；可选短时 approver JWT 文件
    由企业 IdP/MDM 外部维护，不缓存、不落盘、不写日志。
- CA 侧：策略、审批路由/双人规则或 Single-Device Mode、BreakGlass
  entitlement、审计导出等按 CA 文档配置。目标机 sshd 只信任 CA 公钥与 KRL
  （`TrustedUserCAKeys`、`RevokedKeys`）。
- 样例（均不含 secrets/私钥/token 值，SHA-256 用全零占位，部署时必须替换为
  `Get-FileHash -Algorithm SHA256` 得到的小写十六进制）：
  - [manifest.example.json](ca-mode-samples/manifest.example.json)
  - [targets.example.json](ca-mode-samples/targets.example.json)
  - [settings.ca.example.json](ca-mode-samples/settings.ca.example.json)
  - 文件 ACL/权限规则、token 字符集与一次性生命周期见 [ca-mode.md](ca-mode.md)。

## 4. 从零安装与 CA 模式部署

```powershell
# 1. 从 CI artifact 或 GitHub Release 下载并校验来源/架构
#    bwssh-setup-<version>-x64.exe 或 bwssh-setup-<version>-arm64.exe
$installer = "$env:USERPROFILE\Downloads\bwssh-setup-1.0.0-x64.exe"
Get-FileHash -Algorithm SHA256 $installer

# 2. 安装（当前用户、无需管理员；/DIR 可选）
Start-Process -FilePath $installer -Wait -ArgumentList "/VERYSILENT","/SUPPRESSMSGBOXES","/NORESTART"
# 或双击安装并处理 SmartScreen 提示

# 3. MDM 部署 CA 配置（示例路径；按企业目录策略放置）
#    C:\ProgramData\bwssh\manifest.json
#    C:\ProgramData\bwssh\targets.json
#    C:\ProgramData\bwssh\ca-bundle.pem
#    C:\ProgramData\bwssh\enroll.token（一次性 token，注册后自动删除）
#    可选 approver.token（短时 JWT，外部刷新）
$bundleHash = (Get-FileHash -Algorithm SHA256 C:\ProgramData\bwssh\ca-bundle.pem).Hash.ToLowerInvariant()
$targetsHash = (Get-FileHash -Algorithm SHA256 C:\ProgramData\bwssh\targets.json).Hash.ToLowerInvariant()
# 将真实哈希写入 manifest.json 的 tls_ca_bundle_sha256 / targets_sha256

# 4. 写入 settings.json（%LOCALAPPDATA%\BwSshAgent\settings.json）
New-Item -ItemType Directory -Force "$env:LOCALAPPDATA\BwSshAgent" | Out-Null
Copy-Item docs\ca-mode-samples\settings.ca.example.json "$env:LOCALAPPDATA\BwSshAgent\settings.json"
# 按实际 manifest 路径修改 CaManifestPath（默认 C:\ProgramData\bwssh\manifest.json）

# 5. 启动 bwssh（首次注册由 MDM 下发的一次性 token 触发，token 文件随后删除）
& "$env:LOCALAPPDATA\Programs\bwssh\bwssh.exe"
ssh-add -L
```

- 启动时校验 manifest/targets/TLS bundle/文件 ACL，任何缺失、路径非法、
  指纹不匹配或配置错误都失败关闭（不签发、`ssh-add -L` 为空）；没有有效
  CA 配置时不会回退 Bitwarden。
- 设备注册成功后，客户端为每个目标/连接模式生成内存临时 Ed25519 密钥，
  通过 mTLS + 设备 token 申请 60–3600 秒（默认 300 秒）短时证书；审批由 CA
  强制，客户端只展示/提交决策。身份/设备 token/发件箱用 DPAPI
  （CurrentUser）保护在 `%LOCALAPPDATA%\BwSshAgent\ca\`。
- 审批：`approval_capable=true` 的 GUI 设备配置 `approver_token_file` 或
  `approver_token_env` 后在“审批”页查看并处理待审批；决策前必须通过
  Windows Hello 本地门禁并使用注册设备密钥签名。`403`/`409` 路由/双人/
  Single-Device/fallback 拒绝由 CA 返回；**永久批准 ≠ 永久证书**。
- BreakGlass 应急缓存/在线申请/续期/离线激活、LocalGrant 自动签发与清除、
  设备生命周期事件与 60/30 天提示、本地审计（30 天）与 CA 发件箱
  （7 天/5000 条/4 MiB）以 [ca-mode.md](ca-mode.md) 为准；客户端不伪造
  审批/授权/设备事件审计，CA 是审批/grant 审计唯一事实源。
- 真实目标机 sshd 人工验收与真实 CA + 客户端 BreakGlass 离线激活人工验收
  当前**未执行**（详见第 7 节），CI 结果不能替代这两个门禁。

## 5. 升级

1. 从 CI/Release 获取与系统架构一致的新 `bwssh-setup-<new>-<arch>.exe`；
   校验来源与 SHA-256。关闭正在运行的 bwssh（托盘/菜单栏选择“退出”），
   安装器通过 `AppMutex=BwSshAgent-AppMutex` 检测/关闭进程。
2. 运行新安装包覆盖安装（`PrivilegesRequired=lowest`，默认安装到
   `%LOCALAPPDATA%\Programs\bwssh`）。升级**必须保留**
   `%LOCALAPPDATA%\BwSshAgent` 下的数据，不丢失：
   - Bitwarden 模式的加密密码库缓存、设置、本地审计（30 天）；
   - CA 模式的 `ca\ca-identity.dat`、`ca\local-grants.dat`、
     `ca\break-glass.dat`、`ca\audit-outbox\`、桌面审计和设置。
   安装器不删除用户数据；升级后无需重新登录 Bitwarden；CA 模式通常无需
   重新注册（设备身份/token 仍有效时），只有 token 过期、设备被撤销或
   MDM 要求重新注册时才由 MDM 重新下发一次性 token。
3. MDM 更新 manifest/targets/TLS bundle 时原子替换文件并更新固定 SHA-256；
   客户端重启后校验新指纹。CA 侧升级按 CA 仓库
   [deployment.md](https://github.com/wuyuzaddd/ssh-cert-authority/blob/main/docs/deployment.md)
   执行，wire 契约保持 `contract-v1.5.0` 冻结。
4. 升级后核对：应用能启动、设置/模式正确（CA 或 Bitwarden）、`ssh-add -L`、
   审批收件箱/设备事件、审计发件箱上传、`%LOCALAPPDATA%\BwSshAgent` 数据
   仍在。

## 6. 回滚与卸载

- **不声称自动回滚**：客户端回滚是重新运行上一版本已验证的安装包覆盖
  安装，保留 `%LOCALAPPDATA%\BwSshAgent` 数据；不自动回滚 CA 服务端数据/
  schema/KMS，CA 侧回滚限制见 CA 仓库 deployment 文档（备份恢复，不声称
  自动迁移回滚）。回滚前确认旧客户端与当前 CA/manifest/targets 字段兼容；
  必要时由 MDM 重新下发 manifest/token。
- 若回滚需要全新状态或卸载时选择清除数据：卸载器（`installer/bwssh.iss`）
  会询问是否同时删除本地数据（`PurgeData`），静默卸载默认**不**清除
  （`UninstallSilent` 时 `PurgeData=False`），因此静默卸载+重装旧版可保留
  数据；`bwssh.exe --uninstall-cleanup` 仅清理 toast/自启/按需启动条目，
  只有显式附带 `--purge` 才删除本地数据。选择清除数据会删除加密密码库
  缓存、设置、CA 身份/发件箱/设置/PIN 与 Windows Hello 数据，之后必须重新
  登录/重新注册，旧审计发件箱/缓存无法恢复。
- 回滚后的旧版本若曾与 DPAPI 数据绑定到同一 Windows 用户，数据可继续
  解密；跨用户/跨机器复制 `%LOCALAPPDATA%\BwSshAgent` 既不能解密也不符合
  安全要求，不要复制到仓库/NAS/共享目录。
- 从“设置 → 凭据来源”切回 Bitwarden 模式不会删除 CA 数据；CA 模式与
  Bitwarden 模式都可以在新/旧安装包间保留各自数据。切换前确认不再需要
  当前 CA 应急缓存或 LocalGrant；锁屏/退出/重启按设计清除 runtime
  LocalGrant/临时证书。
- 故障排查：SmartScreen/未签名提示确认来源；架构不匹配重新下载对应
  x64/arm64 安装包；安装器提示应用占用时退出托盘程序；manifest/TLS 指纹
  校验失败按失败关闭修复 MDM 文件而不是绕过校验；401/403 注册 token 过期/
  已用需要 MDM 重新下发；审批 403/409 按路由/fallback/Single-Device/双人
  规则处理；BreakGlass/再认证/LocalGrant 问题见 [ca-mode.md §8](ca-mode.md)。
  排查日志不要包含 token、私钥或审计事件正文。

## 7. 验收证据、边界与已知缺口

- **自动化**：Windows x64/arm64 CI 运行 `.NET` 测试并构建/静默安装验证
  Inno Setup 安装包（`bwssh-setup-0.0.0-<arch>.exe`），卸载后断言应用文件/
  `unins000.exe` 已移除且 `%LOCALAPPDATA%\BwSshAgent` 数据保留（静默卸载
  不触发 `--purge`）；Linux CI 运行 Linux 解决方案/测试、
  `check_contract_sync.py` 和 `scripts/check_release_docs.py`；安装包实际
  产物由 CI artifact/Release 提供，仓库不提交二进制。
- **契约同步**：契约 pin/副本/golden 仍为 `contract-v1.5.3`（wire
  `contract-v1.5.0` 冻结），无 wire/API/schema 变化。
- **macOS**：继续 deferred/manual：push/PR CI 不运行 macOS；`ci.yml` 仅手动
  `run_macos=true` 触发，`release.yml` 在 release published 或
  `platform=all|macos` 时包含 macOS job。本发布不声称 macOS 绿，也不声称
  macOS 支持 CA 模式；macOS 仍是非 CA
  Bitwarden 客户端。
- **人工验收门禁**：真实目标机 sshd 人工端到端验收、真实 CA + Linux/
  Windows 客户端 mTLS BreakGlass 离线激活人工验收均**未执行**
  （`not executed`；T156 已确认无执行证据）；执行后需在 S13 handoff/
  发布记录中填写日期、操作者、commit/tag、环境、证据路径与偏差，不能用
  CI 或 compose mock 结果替代。
- **跨组件发布诚实状态（2026-12-27 收口）**：产品 v1.0.0 保持 wire
  契约 `contract-v1.5.0` 冻结不变；本次仅文档 tag 为 `contract-v1.5.3`
  （commit `64c110d713f2c2c538900bc425860a11a4d6ea69`）。T156 文档收口前
  CA `integration/s13` 最终集成点为
  `687b19d242444558b67c9102e59a3b13612ab423`，包含 T171
  （`wuyuzaddd/ssh-cert-authority#20`，`bb887e0`）与 T172
  （`wuyuzaddd/ssh-cert-authority#21`，`c4d574e`）。
  - **T164 官方分阶段验收于 2026-12-27 PASSED**：CA
    `c4d574ef35032c70848f4f704534f277854a0210` + `contract-v1.5.3`，
    安静 VM 参考环境（16 vCPU / 16 GiB / 无 swap / 本地 ext4）；
    **S0 PASS、S1 PASS、S2 PASS（3/3 轮）**。S2 各轮达到
    299998/299998/299997 合法请求、0 failed/0 5xx、
    999.993/999.993/999.990 req/s、5000 audit/s，每轮 1.8M 审计事件
    accepted/exported（链 1,980,000），零 timeout/丢失/重复/错误且
    `export_verified=true`；交互 p95/p99 为 14.549/24.212、
    15.954/26.381、13.257/21.483 ms；审计 p95/p99 为 53.675/72.682、
    55.987/88.990、48.977/77.460 ms；Postgres RSS
    ≤3,489,660,928 B（<3,758,096,384 B），Postgres CPU 2.91/3.27/2.95
    （共 4.0），存储 6,092,086,485–6,095,846,613 B
    （<6,442,450,944 B），ETag/清理检查通过。主机紧凑证据位于
    `/data/sshca-loadtest/evidence/t164-official-stage0-5k-20261227T080211Z/`
    及同级 stage 目录 `t164-official-stage1-20k-*`、
    `t164-official-stage2-50k-*`；S2 报告 SHA-256 为
    `757a480d439adfbf0ded07d2ff2d436be9b9cf14ad615677a52b9bf3e52a80b0`，
    summary SHA-256 为
    `68d5b6aa0f1fe642c690d7524430c20827e20db2c93ad04f75fbf239d2678b03`。
  - **S3/S4 边界**：S3 100k **未运行**，待用户明确确认；S4 200k 为非阻断
    legacy stretch；不声称 S3 或 S4 通过。更早 stale query-plan 失败证据属于
    历史并已由 T171/T172 修复；外部 htop/console 干扰为独立环境事件，由安静
    VM 官方重跑规避；T154 200k CI-scale 曾失败，不构成阶段/全量容量通过。
  - **剩余 deferred/TODO**：生产 KMS/HSM 自动换钥仍是 operator
    follow-up；macOS 仍 deferred/manual，不声称绿；Android S14 未开始；
    上述人工门禁未执行；Emergency CA 仍为 v1.1 可选产品里程碑，在
    v1.5/v1 契约中无版本、无端点。
  - T156 最终验证、CI 结果与 PR 合并结果跟踪在本地 `.scratch/s13-handoff.md`
    与 issue
    `https://github.com/wuyuzaddd/ssh-ca-center/issues/175`（最终结果在完成时记录）；本文档不声称
    未来 T156 分支 CI 或 PR 合并已经运行。
