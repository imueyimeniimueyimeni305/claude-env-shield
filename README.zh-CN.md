# claude-env-shield（中文说明 · v1.2.3）

[English](README.md) | [简体中文](README.zh-CN.md)

**面向 Claude / Claude Code 的通用跨平台开源套件：自动发现本地代理客户端与自定义策略组（零硬编码配置）、全渠道深度卸载与浏览器 SQLite 精准清理、封号重建向导与无死锁预检门禁、多账号身份槽位切换、原生隔离浏览器启动、Windows / macOS / Linux 断网防绕过（IPv4 + IPv6 Fail-Closed Kill-Switch）、0–100 健康评分、401/403/429/529 故障分诊与零依赖本地 Web 控制台。**

---

## 两种使用路径（按需选择，不强绑定 Clash）

- **路径 A · 纯本地清理 / 换号隔离（无需 Clash、无需修改防火墙）**
  适合直连用户、常规 VPN 用户或任意 HTTP/SOCKS 代理用户：直接开箱使用 `ces audit`、`ces clean`、`ces uninstall`、`ces reset-wizard`、`ces preflight --skip-clash --skip-firewall`、`ces identity`、`ces browser launch`、`ces sessions`、`ces privacy` 与 `ces ui`。
- **路径 B · 全栈 Fail-Closed 网络防绕过（Clash / Mihomo + OS 防火墙断网锁）**
  只需运行一次 `ces init --save`，即可自动发现本机安装的 **Clash Verge Rev / Clash Verge / Clash Nyanpasu / Mihomo Party / FlClash / 独立 Mihomo**，自动推断你自己的策略组名称（兼容单跳住宅或双跳中继链式代理）、监听端口与 TUN 网卡，**不再需要手工填写任何写死的组名或时区**。

---

## `v1.2.3` 全景能力矩阵

| 模块 | 核心能力说明 | 对应命令 / 脚本 |
|---|---|---|
| **1. 自动发现与全局通用配置** | 自动识别多款 Clash/Mihomo 客户端（Clash Verge Rev、Mihomo Party `work/config.yaml` 不覆写 GUI `config.yaml`、FlClash `com.follow\clash` 无 controller 容错、Nyanpasu、独立 Mihomo；支持 HTTP / Named Pipe / Unix Socket 分块解码 / `0.0.0.0`），自动推断住宅组/中转组且不被普通 listener 覆盖；保留手写 `hosts:` 并支持 `--hosts-from-plan` 防双次 DNS 漂移，端口碰撞自动顺延，CN 分流剔除 `DIRECT` 后再选组防黑洞；全面兼容 `external-proxy` / `vpn` / `none` 且不再死锁 `preflight`；覆盖全球 80+ 时区对齐与出口国家语言推导 | `ces init --save`、`ces config show`、`ces align --from-proxy --apply` |
| **2. Fail-Closed 封号重建 + 账本 + 零假绿硬门禁** | 本地脱敏 `~/.ces-state/ban-ledger.json`（`0600` 权限，0 明文）记录被封 IP `/32`+`/24` 哈希、槽位与邮箱哈希（同时检测全局与仓库 `git config user.email` 碰撞）；**`ces reset-wizard --apply`** 探针失败 fail-closed 中止防漏记，SQLite 同表多列合并防崩，容错活体 Clash 日志占用，新增 macOS Safari `Cookies.binarycookies` 二进制外科清理 + 沙盒路径、Firefox `places.sqlite` Gecko 触发器与 `logins.json`、Chromium `History`/`downloads`/`Login Data`/`Preferences`/`WebStorage` 桶、WSL2 清理保留用户 `skills/`/`hooks/`；**`ces preflight`** 硬阻断停止态未验证 WSL2、污染隔离槽位 `ces-slot:*`、未销毁 `~/.ces-backups`、真实 OS 时区漂移（不受 `TZ` 环境变量欺骗）与任一 Anthropic 端点不可达/403/451；**`ces backups purge --apply --shred`** 零字节覆写并安全删除只读备份 | `ces reset-wizard --banned-slot <旧槽位> --purge-all-claude-dir --apply`、`ces backups purge --apply --shred`、`ces preflight --target-slot <新槽位> --bind-slot` |
| **3. 全渠道深度卸载与浏览器 SQLite 精准清理** | 覆盖 Native/npm/bun/winget/Windows MSIX Appx（`Claude_*`）/brew（`claude`+`claude-code`）；支持 `CLAUDE_CONFIG_DIR` 与 `node`/`bun` 包装进程识别；IDE 扩展 + `globalStorage` + VS Code/Cursor/Windsurf `state.vscdb` 外科级密钥擦除；Chromium 115+ `WebStorage` 桶、HSTS/Local Storage/Service Worker（`--purge-deep-browser-caches`）、Stripe/Cloudflare 反欺诈域（`--include-antifraud-domains`）、Firefox/Chrome/Edge/Brave/Vivaldi/Opera/Arc/`~/.ces-browser-profiles`；Win32 `CredEnumerateW` + macOS Keychain + Linux `secret-tool` | `ces uninstall --apply`、`ces browser clean-cookies --include-antifraud-domains --apply`、`ces browser delete-slot <槽位> --apply` |
| **4. 物理定位关闭 + Claude 目录隔离 + 备份清理** | 默认纯只读审计；**自动检查并支持一键关闭系统物理定位服务**（Windows 注册表 + `lfsvc` 服务、macOS `locationd`、Linux `geoclue`），防止 Wi-Fi BSSID 定位泄露；隔离浏览器槽位默认写入 `geolocation=2`（全局拒绝网页定位）并清理 Claude 历史定位授权；**自动在 `~/.claude/settings.json` 写入 `permissions.deny` 隔离规则**，禁止 Claude Code 读取微信/QQ/钉钉/飞书/网盘数据、宿主浏览器配置、`.ssh`/`.aws` 与 `.ces-backups`；`~/.claude.json` 字段级擦除、**SHA-256 备份 + 回收站**一键还原 | `ces privacy audit`、`ces privacy apply`、`ces privacy isolate-dirs --apply`、`ces privacy disable-location --apply`、`ces clean --apply`、`ces restore` |
| **5. 多号槽位 + 原生隔离浏览器 + 会话瘦身** | 命名身份槽位归档与热切换；直接拉起**系统原生已签名 Chrome/Edge** 的独立资料夹（非 TUN 代理模式下自动开启 WebRTC 防非代理 UDP 保护）；定向清理仅限 `claude.ai`/`anthropic.com` 的浏览器站点存储（不误伤其他网站登录态）；按项目统计 `~/.claude/projects` 体积与旧 UUID 标记并按天数/大小选择性瘦身 | `ces identity save/list/switch/delete`、`ces browser launch --slot slot-a`、`ces browser clean-sites --apply`、`ces sessions list`、`ces sessions prune --older-than-days 30 --apply` |
| **6. 0–100 健康评分 + 脱敏探针 + 故障分诊** | 输出确定性 **0–100 综合健康分（A–F 等级）** 与对应平台的修复命令；Clash 启动配置 / 合成配置 / 在线内核三方漂移对比；纯 Python RFC 5389 STUN UDP 与 HTTP 代理（或透明 VPN 直连）出口 SHA-256 哈希一致性验证；脱敏 ASN 与归属地区/时区比对；语义级 Anthropic 边缘探测（精准区分真 `api.anthropic.com` 403/451、地区封禁与 WAF 1020 硬拒绝 vs Python 无头探针触发的 `claude.ai` 常规 `cf-mitigated: challenge`，消除干净住宅 IP 误扣 25 分假红）；**401/403/429/529** 报错自动分诊 | `ces doctor --run-probes`、`ces probe`、`ces triage --code 403 --run-probes` |
| **7. Clash 零重启热加固 + 国内软件扫描提醒与防远程断连** | 自动定位活动 JS 覆写脚本与 YAML，采用 **5 层严格规则优先级**（核心域 QUIC 拒绝 -> `RESIDENTIAL_PINNED_DOMAINS` 锁死住宅 -> 已签名校验的 `PROCESS-PATH` 直连 -> 全局 QUIC UDP/443+8443 拒绝 -> 其余规则），让国内常用软件与远程控制软件的 UDP/443 中继直连不丢包、不绕行海外，同时浏览器/Claude 仍 100% 锁定住宅与阻断 QUIC；**自动扫描本机已装但未配直连的国内软件并给出提醒命令（`ces app-direct audit` / `ces doctor` / `replicate-protection.ps1`）**；**实时检测并告警冲突的游戏加速器（UU加速器/雷神等）与禁止用于打开 Claude 的国产/内置浏览器（360/QQ/搜狗/夸克/微信内置浏览器）**；内置浏览器/Claude/运行时强黑名单与预设组（`cn-common`/`china-apps`/`remote-control`/`uuremote` 等）；防火墙生效前原子预下发 `CES-AppDirect-*`（UDP 放行非 DNS 端口段 `1-52,54-852,854-65535`）+ 远程会话交互式 `COMMIT` 安全闸门 | `ces app-direct audit`、`ces config set app_direct_presets cn-common`、`ces clash-harden --apply`、`scripts/windows/replicate-protection.ps1` |
| **8. 跨平台断网防绕过 + 故障压测 + 本地 Web 控制台** | Windows 一键自动发现部署（`replicate-protection.ps1`）+ IPv6/IPv4 Kill-Switch（CIDR 精确扣减、三配置默认阻断、TUN GUID/NetLuid 跨重启校验、Hyper-V/WSL 锁死、死手回滚看门狗）+ **WFP Event 5157 故障压测**；**macOS `pf`** 与 **Linux `nftables`**（支持 `--from-guard-plan` 自动读首跳与 SSH 防误断）；仅监听 `127.0.0.1` 的零依赖暗色 Web 面板与 AI Agent Skill | `ces guard-plan`、`scripts/windows/replicate-protection.ps1`、`scripts/macos/pf-guard.sh`、`scripts/linux/nft-guard.sh`、`ces ui --open` |

---

## 快速上手

### 1. 安装（Python 3.9+）

```bash
git clone https://github.com/imueyimeniimueyimeni305/claude-env-shield.git
cd claude-env-shield

# macOS (Homebrew) 或 Debian/Ubuntu 如遇 PEP 668 提示，请先建虚拟环境：
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
```

### 2. 自动发现环境、纯只读体检与本地面板

```bash
# 第一步：自动扫描本机 Clash/Mihomo（或降级为 VPN/外部代理模式）并写入脱敏配置 ~/.ces-state/config.json
ces init --save

# 查看当前生效的解析配置
ces config show

# 全范围残留审计（含 Native Messaging 桥接、OS 凭据库、CC-Switch、代理日志）
ces audit --scopes all

# 综合体检与 0–100 评分（自动比对系统时区与当前出口 IP 所在时区）
ces doctor --run-probes
# 不使用 Clash / 防火墙时，可用纯本地模式：
ces doctor --skip-clash --skip-firewall

# 启动零依赖本地可视化 Web 面板（仅限 127.0.0.1，只读安全）
ces ui --open
```

### 3. 深度卸载、封号一键重建与会话瘦身

```bash
# 预览全部可卸载项（CLI、Desktop/Cowork 缓存、.claude.json.backup*、IDE state.vscdb、工作区认证、浏览器 SQLite Cookie）
ces uninstall --scan-workspace /path/to/projects

# 关闭 Claude、IDE 与浏览器后执行深度清理（默认保留 skills/hooks/mcp；加 --purge-all-claude-dir 连整个 ~/.claude 一起备份回收）
ces uninstall --include-browser-cookies --scan-workspace /path/to/projects --apply

# 封号后标准 6 步完整重建流程（Windows / macOS / Linux 通用）：
# 第 1 步：关闭 Claude、IDE 与所有浏览器，运行一键重建（记录被封出口哈希失败时自动中止防漏记，默认深度清浏览器缓存）
ces reset-wizard --banned-slot slot-old --purge-all-claude-dir --apply
# 第 2 步：在代理客户端/VPN 中切换为全新静态住宅 ISP IP（优先不同 /24 网段）
# 第 3 步：按新出口 IP 自动对齐宿主机系统时区
#   Windows（管理员 PowerShell）：直接执行 ces align --from-proxy --apply
#   macOS / Linux：先运行 ces align --from-proxy 查看精确的 sudo systemsetup / sudo timedatectl 命令再提权执行
ces align --from-proxy --apply
# 第 4 步：确认无需回滚后彻底销毁明文旧备份（并清空系统回收站/废纸篓）
ces backups purge --apply --shred
# 第 5 步：运行零假绿硬门禁预检并绑定新槽位到新出口 IP（确认 ready: true）
ces preflight --target-slot slot-new --bind-slot
# （非 Clash / VPN 用户加 --skip-clash --skip-firewall）
# 第 6 步：拉起原生隔离 Chrome（启动前自动核验黑名单 IP 与活跃槽位防撞，并按出口国家自动对齐 --lang/--tz）
ces browser launch --slot slot-new

# 日常按范围备份清理与一键还原
ces clean --scopes identity,telemetry,sessions,proxy-logs --apply
ces restore --manifest ~/.ces-backups/<时间戳目录>/manifest.json

# 一键写入官方 Claude Code 遥测关闭项 + permissions.deny 国内软件/敏感目录隔离（先自动备份 ~/.claude/settings.json）
ces privacy apply

# 检查并一键关闭系统物理定位服务（防止 Wi-Fi BSSID 暴露真实国内位置；Windows 需管理员权限）
ces privacy disable-location --apply

# 扫描本机已装但未配置直连的国内软件 + 检测运行中的游戏加速器/国产浏览器冲突
ces app-direct audit

# 按项目查看会话体积，并只清理超过 30 天的旧会话（不碰账号认证）
ces sessions list --sort size
ces sessions prune --older-than-days 30 --apply
```

### 4. 多账号槽位切换、原生隔离浏览器与报错分诊

```bash
# 归档当前身份并随时切换
ces identity save slot-a
ces identity list
ces identity switch slot-a --apply

# 拉起完全隔离的原生 Chrome（自动读取已保存代理配置；可按目标地区指定 --lang）
ces browser launch --slot slot-a --lang en-US

# 仅清理浏览器里 claude.ai / anthropic.com 的站点存储或 SQLite Cookie（不碰其他网站）
ces browser clean-sites --apply
ces browser clean-cookies --apply

# 遇到 401/403/429/529 时结合本机状态做分诊
ces triage --code 403 --run-probes
```

### 5. 跨平台断网防绕过（可选路径 B）

- **Windows 一键自动发现全栈部署（含国内软件直连与远程控制防断连）**（管理员 PowerShell 执行；新机只需先运行任意 Clash/Mihomo 客户端并导入自己的节点，脚本自动识别策略组、监听端口、TUN 网卡与出口时区，自动检测并保护运行中的 **UU远程 / ToDesk / 向日葵 / RustDesk / AnyDesk / TeamViewer / RDP**，并在远程会话下要求手动输入 `COMMIT` 才永久锁死，240 秒无确认自动无损回滚）：
  ```powershell
  # 推荐（国内环境）：先一次性保存常用国内软件直连清单（支持 cn-common / china-apps 或任意自定义 exe）
  ces config set app_direct_presets cn-common
  # 如需额外直连其他国内软件（禁止加浏览器或 Claude）：
  # ces config set app_direct_extra_exes BaiduNetdisk.exe,cloudmusic.exe

  # 一键部署（自动关闭 Windows 定位服务、写入 Claude 目录隔离、读取已保存的国内软件直连列表、自动保护 UU远程，并在远程会话下要求输入 COMMIT 锁定；
  # 加 -AutoIncludeDetectedDomesticApps 可自动把本机检测到的国内软件一并纳入直连）：
  .\scripts\windows\replicate-protection.ps1 -AllowPrivateLan -LockdownHyperV -AutoIncludeDetectedDomesticApps

  # 也可单次通过参数覆盖直连预设（例如全部国内办公/网盘/音乐软件 china-apps）：
  .\scripts\windows\replicate-protection.ps1 `
    -AppDirectPresets "china-apps" `
    -AllowPrivateLan `
    -LockdownHyperV
  ```
- **Windows 分步运维与压测手册（看门狗 + WFP 5157 压测）**：详见 [docs/WINDOWS_FAIL_CLOSED_GUIDE.md](docs/WINDOWS_FAIL_CLOSED_GUIDE.md)。
  - 故障压测示例（管理员 PowerShell）：`.\scripts\windows\fault-acceptance.ps1 -Scenario core-stop -RunDir .\runs\guard-01 -DurationSeconds 60 -AllowDisruption`
- **macOS（`pf` 锚点断网锁，10 秒周期守护自动追踪 `utunX` 漂移与 IPv4/IPv6 SSH 防断连）**：
  ```bash
  ces guard-plan --clash-yaml <你的运行时YAML路径> --resolve-domain-hops --out-dir ./runs/plan
  sudo ./scripts/macos/pf-guard.sh apply --from-guard-plan ./runs/plan
  # 运行 ces probe 确认代理连通后，执行 commit 固化开机 LaunchDaemon 并解除自动回滚看门狗：
  sudo ./scripts/macos/pf-guard.sh commit
  ```
- **Linux（`nftables` 断网锁，自动识别 TUN、支持 `refresh-tun`、保留容器本地桥接与 SSH 防断连）**：
  ```bash
  ces guard-plan --clash-yaml <你的运行时YAML路径> --resolve-domain-hops --out-dir ./runs/plan
  sudo ./scripts/linux/nft-guard.sh apply --from-guard-plan ./runs/plan --management-ip <你的SSH客户端IP>
  # 运行 ces probe 确认代理连通后，执行 commit 固化 systemd 服务并解除自动回滚看门狗：
  sudo ./scripts/linux/nft-guard.sh commit
  ```
- **VM / WSL / 独立 VPS 隔离指南**：见 [docs/VM_VPS_ISOLATION_GUIDE.md](docs/VM_VPS_ISOLATION_GUIDE.md)。

---

## 能力边界与免责声明

本项目是独立开源的本地环境卫生与 Fail-Closed 网络工程套件，与 Anthropic 无关。详见 [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md)：
- **能做到**：彻底清理本地跨会话追踪残留、防止代理失效/重启时的 IPv4/IPv6/WebRTC/DNS 直连泄露、统一系统/浏览器/代理配置、通过 WFP Event 5157 等客观证据核验防护效果。
- **做不到**：不能绕过平台服务端的账户资格、支付卡 BIN/账单、手机号/KYC 验证或服务条款，也不对任何账号状态做担保。

## 自测与脱敏校验

```bash
pytest -v
python scripts/verify_clean_repo.py
node --check templates/clash/clash-override.example.js
```

## 开源协议

[MIT](LICENSE)
