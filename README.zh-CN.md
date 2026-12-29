# claude-env-shield（中文说明 · v1.5.3）

[English](README.md) | [简体中文](README.zh-CN.md)

**面向 Claude / Claude Code 的通用跨平台开源套件：自动发现本地代理客户端与自定义策略组（零硬编码配置）、全渠道深度卸载与浏览器 SQLite 精准清理、封号重建向导与无死锁预检门禁、多账号身份槽位切换、原生隔离浏览器启动、Windows / macOS / Linux 断网防绕过（IPv4 + IPv6 Fail-Closed Kill-Switch）、0–100 健康评分、401/403/429/529 故障分诊与零依赖本地 Web 控制台。**

---

## 三种使用路径（按需选择，不强绑定 Clash）

- **路径 A · 纯本地清理 / 换号隔离（无需 Clash、无需修改防火墙）**
  适合直连用户、常规 VPN 用户或任意 HTTP/SOCKS 代理用户：直接开箱使用 `ces audit`、`ces clean`、`ces uninstall`、`ces reset-wizard`、`ces preflight --skip-clash --skip-firewall`、`ces identity`、`ces browser launch`、`ces sessions`、`ces privacy`、`ces manual` 与 `ces ui`。
- **路径 B · 宿主机全栈 Fail-Closed 网络防绕过（Clash / Mihomo + OS 精准断网锁）**
  只需运行一次 `ces init --save`，即可自动发现本机安装的 **Clash Verge Rev / Clash Verge / Clash Nyanpasu / Mihomo Party / FlClash / 独立 Mihomo**，自动推断策略组名称、监听端口与 TUN 网卡；`ces clash-harden --apply` 默认 **100% 保留用户原有安全的自定义国内软件与国内网站直连规则**。
- **路径 C · CC Cage（Claude Cage）VM 双引擎隔离（`v1.4.0` · 宿主机零干扰）**
  适合支持虚拟化的主力机——宿主机保持中文、中国时区和全量国内直连，Claude Code / Claude Desktop / 浏览器全部关进 [Lee-xeo/Claude-Cage](https://github.com/Lee-xeo/Claude-Cage) 的轻量 Debian 13 客机；通过 `ces cage detect`、`ces cage sync-proxy --apply`（经内存 stdin 无明文同步 Clash 中转+住宅链）、`ces cage install-plugin --apply`（安装官方规范侧栏插件）、`ces doctor --mode cage`、`ces preflight --mode cage` 与 `ces reset-wizard --mode cage --apply` 打通宿主机残留清理 + 黑名单防撞账本闭环。

---

## `v1.5.3` 全景能力矩阵

| 模块 | 核心能力说明 | 对应命令 / 脚本 |
|---|---|---|
| **1. 自动发现与全局通用配置** | 自动识别多款 Clash/Mihomo 客户端（Clash Verge Rev、Mihomo Party / Clash Party `work/config.yaml`、FlClash `com.follow\clash`、Nyanpasu、独立 Mihomo；支持 HTTP、Windows 活体 Named Pipe 自动回退、**macOS/Linux 活体 Unix Socket 自动探测与同目录 `config.yaml` 控制器回退**），自动推断住宅组/中转组；保留手写 `hosts:` 与 `--hosts-from-plan`、端口碰撞自动顺延；全面兼容 `external-proxy` / `vpn` / `none` 且覆盖全球 80+ 时区对齐 | `ces init --save`、`ces config show`、`ces align --from-proxy --apply` |
| **2. Fail-Closed 封号重建 + 账本 + 零假绿硬门禁** | 本地脱敏 `~/.ces-state/ban-ledger.json`（`0600` 权限，0 明文）记录被封 IP `/32`+`/24` 哈希、槽位与邮箱哈希（同时检测全局与仓库 `git config user.email` 碰撞）；**`ces reset-wizard --apply`** 探针失败 fail-closed 中止防漏记，SQLite 同表多列合并防崩，容错活体 Clash 日志占用，新增 macOS Safari `Cookies.binarycookies` 二进制外科清理 + 沙盒路径、Firefox `places.sqlite` Gecko 触发器与 `logins.json`、Chromium `History`/`downloads`/`Login Data`/`Preferences`/`WebStorage` 桶、WSL2 清理保留用户 `skills/`/`hooks/`；**`ces preflight`** 硬阻断停止态未验证 WSL2、污染隔离槽位 `ces-slot:*`、未销毁 `~/.ces-backups`、真实 OS 时区漂移（不受 `TZ` 环境变量欺骗）与任一 Anthropic 端点不可达/403/451；**`ces backups purge --apply --shred`** 零字节覆写并安全删除只读及 Windows 超过 260 字符 `MAX_PATH`（自动 `\\?\` 长路径）的 Electron/Chromium 备份 | `ces reset-wizard --banned-slot <旧槽位> --purge-all-claude-dir --apply`、`ces backups purge --apply --shred`、`ces preflight --target-slot <新槽位> --bind-slot` |
| **3. 全渠道深度卸载与浏览器 SQLite 精准清理** | 覆盖 Native/npm/bun/winget/MSIX Appx/brew 以及残留的全局 `node_modules/@anthropic-ai` 空目录（Homebrew/nvm/fnm/bun/npm）；支持 `CLAUDE_CONFIG_DIR` 与包装进程识别；IDE 扩展 + `globalStorage` + `state.vscdb` 外科擦除；Chromium 115+ `WebStorage` 桶、**`History:visited_links` 级联孤儿清理安全校验（非目标行 SHA-256 + `PRAGMA integrity_check`）**、深层缓存、Firefox、**全部主流浏览器及 Codex/ChatGPT/Cursor/Windsurf/Antigravity 等 Electron 内置浏览器与 `Partitions/*`（仅精准清理 Claude 行，绝不误伤宿主登录态）**；全浏览器与系统级 `NativeMessagingHosts` 扫描；**系统废纸篓备份残留审计**、`~/Downloads` 安装包只读提醒、Safari TCC 权限透明告警与扩展版 macOS 钥匙串/Win32/Linux 凭据清理 | `ces uninstall --apply`、`ces browser clean-cookies --include-antifraud-domains --apply`、`ces browser delete-slot <槽位> --apply` |
| **4. 物理定位关闭 + Claude 目录隔离 + 备份清理** | 默认纯只读审计；**自动检查并支持一键关闭系统物理定位服务**（Windows 注册表 + `lfsvc` 服务、macOS `locationd`、Linux `geoclue`），防止 Wi-Fi BSSID 定位泄露；隔离浏览器槽位默认写入 `geolocation=2`（全局拒绝网页定位）并清理 Claude 历史定位授权；**自动在 `~/.claude/settings.json` 写入 `permissions.deny` 隔离规则**，禁止 Claude Code 读取微信/QQ/钉钉/飞书/网盘数据、宿主浏览器配置、`.ssh`/`.aws` 与 `.ces-backups`；`~/.claude.json` 字段级擦除、**SHA-256 备份 + 回收站**一键还原 | `ces privacy audit`、`ces privacy apply`、`ces privacy isolate-dirs --apply`、`ces privacy disable-location --apply`、`ces clean --apply`、`ces restore` |
| **5. 多号槽位 + 原生隔离 Chrome/Edge/Firefox + 会话瘦身** | 命名身份槽位归档与热切换；直接拉起**系统原生已签名 Chrome、Edge 或 Firefox（`--browser firefox`，当 Chromium 因无 Cookie 指纹连败触发 Sift/hCaptcha 403 时一键切换干净 Gecko/NSS 引擎！）** 的独立资料夹（自动禁定位、禁内置 DoH/QUIC 并绑定代理）；定向清理仅限 `claude.ai`/`anthropic.com` 站点存储；按项目瘦身会话 | `ces identity save/list/switch/delete`、`ces browser launch --slot slot-a`、`ces browser launch --slot slot-ff --browser firefox`、`ces browser clean-sites --apply` |
| **6. 0–100 健康评分 + 7890 端口/防注入/中转遥测审计 + 免 NTP 校时 + 脏 IP 探针** | 输出确定性 **0–100 健康分（A–F）**；**新增高危默认代理端口暴露体检（`7890`/`7891`/`1080`/`10808`/`10809` 扣 `-8`，防 `umber-finch` 等本地端口扫描直接打标 `clash`/代理）**；**新增无签名注入/伪造插件体检（`NODE_OPTIONS --require`/`LD_PRELOAD`/`DYLD_INSERT_LIBRARIES`/`LiteLoaderCC` 扣 `-10` 并硬阻断 `preflight`）**；**新增第三方 `ANTHROPIC_BASE_URL` 中转未开 `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1` 加权告警（`-10` 并硬阻断 `preflight`，防后台直发百条遥测到官方）**；**免 UDP/123 HTTP/HTTPS 校时（偏移 `>5s` 扣 `-15` 并硬阻断 `preflight`）+ 一键 `ces align --sync-clock --apply` + Windows 开机/登录自动校时**；**`api.ipapi.is` 出口脏池/共享滥用探针**；Clash 四维漂移审计（`udp:false` STUN 穿透审计、`NETWORK,UDP,REJECT` 识别、Windows 活体 `Find-NetRoute` + `Get-NetNeighbor`）；Windows IPv4 逐程序与自定义物理网卡防火墙语义识别 + SYSTEM 任务三层 ACL 提权审计；全浏览器英文对齐 + **401/403/429/529** 报错分诊 | `ces clash-harden --randomize-ports --apply`、`ces align --sync-clock --apply`、`ces doctor --target-slot slot-a --run-probes`、`ces browser align-lang --lang en-US --apply`、`ces probe`、`ces triage --code 403 --run-probes` |
| **7. Clash 零重启热加固（防国内断网 DNS + 高位端口 + Payload 回退 + 双层 STUN）** | 自动定位活动 JS 覆写与 YAML，强制 `tun.stack: mixed` 与非 `allow-lan` 场景 `dns.listen: 127.0.0.1:1053`；**`v1.5.3` 保留活体 Named Pipe / Unix Socket 管道回退时的 HTTP 4xx 异常（避免被未监听 HTTP 端口吞掉），使 Windows Service Mode 原生一次触发 `{"payload": ...}` 内存热重载，并保留防断网国内加密 `direct-nameserver`（代理出口故障时国内软件与网页不断网、境外 DNS 零泄露）**；**支持 `--randomize-ports`（全随机）与 `--randomize-listener-port`（保留原 `mixed-port` 不断流、仅随机高位住宅监听端口）** 并自动同步 `~/.claude/settings.json` 与 `~/.ces-state/config.json`；默认 100% 保留并大小写去重安全国内软件与网站直连规则；Layer 4 `<住宅组> + REJECT` 双层 STUN 防穿透；热重载后自动连通性自检与秒回滚 | `ces clash-harden --apply`、`ces clash-harden --randomize-listener-port --apply`、`ces clash-harden --randomize-ports --apply`、`ces app-direct audit`、`scripts/windows/replicate-protection.ps1` |
| **8. 统一断网锁 + 离线 HTML 手册 + CC Cage 双引擎（`v1.4.3`）** | **Windows 防火墙全面加固**：托管 `SYSTEM` 任务至三层跨语言 SID 锁权目录 `%ProgramData%\ClaudeEnvShield\scripts\`（彻底清除父目录 `Authenticated Users:(M)` 提权隐患）；自动创建仅限本机回环的 `CES-Allow-Mihomo-TUN-Mixed-Inbound` 入站放行（严格核查 `Public` Profile 并告警旧有宽泛 `Any/Any` 入站规则）；冷重启自动等待 `Meta` 就绪（`-WaitForTunSeconds 60`）并用 `Find-NetRoute` 后置实证验收 `198.18.0.0/15`（保持默认 NUD、零静默假绿）；非 `allow-lan` 场景自动将 `dns.listen` 锁死为 `127.0.0.1:1053` 防 1053 端口局域网暴露；扩展覆盖 `claude.exe` / `T3 Code` / `Codex` 并保留自定义 `NO_PROXY`；自动豁免 CC Cage 进程；**离线 HTML 使用手册 + CC Cage 双引擎 + 侧栏插件** | `ces manual --run-probes --open`、`ces cage detect`、`ces cage sync-proxy --apply`、`ces cage install-plugin --apply`、`ces doctor --mode cage`、`ces ui --open` |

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

# 一键生成贴合本机状态的纯离线交互式 HTML 使用手册（含一键复制/搜索/PDF/0 明文 IP）
ces manual --run-probes --open

# 路径 C（可选 · CC Cage VM 双引擎模式）：探测 Cage、无明文同步节点链、安装侧栏插件、跨界体检
ces cage detect
ces cage sync-proxy --apply
ces cage install-plugin --apply
ces doctor --mode cage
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

- **Windows 一键统一标准部署**（管理员 PowerShell 执行；一套统一标准兼顾本地机与远程机：自动切换 Clash `tun.stack: mixed` 并保留国内 `GEOIP,CN,DIRECT`、自动关闭 Windows 定位服务、写入 Claude `permissions.deny` 目录隔离、锁死公网 IPv6，并仅对 Claude/浏览器/Node/IDE 下发物理网卡 IPv4 阻断，保持系统默认出站 `Allow`，让 UU远程原生 P2P UDP、百度网盘全子进程与所有国内软件零干扰满速直连；老版本用户直接跑此命令即可自动从旧全机阻断无损迁移）：
  ```powershell
  # 唯一统一命令，零额外参数，开箱即用：
  .\scripts\windows\replicate-protection.ps1
  # 也可直接右键 scripts\windows\run-admin-protection.cmd -> "以管理员身份运行"！
  ```
- **Windows 分步运维与压测手册（看门狗 + WFP 5157 压测）**：详见 [docs/WINDOWS_FAIL_CLOSED_GUIDE.md](docs/WINDOWS_FAIL_CLOSED_GUIDE.md)。
  - 故障压测示例（管理员 PowerShell）：`.\scripts\windows\fault-acceptance.ps1 -Scenario core-stop -RunDir .\runs\guard-01 -DurationSeconds 60 -AllowDisruption`
- **macOS（`pf` 锚点断网锁，统一核心直连标准：完整保留 Clash 国内网站/软件 `DIRECT` 规则，桌面浏览器/Claude 断 TUN 仍 100% 阻断，10 秒周期守护自动追踪 `utunX` 漂移与 SSH 防断连）**：
  ```bash
  # 一条命令直接生效（自动探测 Clash utunX 与 root 内核 UID，无需手填节点 IP）：
  sudo ./scripts/macos/pf-guard.sh apply
  # 验证国内直连网站与 ces probe 均正常后，执行 commit 固化开机 LaunchDaemon 并解除看门狗（普通用户跑 ces doctor 即达 100/100）：
  sudo ./scripts/macos/pf-guard.sh commit
  ```
- **Linux（`nftables` 断网锁，统一核心直连标准：按特权内核 UID 或 `--routing-mark` 放行 Clash `DIRECT`，保留容器本地桥接与 SSH 防断连）**：
  ```bash
  sudo ./scripts/linux/nft-guard.sh apply --management-ip <你的SSH客户端IP>
  # 验证国内直连与 ces probe 均正常后，执行 commit 固化 systemd 服务并解除看门狗：
  sudo ./scripts/linux/nft-guard.sh commit
  ```
- **VM / WSL / 独立 VPS 隔离指南**：见 [docs/VM_VPS_ISOLATION_GUIDE.md](docs/VM_VPS_ISOLATION_GUIDE.md)。

---

## 在线免费报错速查与可选远程工程支持

本仓库代码与文档保持 **100% 免费开源（MIT 协议）**。如果你在排查 Claude Code / T3 Code 报错时想快速查对命令，或希望省心完成多端隔离配置，可按需使用以下配套资源：

- **免登录免费报错速查页（纯本地静态匹配，零日志上传）**：
  [https://store.ai.kabinfo.com/tools/error-lookup?ref=gh](https://store.ai.kabinfo.com/tools/error-lookup?ref=gh)
- **可选付费 DIY 手册与 1 对 1 远程部署（ClaudeForge 工程站）**：
  [https://store.ai.kabinfo.com/products/claude-env-shield?ref=gh](https://store.ai.kabinfo.com/products/claude-env-shield?ref=gh)
  - ¥38 DIY Markdown 部署手册（14 天内升级远程按原单实付全额抵扣）；¥78 单次 CLI 调试；¥178 双端隔离远程部署（保留原有 MCP / Skills，100 分只读体检验收交付，绝不索要账号密码，服务未开始前随时原路全额退款）。
  - GitHub 社区专属立减码 **`GH15`**：满 ¥100 立减 ¥15（适用于远程工程部署及部分独享方案，不与 DIY 抵扣叠加）。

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
