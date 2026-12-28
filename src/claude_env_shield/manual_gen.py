"""Standalone, zero-dependency, redacted offline interactive HTML user manual generator (`ces manual`).

Generates a personalized, double-click-ready HTML handbook tailored to the current machine:
  - Auto-reads saved config, doctor health score, proxy port, OS commands, backup manifests,
    and optional Claude Cage (CC Cage) status.
  - 7 structured chapters with one-click Copy buttons (works under file://), sticky TOC,
    live keyword search, Dark/Light theme toggle, collapsible FAQs, and clean Print/PDF styles.
  - Strictly redacted: zero raw public IPv4 addresses, subscription URLs, emails, or secrets;
    optional --portable mode masks the local home path username for safe sharing.
"""

from __future__ import annotations

import datetime as dt
import html
import json
from pathlib import Path
import re
import sys
from typing import Any, Dict, List, Optional, Sequence
import webbrowser

from . import __version__
from .backup import atomic_write_text, list_backup_runs
from .cage_bridge import detect_cage
from .env_check import run_doctor
from .redaction import redact_structure, redact_text
from .user_config import resolve_runtime_context


def _esc(val: Any) -> str:
    return html.escape(str(val if val is not None else ""), quote=True)


def _mask_portable(text: str, home: Path, portable: bool) -> str:
    raw = str(text)
    if portable:
        h_str = str(home)
        h_fwd = h_str.replace("\\", "/")
        raw = raw.replace(h_str, "<HOME>").replace(h_fwd, "<HOME>")
    cleaned = redact_text(raw)
    if not portable:
        return cleaned
    cleaned = re.sub(r"(?i)C:\\Users\\[^\\/\s\"']+", r"C:\\Users\\<USER>", cleaned)
    cleaned = re.sub(r"/(Users|home)/[^/\s\"']+", r"/\1/<USER>", cleaned)
    return cleaned


def collect_manual_context(
    *,
    home: Optional[Path] = None,
    platform_name: Optional[str] = None,
    run_probes: bool = False,
    portable: bool = False,
    isolation_mode: str = "auto",
    target_slot: str = "slot-a",
    run_dir: Optional[Path] = None,
    doctor_override: Optional[Dict[str, Any]] = None,
    cage_override: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Gather redacted machine context used to render the personalized HTML handbook."""
    plat = platform_name or sys.platform
    h_eff = home or Path.home()
    ctx = resolve_runtime_context(home=home, platform_name=plat)
    cage_det = dict(cage_override) if cage_override is not None else detect_cage(home=home, platform_name=plat)

    eff_mode = (isolation_mode or "auto").strip().lower()
    if eff_mode == "auto":
        eff_mode = "cage" if cage_det.get("installed") and cage_det.get("config_exists") else "host"

    if doctor_override is not None:
        doc = redact_structure(doctor_override)
    else:
        doc = run_doctor(
            expected_lang=ctx.get("expected_lang") or "",
            expected_tz_substring=ctx.get("expected_tz") or "",
            clash_dir=Path(ctx["clash_dir"]) if ctx.get("clash_dir") else None,
            residential_group=ctx.get("residential_group") or "auto",
            expected_listener_port=ctx.get("listener_port"),
            target_browser_slot=target_slot,
            run_probes=run_probes,
            proxy_url=ctx.get("proxy_url") or "auto",
            proxy_mode=ctx.get("proxy_mode") or "auto",
            skip_firewall=(ctx.get("firewall_mode") in ("off", "advisory")),
            home=home,
            platform_name=plat,
            isolation_mode=eff_mode,
            cage_override=cage_override,
        )

    backups = list_backup_runs(h_eff / ".ces-backups")
    latest_manifest = ""
    runs_list = backups.get("runs") or []
    if runs_list:
        latest_manifest = str(Path(runs_list[0]["path"]) / "manifest.json")

    fw_run_dir = str(run_dir) if run_dir else ("<CES_RUN_DIR>" if plat == "win32" else "")
    proxy_url = str(ctx.get("proxy_url") or "http://127.0.0.1:7898")
    res_group = str(ctx.get("residential_group") or "Residential-Exit")
    clash_dir_str = str(ctx.get("clash_dir") or "(not detected)")
    presets = list(ctx.get("app_direct_presets") or [])
    extra_exes = list(ctx.get("app_direct_extra_exes") or [])
    health = doc.get("health") or {"score": 0, "grade": "?", "deductions": []}

    raw_ctx = {
        "version": __version__,
        "generated_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "platform": plat,
        "platform_label": {"win32": "Windows", "darwin": "macOS"}.get(plat, "Linux"),
        "isolation_mode": eff_mode,
        "proxy_mode": str(ctx.get("proxy_mode") or "auto"),
        "proxy_url": proxy_url,
        "residential_group": res_group,
        "clash_dir": _mask_portable(clash_dir_str, h_eff, portable),
        "config_path": _mask_portable(str(h_eff / ".ces-state" / "config.json"), h_eff, portable),
        "settings_path": _mask_portable(str(h_eff / ".claude" / "settings.json"), h_eff, portable),
        "backups_dir": _mask_portable(str(h_eff / ".ces-backups"), h_eff, portable),
        "latest_manifest": _mask_portable(latest_manifest or str(h_eff / ".ces-backups" / "<timestamp>" / "manifest.json"), h_eff, portable),
        "firewall_run_dir": _mask_portable(fw_run_dir, h_eff, portable),
        "target_slot": target_slot,
        "slot_dir": _mask_portable(str(h_eff / ".ces-browser-profiles" / target_slot), h_eff, portable),
        "app_direct_presets": presets,
        "app_direct_extra_exes": extra_exes,
        "backup_run_count": int(backups.get("run_count", 0)),
        "backup_total_mb": backups.get("total_mb", 0.0),
        "health": health,
        "probes_included": bool(run_probes or doc.get("network_probes")),
        "cage": {
            "installed": bool(cage_det.get("installed")),
            "cli_path": _mask_portable(str(cage_det.get("cli_path") or ""), h_eff, portable),
            "config_dir": _mask_portable(str(cage_det.get("config_dir") or ""), h_eff, portable),
            "ces_plugin_installed": bool(cage_det.get("ces_plugin_installed")),
        },
        "portable": portable,
    }
    return redact_structure(raw_ctx)


def _cmd_block(title: str, command: str, copy_label: str) -> str:
    return (
        f'<div class="cmd-card">'
        f'<div class="cmd-head"><span>{_esc(title)}</span>'
        f'<button type="button" class="copy-btn" data-copy="{_esc(command)}">{_esc(copy_label)}</button></div>'
        f'<pre><code>{_esc(command)}</code></pre>'
        f'</div>'
    )


def generate_manual_html(
    *,
    lang: str = "zh",
    home: Optional[Path] = None,
    platform_name: Optional[str] = None,
    run_probes: bool = False,
    portable: bool = False,
    isolation_mode: str = "auto",
    target_slot: str = "slot-a",
    run_dir: Optional[Path] = None,
    doctor_override: Optional[Dict[str, Any]] = None,
    cage_override: Optional[Dict[str, Any]] = None,
) -> str:
    """Render a complete standalone offline interactive HTML user manual (zh or en)."""
    ctx = collect_manual_context(
        home=home,
        platform_name=platform_name,
        run_probes=run_probes,
        portable=portable,
        isolation_mode=isolation_mode,
        target_slot=target_slot,
        run_dir=run_dir,
        doctor_override=doctor_override,
        cage_override=cage_override,
    )
    is_zh = str(lang or "zh").strip().lower().startswith("zh")
    plat = ctx["platform"]
    slot = ctx["target_slot"]
    proxy_url = ctx["proxy_url"]
    health = ctx["health"]
    score = int(health.get("score") or 0)
    grade = str(health.get("grade") or "?")
    score_cls = "ok" if score >= 85 else ("warn" if score >= 65 else "bad")
    deductions = health.get("deductions") or []

    copy_lbl = "复制命令" if is_zh else "Copy"
    copied_lbl = "已复制" if is_zh else "Copied"

    # OS-specific rollback command blocks
    if plat == "win32":
        rdir = ctx["firewall_run_dir"] or r".\runs\<timestamp>"
        rollback_fw_cmd = (
            f'.\\scripts\\windows\\ipv4-guard.ps1 -Mode rollback -RunDir "{rdir}"\n'
            f'.\\scripts\\windows\\ipv6-guard.ps1 -Mode rollback -RunDir "{rdir}"\n'
            'Unregister-ScheduledTask -TaskName "CES-Sync-Firewall-Interfaces" -Confirm:$false -ErrorAction SilentlyContinue'
        )
        rollback_tz_cmd = (
            'tzutil.exe /s "China Standard Time"\n'
            'Set-Culture -CultureInfo "zh-CN"; Set-WinHomeLocation -GeoId 45'
        )
        shell_refresh_cmd = '$env:Path = [Environment]::GetEnvironmentVariable("Path","Machine") + ";" + [Environment]::GetEnvironmentVariable("Path","User")\nces --version'
    elif plat == "darwin":
        rollback_fw_cmd = "sudo bash ./scripts/macos/pf-guard.sh rollback"
        rollback_tz_cmd = "sudo systemsetup -settimezone Asia/Shanghai"
        shell_refresh_cmd = "source ~/.zshrc && ces --version"
    else:
        rollback_fw_cmd = "sudo bash ./scripts/linux/nft-guard.sh rollback"
        rollback_tz_cmd = "sudo timedatectl set-timezone Asia/Shanghai"
        shell_refresh_cmd = "source ~/.bashrc && ces --version"

    cmd_align_bundle = (
        "ces align --from-proxy --apply\n"
        "ces align --locale en-US --apply\n"
        "ces browser align-lang --lang en-US --apply"
    )
    cmd_identity_bundle = "ces identity save slot-a\nces identity list\nces identity switch slot-a --apply"
    cmd_cage_bundle = (
        "ces cage detect\n"
        "ces cage sync-proxy --apply\n"
        "ces cage install-plugin --apply\n"
        "ces doctor --mode cage"
    )
    cmd_reset_step2 = "ces align --from-proxy --apply\ngit config --global user.email"
    cmd_reset_step3 = "ces backups purge --apply --shred\nces preflight --target-slot slot-new --bind-slot"
    cmd_cage_reset_zh = (
        "ces reset-wizard --mode cage --apply\n"
        "# 在 Cage 内执行：设置 -> 环境与恢复 -> 一键换机与指纹重置，并切换新住宅节点\n"
        "ces preflight --mode cage"
    )
    cmd_cage_reset_en = "ces reset-wizard --mode cage --apply\nces preflight --mode cage"
    cmd_restore_manifest = f'ces backups list\nces restore --manifest "{ctx["latest_manifest"]}"'

    if is_zh:
        title = f"Claude 防封环境使用手册 (v{ctx['version']})"
        subtitle = f"离线交互式速查手册 · {ctx['platform_label']} · 生成时间 {ctx['generated_utc']} · 0 明文 IP 脱敏版"
        nav_items = [
            ("sec-overview", "1. 环境总览与路径速查"),
            ("sec-daily", "2. 日常使用操作指南"),
            ("sec-direct", "3. 国内直连与 5 层规则 / Cage"),
            ("sec-reset", "4. 残留清理与封号 6 步重建"),
            ("sec-faq", "5. 报错分诊与故障 FAQ"),
            ("sec-rollback", "6. 备份清单与一键回滚"),
            ("sec-bounds", "7. 能力边界与脱敏说明"),
        ]
        ded_html = (
            '<div class="badge ok">当前体检 0 扣分，状态良好</div>'
            if not deductions
            else "<ul>"
            + "".join(
                f'<li><strong>-{_esc(d.get("points"))}</strong> <code>{_esc(d.get("code"))}</code> — {_esc(d.get("summary"))} '
                f'<div class="hint">修复建议：<code>{_esc(d.get("fix_hint"))}</code></div></li>'
                for d in deductions
            )
            + "</ul>"
        )
        sections_html = f"""
        <section id="sec-overview" class="card searchable">
          <h2>1. 环境总览与本机路径速查</h2>
          <div class="score-hero">
            <div class="score-ring {score_cls}"><span>{score}</span><small>{_esc(grade)} 级</small></div>
            <div class="score-meta">
              <div class="meta-pills">
                <span class="badge">平台：{_esc(ctx['platform_label'])}</span>
                <span class="badge">隔离模式：{_esc(ctx['isolation_mode'])}</span>
                <span class="badge">代理模式：{_esc(ctx['proxy_mode'])}</span>
                <span class="badge">探针状态：{'含实时联网探针' if ctx['probes_included'] else '离线本地体检'}</span>
                <span class="badge {'ok' if ctx['cage']['installed'] else ''}">CC Cage：{'已检测' if ctx['cage']['installed'] else '未安装'}</span>
              </div>
              {ded_html}
            </div>
          </div>
          <table>
            <thead><tr><th>项目</th><th>本机生效值（已脱敏）</th></tr></thead>
            <tbody>
              <tr><td>专用代理 / 住宅监听</td><td><code>{_esc(proxy_url)}</code></td></tr>
              <tr><td>住宅策略组</td><td><code>{_esc(ctx['residential_group'])}</code></td></tr>
              <tr><td>Clash / Mihomo 目录</td><td><code>{_esc(ctx['clash_dir'])}</code></td></tr>
              <tr><td>CES 状态配置</td><td><code>{_esc(ctx['config_path'])}</code></td></tr>
              <tr><td>Claude Code 隐私配置</td><td><code>{_esc(ctx['settings_path'])}</code></td></tr>
              <tr><td>隔离浏览器槽位</td><td><code>{_esc(ctx['slot_dir'])}</code></td></tr>
              <tr><td>历史备份目录</td><td><code>{_esc(ctx['backups_dir'])}</code>（{ctx['backup_run_count']} 份 / {ctx['backup_total_mb']} MB）</td></tr>
              <tr><td>CC Cage 配置目录</td><td><code>{_esc(ctx['cage']['config_dir'])}</code>（侧栏插件：{'已安装' if ctx['cage']['ces_plugin_installed'] else '未安装'}）</td></tr>
            </tbody>
          </table>
        </section>

        <section id="sec-daily" class="card searchable">
          <h2>2. 日常使用操作指南</h2>
          <p>日常浏览国内网站可使用普通浏览器；登录或使用 <code>claude.ai</code> 时，务必通过隔离槽位或 CC Cage 隔离环境打开，严禁在微信/国产内置浏览器中登录。</p>
          {_cmd_block("启动隔离英文原生 Chrome 槽位（自动禁用非代理 WebRTC UDP 与定位）", f"ces browser launch --slot {slot} --lang en-US", copy_lbl)}
          {_cmd_block("启动隔离英文原生 Firefox 槽位（Chromium 连续 403 / 指纹污染时的干净 Gecko/NSS 引擎）", f"ces browser launch --slot {slot}-ff --browser firefox --lang en-US", copy_lbl)}
          {_cmd_block("免 UDP/123 NTP 一键 HTTP/HTTPS 校准系统 UTC 时钟（根治 VLESS Timeout/Error 与 hCaptcha 403）", "ces align --sync-clock --apply", copy_lbl)}
          {_cmd_block("日常在用账号体检（保留当前活跃 Claude 会话，不误扣残留分）", f"ces doctor --target-slot {slot} --skip-residue-check --run-probes", copy_lbl)}
          {_cmd_block("封号重置 / 注册新号前严格零残留全项体检（请先关闭 Claude 与 IDE）", f"ces doctor --target-slot {slot} --run-probes", copy_lbl)}
          {_cmd_block("打开本地暗色可视化控制台（仅监听 127.0.0.1，只读安全）", "ces ui --open", copy_lbl)}
          {_cmd_block("安全版方案 A 区域对齐（不改 SystemLocale，国产旧软件零乱码）与浏览器语言对齐", cmd_align_bundle, copy_lbl)}
          {_cmd_block("刷新终端 PATH 并核对 CES 版本", shell_refresh_cmd, copy_lbl)}
          {_cmd_block("多账号身份槽位保存与切换", cmd_identity_bundle, copy_lbl)}
        </section>

        <section id="sec-direct" class="card searchable">
          <h2>3. 国内软件与网站直连管理（5 层规则 &amp; CC Cage 零干扰模式）</h2>
          <p><code>v1.4.0</code> 的 <code>ces clash-harden --apply</code> 默认 100% 保留用户原有安全的自定义国内软件与国内网站直连规则，同时通过严格 5 层优先级杜绝任何流量或 STUN 泄露：</p>
          <table>
            <thead><tr><th>优先级</th><th>规则层</th><th>作用</th></tr></thead>
            <tbody>
              <tr><td><strong>Layer 1</strong></td><td>Pinned QUIC REJECT</td><td>阻断 Claude/Anthropic/Stripe/Cloudflare 域名的 UDP/443 QUIC</td></tr>
              <tr><td><strong>Layer 2</strong></td><td>Pinned Residential Domains</td><td>顶层锁死 Claude/Anthropic/OAuth/风控/IP 检测域走住宅出口</td></tr>
              <tr><td><strong>Layer 3</strong></td><td>Safe Domestic/Remote Process DIRECT</td><td>放行微信、UU 远程、向日葵、飞书、钉钉、豆包等非高危进程直连</td></tr>
              <tr><td><strong>Layer 4</strong></td><td>Global QUIC + STUN Guard</td><td>严格卡在网站直连之前，锁死全局 UDP 443/8443 与 STUN 端口 3478/19302</td></tr>
              <tr><td><strong>Layer 5</strong></td><td>Domestic Site/Geo DIRECT + MATCH</td><td>保留自定义国内网站直连与 GEOSITE/GEOIP CN 直连；兜底 <code>MATCH</code> 强制走住宅出口</td></tr>
            </tbody>
          </table>
          <div class="callout warn"><strong>严禁直连的高危程序（自动重写防绕过）：</strong>所有浏览器（Chrome / Edge / Firefox / 微信内置 <code>WeChatAppEx</code> / 国产浏览器）、<code>claude</code>、Node/Bun/Python/Shell 及 AI IDE（VS Code / Cursor / Windsurf / Antigravity）。</div>
          {_cmd_block("无损热加固 Clash（保留自定义国内直连 + 自动防断网回滚）", "ces clash-harden --apply", copy_lbl)}
          {_cmd_block("一键将代理端口改离默认 7890 / 1080 / 10808（随机切换至 18000–48999 高位端口并自动同步配置）", "ces clash-harden --randomize-ports --apply", copy_lbl)}
          {_cmd_block("CC Cage 双引擎模式（宿主机零干扰：检测 / 节点链无明文同步 / 装侧栏插件 / 跨界体检）", cmd_cage_bundle, copy_lbl)}
        </section>

        <section id="sec-reset" class="card searchable">
          <h2>4. 残留清理、注册新号 3 步硬门禁与封号 6 步重建流程</h2>
          <div class="callout warn"><strong>100 分也救不了的 4 条服务端封号红线：</strong>① 严禁把个人 Pro/Max 订阅号的 OAuth/Session 接入第三方或自建 VPS 中转/反代池；② 严禁复用被多人共享打脏的家宽 IP（注册前确认 Google 无 <code>/sorry</code> 验证码且 <code>ipapi.is</code> 未 429）；③ 务必通过上面的隔离槽位快捷方式（Chrome 或 Firefox）打开 Claude，严禁在混杂多个 Google Profile 的日常 Chrome 中混用；④ 成品号/高危虚拟卡 BIN/跨设备异地跳 IP 属于服务端硬扫雷区。</div>
          <div class="callout warn"><strong>客户端反作弊与遥测 3 条零风险避坑（<code>v1.5.1</code>）：</strong>① 避免本地代理监听默认高危端口 <code>7890 / 7891 / 1080 / 10808 / 10809</code>（会被客户端本地端口扫描直接打标 <code>clash</code>/代理），推荐 <code>ces clash-harden --randomize-ports --apply</code>；② <strong>严禁安装无签名伪造/注入插件</strong>（如 <code>LiteLoaderCC</code>、DLL/ASAR 魔改或 <code>NODE_OPTIONS --require</code> / <code>LD_PRELOAD</code> 钩子），客户端反篡改会直接反杀；③ <strong>即使使用第三方 <code>ANTHROPIC_BASE_URL</code> 中转，也必须保持 <code>CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1</code></strong>（<code>ces privacy apply</code>），否则 Claude Code 仍会向 Anthropic 官方直发上百条遥测/Statsig/Sentry 事件。</div>
          <p>旧号被封后，务必先在封号代理仍连通时执行 <code>reset-wizard</code>，让 <code>~/.ces-state/ban-ledger.json</code> 记录旧 IP 的 <code>/32</code> 与 <code>/24</code> 脱敏哈希，再切换全新住宅 IP。</p>
          {_cmd_block("第 1 步：关闭 Claude、IDE 与所有浏览器后执行封号一键深度清理", "ces reset-wizard --banned-slot slot-old --purge-all-claude-dir --apply", copy_lbl)}
          {_cmd_block("第 2 步：在代理客户端（或 CC Cage）切换全新住宅 IP，再对齐时区与确认 Git 邮箱", cmd_reset_step2, copy_lbl)}
          {_cmd_block("第 3 步：确认无需回滚后彻底粉碎明文备份并清空回收站，再跑硬门禁验收", cmd_reset_step3, copy_lbl)}
          {_cmd_block("CC Cage 模式跨界重建与预检门禁", cmd_cage_reset_zh, copy_lbl)}
        </section>

        <section id="sec-faq" class="card searchable">
          <h2>5. 401/403/429/529 自动分诊与故障排查 FAQ</h2>
          {_cmd_block("按 HTTP 状态码自动结合本机探针输出排查清单", "ces triage --code 403 --run-probes", copy_lbl)}
          <details open>
            <summary>登录时 <code>claude.ai/magic-link</code> 提示 "Couldn't complete sign-in / try a different browser" 或 VLESS 突然 <code>Timeout/Error</code>？</summary>
            <p>高频原因：① <strong>系统时钟漂移</strong>（UDP/123 NTP 被禁后硬件时钟慢/快超过 5 秒会导致 hCaptcha 403，偏差数分钟会导致 VLESS/Reality 直接 <code>Timeout/Error</code>）→ 先跑 <code>ces align --sync-clock --apply</code>；② <strong>Chromium 无 Cookie 指纹连败污染</strong>（Chrome 重装清完 Cookie 仍 403）→ 关掉 <code>F12</code> DevTools，换 <code>ces browser launch --slot slot-ff --browser firefox</code>（保持 Firefox 自带 VPN 关闭）；③ Outlook Safe Links 预扫或跨窗口点击 → 优先手输 6 位验证码。</p>
          </details>
          <details>
            <summary>Windows 上同时开 Clash TUN 和 CC Cage 时，Cage 内置 TCP 节点超时？</summary>
            <p>CC Cage 为避免宿主 TUN 改写出口，会将内置 Mihomo 直接绑定物理网卡，可能与 Windows 宿主 TUN 路由冲突。使用 CC Cage 模式时请将宿主 Clash 切为仅开「系统代理」（关 TUN），或改走纯 CC Cage 模式。</p>
          </details>
          <details>
            <summary>Windows 上 Clash 开启 TUN（<code>stack: mixed</code>）后出现 <code>198.18.x.x</code> 超时或 Meta 路由 <code>Dead/Probe</code>？</summary>
            <p>Windows 默认将 <code>Meta</code> Wintun 虚拟网卡划入 <code>Public</code> 防火墙配置（默认入站拒绝），可能直接丢弃 <code>verge-mihomo.exe</code> 在 <code>mixed</code> 栈下的本机 TUN TCP 入站包（WFP Event ID 5157），导致死网关检测把 <code>198.18.0.2</code> 标为 <code>Unreachable</code>。<strong>解法</strong>：管理员运行 <code>v1.4.3+</code> 的 <code>scripts/windows/ipv4-guard.ps1 -Mode sync-interfaces -RunDir "$env:ProgramData\\ClaudeEnvShield" -WaitForTunSeconds 60</code>（自动放行仅限 <code>198.18.0.0/15 -&gt; 198.18.0.1</code> 的本机 TUN 入站规则、等待 Meta 就绪并补齐后置校验 <code>198.18.0.0/15</code> 路由；同时用 <code>ces clash-harden --apply</code> 将 <code>dns.listen</code> 锁死为 <code>127.0.0.1:1053</code>），再在 Clash 中开关一次 TUN 重建虚拟网卡即可。</p>
          </details>
          <details>
            <summary>为什么建议改掉默认 <code>7890</code> 代理端口、禁用无签名注入插件、以及中转也要开 <code>CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1</code>？</summary>
            <p>Claude Desktop 客户端反欺诈模块（如 <code>umber-finch</code>）会检测本机高危默认代理监听端口（<code>7890/7891/1080/10808/10809</code>）与进程/ASAR 注入痕迹；而 Claude Code 即便配置了第三方 <code>ANTHROPIC_BASE_URL</code>，未开启 <code>CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1</code> 时仍会向 Anthropic 官方直传上百条后台遥测事件。执行 <code>ces clash-harden --randomize-ports --apply</code> 与 <code>ces privacy apply</code> 即可零风险一步避坑。</p>
          </details>
          <details>
            <summary>为什么 TCP-only 节点的 STUN UDP 探针显示超时，但得分仍是 100？</summary>
            <p>节点关闭 UDP 转发时，STUN 请求在代理层超时而未走直连泄露，且已开启隔离浏览器 <code>disable_non_proxied_udp</code> 与防火墙锁，属于安全的无泄露状态。</p>
          </details>
          <details>
            <summary>为什么 <code>ces probe</code> 里 <code>claude.ai</code> 出现 Cloudflare Challenge 而 <code>api.anthropic.com</code> 正常？</summary>
            <p>Python 无头探针的 TLS 指纹会触发 Cloudflare JS 质询（<code>cf-mitigated: challenge</code>），在干净住宅 IP 上属正常现象；实际登录请在隔离原生浏览器或 CC Cage 浏览器中打开确认。</p>
          </details>
        </section>

        <section id="sec-rollback" class="card searchable">
          <h2>6. 备份清单与管理员一键回滚命令</h2>
          <p>所有修改均先写入 SHA-256 备份清单（<code>{_esc(ctx['backups_dir'])}</code>），随时可无损还原。</p>
          {_cmd_block("查看备份列表并按 manifest.json 一键还原文件", cmd_restore_manifest, copy_lbl)}
          {_cmd_block(f"{ctx['platform_label']} 防火墙一键回滚（需管理员/root 权限）", rollback_fw_cmd, copy_lbl)}
          {_cmd_block("恢复中国大陆时区与区域格式（如不再需要美区对齐）", rollback_tz_cmd, copy_lbl)}
        </section>

        <section id="sec-bounds" class="card searchable">
          <h2>7. 能力边界与脱敏合规提醒</h2>
          <ul>
            <li>本工具仅解决<strong>本地残留隔离与网络防泄露</strong>（IPv4/IPv6/DNS/QUIC/STUN/时区/定位/目录隔离），无法替代平台服务端的账号资格、支付卡账单、手机号风控或服务条款审核。</li>
            <li>本手册已通过内置脱敏层校验，<strong>不含任何明文公网 IP、订阅链接、密码或 Cookie</strong>；如需转发他人参考，可使用 <code>ces manual --portable</code> 进一步隐藏本机用户名。</li>
            <li>重新生成本手册：<code>ces manual --run-probes --open</code>。</li>
          </ul>
        </section>
        """
        search_placeholder = "搜索章节、命令或报错码（如 403 / magic-link / 回滚）..."
        theme_btn_lbl = "深 / 浅色"
        print_btn_lbl = "打印 / 导出 PDF"
    else:
        title = f"Claude Env Shield Handbook (v{ctx['version']})"
        subtitle = f"Offline Interactive Manual · {ctx['platform_label']} · Generated {ctx['generated_utc']} · Redacted (0 Raw IPs)"
        nav_items = [
            ("sec-overview", "1. Overview & Paths"),
            ("sec-daily", "2. Daily Operations"),
            ("sec-direct", "3. Direct Rules & CC Cage"),
            ("sec-reset", "4. Cleanup & Post-Ban Reset"),
            ("sec-faq", "5. Error Triage & FAQ"),
            ("sec-rollback", "6. Backups & Rollback"),
            ("sec-bounds", "7. Scope & Compliance"),
        ]
        ded_html = (
            '<div class="badge ok">Zero deductions — environment healthy</div>'
            if not deductions
            else "<ul>"
            + "".join(
                f'<li><strong>-{_esc(d.get("points"))}</strong> <code>{_esc(d.get("code"))}</code> — {_esc(d.get("summary"))} '
                f'<div class="hint">Fix: <code>{_esc(d.get("fix_hint"))}</code></div></li>'
                for d in deductions
            )
            + "</ul>"
        )
        sections_html = f"""
        <section id="sec-overview" class="card searchable">
          <h2>1. Environment Overview &amp; Local Paths</h2>
          <div class="score-hero">
            <div class="score-ring {score_cls}"><span>{score}</span><small>Grade {_esc(grade)}</small></div>
            <div class="score-meta">
              <div class="meta-pills">
                <span class="badge">OS: {_esc(ctx['platform_label'])}</span>
                <span class="badge">Isolation: {_esc(ctx['isolation_mode'])}</span>
                <span class="badge">Proxy Mode: {_esc(ctx['proxy_mode'])}</span>
                <span class="badge">Probes: {'Live' if ctx['probes_included'] else 'Offline'}</span>
                <span class="badge {'ok' if ctx['cage']['installed'] else ''}">CC Cage: {'Detected' if ctx['cage']['installed'] else 'Not Installed'}</span>
              </div>
              {ded_html}
            </div>
          </div>
          <table>
            <thead><tr><th>Item</th><th>Resolved Redacted Value</th></tr></thead>
            <tbody>
              <tr><td>Proxy / Listener URL</td><td><code>{_esc(proxy_url)}</code></td></tr>
              <tr><td>Residential Proxy Group</td><td><code>{_esc(ctx['residential_group'])}</code></td></tr>
              <tr><td>Clash / Mihomo Dir</td><td><code>{_esc(ctx['clash_dir'])}</code></td></tr>
              <tr><td>CES Config</td><td><code>{_esc(ctx['config_path'])}</code></td></tr>
              <tr><td>Claude Settings</td><td><code>{_esc(ctx['settings_path'])}</code></td></tr>
              <tr><td>Isolated Browser Slot</td><td><code>{_esc(ctx['slot_dir'])}</code></td></tr>
              <tr><td>Backups Root</td><td><code>{_esc(ctx['backups_dir'])}</code> ({ctx['backup_run_count']} run(s) / {ctx['backup_total_mb']} MB)</td></tr>
              <tr><td>CC Cage Config Dir</td><td><code>{_esc(ctx['cage']['config_dir'])}</code> (Plugin: {'Installed' if ctx['cage']['ces_plugin_installed'] else 'Not Installed'})</td></tr>
            </tbody>
          </table>
        </section>

        <section id="sec-daily" class="card searchable">
          <h2>2. Daily Operations</h2>
          {_cmd_block("Launch isolated native Chrome slot (WebRTC non-proxied UDP & geolocation disabled)", f"ces browser launch --slot {slot} --lang en-US", copy_lbl)}
          {_cmd_block("Launch isolated native Firefox slot (clean Gecko/NSS engine when Chromium hits Sift/hCaptcha 403s)", f"ces browser launch --slot {slot}-ff --browser firefox --lang en-US", copy_lbl)}
          {_cmd_block("Zero-NTP HTTP/HTTPS UTC clock calibration (fixes VLESS Timeout/Error & hCaptcha 403 when UDP/123 is blocked)", "ces align --sync-clock --apply", copy_lbl)}
          {_cmd_block("Daily active-session health check (skips active Claude session residue penalty)", f"ces doctor --target-slot {slot} --skip-residue-check --run-probes", copy_lbl)}
          {_cmd_block("Pre-registration / post-ban strict zero-residue health check (close Claude first)", f"ces doctor --target-slot {slot} --run-probes", copy_lbl)}
          {_cmd_block("Open local 127.0.0.1 read-only Web Dashboard", "ces ui --open", copy_lbl)}
          {_cmd_block("Safe Plan-A locale alignment (preserves Windows SystemLocale) & browser language alignment", cmd_align_bundle, copy_lbl)}
          {_cmd_block("Refresh shell PATH and verify CLI", shell_refresh_cmd, copy_lbl)}
          {_cmd_block("Save and switch isolated identity slots", cmd_identity_bundle, copy_lbl)}
        </section>

        <section id="sec-direct" class="card searchable">
          <h2>3. Domestic Direct Rules (5-Layer Policy) &amp; CC Cage Mode</h2>
          <p><code>ces clash-harden --apply</code> preserves safe custom domestic <code>PROCESS-NAME</code> and <code>DOMAIN-SUFFIX</code> <code>DIRECT</code> rules while strictly pinning Claude, anti-fraud, QUIC, STUN, and <code>MATCH</code> through your residential group.</p>
          {_cmd_block("Zero-restart Clash hardening (preserves custom domestic DIRECT rules)", "ces clash-harden --apply", copy_lbl)}
          {_cmd_block("Move proxy ports off default 7890/1080/10808 to unused high ports (18000-48999) and auto-sync configs", "ces clash-harden --randomize-ports --apply", copy_lbl)}
          {_cmd_block("CC Cage VM Dual-Engine Bridge (detect / sync proxy chain / install sidebar plugin / doctor)", cmd_cage_bundle, copy_lbl)}
        </section>

        <section id="sec-reset" class="card searchable">
          <h2>4. Residue Cleanup &amp; Post-Ban 6-Step Rebuild</h2>
          <div class="callout warn"><strong>4 Server-Side Ban Red Lines (Even at 100/100):</strong> (1) Never pipe a personal Pro/Max OAuth/session token into a VPS/multi-user API relay; (2) Never reuse a shared/dirty residential pool IP (verify zero Google <code>/sorry</code> walls and zero <code>ipapi.is</code> 429s); (3) Always open Claude inside your isolated slot (Chrome or Firefox), never daily multi-profile Chrome; (4) Purchased accounts, risky virtual card BINs, and cross-device IP jumps trigger hard server-side bans.</div>
          <div class="callout warn"><strong>3 Zero-Risk Client Anti-Tamper &amp; Telemetry Rules (<code>v1.5.1</code>):</strong> (1) Move local proxies off well-known ports <code>7890 / 7891 / 1080 / 10808 / 10809</code> via <code>ces clash-harden --randomize-ports --apply</code> (avoids local loopback port-scan labeling); (2) <strong>Never install unsigned spoofing/injection mods</strong> (<code>LiteLoaderCC</code>, DLL/ASAR hooks, <code>NODE_OPTIONS --require</code>, <code>LD_PRELOAD</code>); (3) <strong>Keep <code>CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1</code> enabled even with a third-party <code>ANTHROPIC_BASE_URL</code> relay</strong> (<code>ces privacy apply</code>), otherwise Claude Code still sends ~100+ background telemetry events directly to Anthropic servers.</div>
          {_cmd_block("Step 1: Close Claude, IDEs & browsers, record banned IP hash, and wipe host residues", "ces reset-wizard --banned-slot slot-old --purge-all-claude-dir --apply", copy_lbl)}
          {_cmd_block("Step 2: Rotate to a fresh residential IP (different /24), align timezone & verify Git email", cmd_reset_step2, copy_lbl)}
          {_cmd_block("Step 3: Shred plaintext backups, empty OS Trash, and pass hard preflight gate", cmd_reset_step3, copy_lbl)}
          {_cmd_block("CC Cage Cross-Boundary Reset & Preflight", cmd_cage_reset_en, copy_lbl)}
        </section>

        <section id="sec-faq" class="card searchable">
          <h2>5. Error Triage (401/403/429/529) &amp; Troubleshooting FAQ</h2>
          {_cmd_block("Automated HTTP error triage with live probes", "ces triage --code 403 --run-probes", copy_lbl)}
          <details open>
            <summary><code>claude.ai/magic-link</code> shows "Couldn't complete sign-in" or VLESS suddenly shows <code>Timeout/Error</code></summary>
            <p>Check (1) <strong>OS UTC clock drift</strong> (blocking UDP/123 NTP causes hardware clock drift; &gt;5s triggers hCaptcha 403 and minutes of drift break VLESS/Reality — run <code>ces align --sync-clock --apply</code>); (2) <strong>Chromium stateless fingerprint caching</strong> — close DevTools (F12) and switch to an isolated Firefox engine via <code>ces browser launch --slot slot-ff --browser firefox</code> (keep built-in VPN OFF); (3) Outlook Safe Links pre-scanning — type the 6-digit email code manually.</p>
          </details>
          <details>
            <summary>Windows Clash TUN (<code>stack: mixed</code>) shows <code>198.18.x.x</code> timeouts or Meta route <code>Dead/Probe</code></summary>
            <p>Windows classifies the <code>Meta</code> Wintun adapter under the <code>Public</code> firewall profile (default inbound Block), which can drop Mihomo's local TUN TCP packets (WFP Event ID 5157) and trigger NUD dead-gateway failover. Run <code>scripts/windows/ipv4-guard.ps1 -Mode sync-interfaces -RunDir "$env:ProgramData\\ClaudeEnvShield" -WaitForTunSeconds 60</code> as Administrator (creates scoped local-only <code>CES-Allow-Mihomo-TUN-Mixed-Inbound</code>, waits for TUN Up, and adds + post-verifies the <code>198.18.0.0/15</code> route via <code>Find-NetRoute</code>; run <code>ces clash-harden --apply</code> to bind <code>dns.listen</code> to <code>127.0.0.1:1053</code>), then toggle Clash TUN Off -&gt; On once.</p>
          </details>
          <details>
            <summary>Why avoid default proxy port <code>7890</code>, unsigned client mods, and missing <code>CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1</code> on relays?</summary>
            <p>Desktop anti-fraud checks (e.g., <code>umber-finch</code>) can flag default loopback proxy ports (<code>7890/7891/1080/10808/10809</code>) and unsigned process/ASAR injection hooks, while Claude Code still sends ~100+ background telemetry/Statsig/Sentry requests to official Anthropic endpoints even when <code>ANTHROPIC_BASE_URL</code> points to a relay unless <code>CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1</code> is set. Run <code>ces clash-harden --randomize-ports --apply</code> and <code>ces privacy apply</code>.</p>
          </details>
          <details>
            <summary>Windows Clash TUN conflicts with CC Cage TCP proxy nodes</summary>
            <p>CC Cage binds its bundled Mihomo directly to the physical NIC. Disable host Clash TUN (keep System Proxy only) when running CC Cage on Windows.</p>
          </details>
        </section>

        <section id="sec-rollback" class="card searchable">
          <h2>6. Backups &amp; One-Click Rollback</h2>
          {_cmd_block("Inspect and restore file backups via manifest.json", cmd_restore_manifest, copy_lbl)}
          {_cmd_block(f"{ctx['platform_label']} Firewall Rollback (Admin/root)", rollback_fw_cmd, copy_lbl)}
          {_cmd_block("Restore local timezone/locale", rollback_tz_cmd, copy_lbl)}
        </section>

        <section id="sec-bounds" class="card searchable">
          <h2>7. Boundaries &amp; Redaction Guarantees</h2>
          <ul>
            <li>This toolkit hardens local residue hygiene and network anti-leak posture; it cannot override server-side account eligibility, billing, or Terms of Service checks.</li>
            <li>Zero raw public IPv4 addresses, subscription URLs, or credentials are written into this file. Use <code>ces manual --portable</code> to mask your local username before sharing.</li>
          </ul>
        </section>
        """
        search_placeholder = "Search chapters, commands, or error codes (e.g. 403 / magic-link / rollback)..."
        theme_btn_lbl = "Dark / Light"
        print_btn_lbl = "Print / PDF"

    nav_html = "".join(f'<a class="nav-link" href="#{sid}">{_esc(label)}</a>' for sid, label in nav_items)

    return f"""<!doctype html>
<html lang="{'zh-CN' if is_zh else 'en'}" data-theme="dark">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>{_esc(title)}</title>
<style>
  :root[data-theme="dark"] {{
    --bg:#0d1117; --card:#161b22; --code:#0b0f14; --border:#30363d;
    --text:#e6edf3; --muted:#8b949e; --accent:#58a6ff; --ok:#3fb950; --warn:#d29922; --bad:#f85149;
  }}
  :root[data-theme="light"] {{
    --bg:#f6f8fa; --card:#ffffff; --code:#f0f3f6; --border:#d0d7de;
    --text:#1f2328; --muted:#57606a; --accent:#0969da; --ok:#1a7f37; --warn:#9a6700; --bad:#cf222e;
  }}
  * {{ box-sizing:border-box; }}
  html {{ scroll-behavior:smooth; }}
  body {{ margin:0; font-family:system-ui,-apple-system,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif; background:var(--bg); color:var(--text); line-height:1.6; }}
  header {{ position:sticky; top:0; z-index:20; display:flex; flex-wrap:wrap; align-items:center; justify-content:space-between; gap:12px; padding:14px 22px; background:var(--card); border-bottom:1px solid var(--border); }}
  header h1 {{ margin:0; font-size:18px; }}
  .sub {{ color:var(--muted); font-size:12px; margin-top:2px; }}
  .hdr-actions {{ display:flex; gap:8px; flex-wrap:wrap; align-items:center; }}
  button {{ background:var(--code); color:var(--text); border:1px solid var(--border); border-radius:6px; padding:6px 12px; cursor:pointer; font-size:12px; }}
  button:hover {{ border-color:var(--accent); color:var(--accent); }}
  .layout {{ max-width:1280px; margin:0 auto; display:grid; grid-template-columns:250px minmax(0,1fr); gap:20px; padding:20px; }}
  aside {{ position:sticky; top:76px; align-self:start; background:var(--card); border:1px solid var(--border); border-radius:10px; padding:14px; }}
  .search-box {{ width:100%; padding:8px 10px; border-radius:6px; border:1px solid var(--border); background:var(--code); color:var(--text); font-size:12px; margin-bottom:10px; }}
  .search-meta {{ font-size:11px; color:var(--muted); margin-bottom:8px; min-height:16px; }}
  .nav-link {{ display:block; padding:7px 10px; margin:2px 0; border-radius:6px; text-decoration:none; color:var(--muted); font-size:13px; }}
  .nav-link:hover, .nav-link.active {{ background:var(--code); color:var(--accent); font-weight:600; }}
  main {{ display:flex; flex-direction:column; gap:18px; }}
  .card {{ background:var(--card); border:1px solid var(--border); border-radius:10px; padding:18px 20px; }}
  .card h2 {{ margin:0 0 12px; font-size:16px; border-bottom:1px solid var(--border); padding-bottom:8px; }}
  .score-hero {{ display:flex; flex-wrap:wrap; align-items:center; gap:18px; margin-bottom:14px; }}
  .score-ring {{ width:88px; height:88px; border-radius:50%; border:5px solid var(--accent); display:flex; flex-direction:column; align-items:center; justify-content:center; flex-shrink:0; }}
  .score-ring span {{ font-size:26px; font-weight:700; line-height:1; }}
  .score-ring small {{ font-size:11px; }}
  .score-ring.ok {{ border-color:var(--ok); color:var(--ok); }}
  .score-ring.warn {{ border-color:var(--warn); color:var(--warn); }}
  .score-ring.bad {{ border-color:var(--bad); color:var(--bad); }}
  .score-meta {{ flex:1; min-width:240px; }}
  .meta-pills {{ display:flex; flex-wrap:wrap; gap:6px; margin-bottom:8px; }}
  .badge {{ display:inline-block; padding:2px 9px; border-radius:999px; font-size:12px; border:1px solid var(--border); color:var(--muted); }}
  .badge.ok {{ color:var(--ok); border-color:var(--ok); }}
  table {{ width:100%; border-collapse:collapse; font-size:13px; margin:10px 0; }}
  th, td {{ text-align:left; padding:8px 10px; border-bottom:1px solid var(--border); vertical-align:top; }}
  th {{ color:var(--muted); font-weight:600; }}
  code {{ background:var(--code); padding:2px 5px; border-radius:4px; font-family:ui-monospace,SFMono-Regular,Consolas,monospace; font-size:12px; word-break:break-all; }}
  .cmd-card {{ margin:10px 0; border:1px solid var(--border); border-radius:8px; overflow:hidden; background:var(--code); }}
  .cmd-head {{ display:flex; justify-content:space-between; align-items:center; gap:8px; padding:7px 12px; border-bottom:1px solid var(--border); font-size:12px; color:var(--muted); background:var(--card); }}
  .cmd-card pre {{ margin:0; padding:12px; overflow-x:auto; }}
  .cmd-card pre code {{ background:none; padding:0; word-break:normal; white-space:pre; }}
  .callout {{ padding:10px 14px; border-radius:8px; border:1px solid var(--warn); background:var(--code); font-size:13px; margin:12px 0; }}
  .hint {{ color:var(--muted); font-size:12px; margin-top:2px; }}
  details {{ border:1px solid var(--border); border-radius:8px; padding:10px 14px; margin:8px 0; background:var(--code); }}
  summary {{ cursor:pointer; font-weight:600; font-size:13px; }}
  .hidden {{ display:none !important; }}
  @media (max-width:860px) {{ .layout {{ grid-template-columns:1fr; }} aside {{ position:static; }} }}
  @media print {{
    header .hdr-actions, aside, .copy-btn {{ display:none !important; }}
    .layout {{ display:block; padding:0; }}
    .card {{ break-inside:avoid; border:1px solid #ccc; }}
    details {{ display:block; }}
  }}
</style>
</head>
<body>
<header>
  <div>
    <h1>{_esc(title)}</h1>
    <div class="sub">{_esc(subtitle)}</div>
  </div>
  <div class="hdr-actions">
    <button type="button" id="btnTheme">{_esc(theme_btn_lbl)}</button>
    <button type="button" id="btnPrint">{_esc(print_btn_lbl)}</button>
  </div>
</header>
<div class="layout">
  <aside>
    <input type="search" id="searchInput" class="search-box" placeholder="{_esc(search_placeholder)}" />
    <div id="searchMeta" class="search-meta"></div>
    <nav id="tocNav">{nav_html}</nav>
  </aside>
  <main>{sections_html}</main>
</div>
<script>
(function() {{
  const COPY_LBL = {json.dumps(copy_lbl, ensure_ascii=False)};
  const COPIED_LBL = {json.dumps(copied_lbl, ensure_ascii=False)};
  const root = document.documentElement;
  try {{
    const saved = localStorage.getItem('ces-manual-theme');
    if (saved === 'light' || saved === 'dark') root.setAttribute('data-theme', saved);
  }} catch (e) {{}}
  document.getElementById('btnTheme').addEventListener('click', () => {{
    const next = root.getAttribute('data-theme') === 'light' ? 'dark' : 'light';
    root.setAttribute('data-theme', next);
    try {{ localStorage.setItem('ces-manual-theme', next); }} catch (e) {{}}
  }});
  document.getElementById('btnPrint').addEventListener('click', () => {{
    document.querySelectorAll('details').forEach((d) => {{ d.open = true; }});
    window.print();
  }});
  function copyText(txt, btn) {{
    const done = () => {{
      btn.textContent = COPIED_LBL;
      setTimeout(() => {{ btn.textContent = COPY_LBL; }}, 1500);
    }};
    if (navigator.clipboard && navigator.clipboard.writeText) {{
      navigator.clipboard.writeText(txt).then(done).catch(() => fallbackCopy(txt, done));
    }} else {{
      fallbackCopy(txt, done);
    }}
  }}
  function fallbackCopy(txt, cb) {{
    const ta = document.createElement('textarea');
    ta.value = txt;
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    try {{ document.execCommand('copy'); }} catch (e) {{}}
    document.body.removeChild(ta);
    cb();
  }}
  document.querySelectorAll('.copy-btn').forEach((btn) => {{
    btn.addEventListener('click', () => copyText(btn.getAttribute('data-copy') || '', btn));
  }});
  const input = document.getElementById('searchInput');
  const meta = document.getElementById('searchMeta');
  const sections = Array.from(document.querySelectorAll('.searchable'));
  input.addEventListener('input', () => {{
    const q = (input.value || '').trim().toLowerCase();
    let shown = 0;
    sections.forEach((sec) => {{
      const match = !q || sec.textContent.toLowerCase().includes(q);
      sec.classList.toggle('hidden', !match);
      if (match) shown += 1;
    }});
    meta.textContent = q ? (shown + ' / ' + sections.length) : '';
  }});
  const links = Array.from(document.querySelectorAll('.nav-link'));
  const obs = new IntersectionObserver((entries) => {{
    entries.forEach((e) => {{
      if (e.isIntersecting) {{
        links.forEach((l) => l.classList.toggle('active', l.getAttribute('href') === '#' + e.target.id));
      }}
    }});
  }}, {{ rootMargin: '-15% 0px -70% 0px' }});
  sections.forEach((s) => obs.observe(s));
}})();
</script>
</body>
</html>
"""


def write_manual_html(
    output_path: Path,
    *,
    lang: str = "zh",
    home: Optional[Path] = None,
    platform_name: Optional[str] = None,
    run_probes: bool = False,
    portable: bool = False,
    isolation_mode: str = "auto",
    target_slot: str = "slot-a",
    run_dir: Optional[Path] = None,
    open_browser: bool = False,
    doctor_override: Optional[Dict[str, Any]] = None,
    cage_override: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Generate and atomically write the standalone offline interactive HTML manual."""
    html_text = generate_manual_html(
        lang=lang,
        home=home,
        platform_name=platform_name,
        run_probes=run_probes,
        portable=portable,
        isolation_mode=isolation_mode,
        target_slot=target_slot,
        run_dir=run_dir,
        doctor_override=doctor_override,
        cage_override=cage_override,
    )
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_text(out, html_text)
    if open_browser:
        webbrowser.open(out.resolve().as_uri())
    return {
        "generated": True,
        "output_path": str(out.resolve()),
        "bytes": len(html_text.encode("utf-8")),
        "lang": lang,
        "portable": portable,
        "isolation_mode": isolation_mode,
    }
