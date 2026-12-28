"""Isolated native browser profile launcher and targeted Claude/Anthropic site-data cleaner.

Launches native signed Chrome/Edge with isolated --user-data-dir profiles and
performs surgical site-storage removal (cleaning only claude.ai / anthropic.com /
claude.com and optional antifraud artifacts without wiping unrelated websites).
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
from typing import Any, Dict, List, Optional, Sequence, Tuple
import urllib.parse

from .backup import BackupTransaction, atomic_write_text
from .cleanup import platform_paths

DEFAULT_TARGET_DOMAINS: Sequence[str] = (
    "claude.ai",
    "anthropic.com",
    "claude.com",
    "claudeusercontent.com",
)

ANTIFRAUD_TARGET_DOMAINS: Sequence[str] = (
    "stripe.com",
    "stripe.network",
    "link.com",
    "challenges.cloudflare.com",
    "hcaptcha.com",
    "recaptcha.net",
    "funcaptcha.com",
    "arkoselabs.com",
    "statsigapi.net",
    "sentry.io",
    "intercom.io",
    "intercomcdn.com",
    "segment.io",
    "accounts.google.com",
    "appleid.apple.com",
)


def resolve_target_domains(
    domains: Sequence[str] = DEFAULT_TARGET_DOMAINS,
    *,
    include_antifraud: bool = False,
) -> Tuple[str, ...]:
    if not include_antifraud:
        return tuple(domains)
    merged: List[str] = list(domains)
    for d in ANTIFRAUD_TARGET_DOMAINS:
        if d not in merged:
            merged.append(d)
    return tuple(merged)


def default_browser_profiles_dir(home: Optional[Path] = None) -> Path:
    return (home or Path.home()) / ".ces-browser-profiles"


def find_browser_executable(browser: str = "chrome", platform_name: Optional[str] = None) -> Optional[Path]:
    """Locate native Chrome, Edge, or Firefox executable across Windows, macOS, and Linux."""
    plat = platform_name or sys.platform
    name = browser.lower().strip()
    candidates: List[Path] = []

    if plat == "win32":
        pf = Path(os.environ.get("ProgramFiles", r"C:\Program Files"))
        pfx86 = Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"))
        local = Path(os.environ.get("LOCALAPPDATA", str(Path.home() / "AppData" / "Local")))
        if name == "chrome":
            candidates = [
                pf / "Google" / "Chrome" / "Application" / "chrome.exe",
                pfx86 / "Google" / "Chrome" / "Application" / "chrome.exe",
                local / "Google" / "Chrome" / "Application" / "chrome.exe",
            ]
        elif name == "edge":
            candidates = [
                pfx86 / "Microsoft" / "Edge" / "Application" / "msedge.exe",
                pf / "Microsoft" / "Edge" / "Application" / "msedge.exe",
            ]
        elif name == "firefox":
            candidates = [
                pf / "Mozilla Firefox" / "firefox.exe",
                pfx86 / "Mozilla Firefox" / "firefox.exe",
                local / "Mozilla Firefox" / "firefox.exe",
            ]
    elif plat == "darwin":
        if name == "chrome":
            candidates = [Path("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")]
        elif name == "edge":
            candidates = [Path("/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge")]
        elif name == "firefox":
            candidates = [Path("/Applications/Firefox.app/Contents/MacOS/firefox")]
    else:
        if name == "chrome":
            cmd_list = ["google-chrome", "chromium", "chromium-browser"]
        elif name == "firefox":
            cmd_list = ["firefox", "firefox-esr"]
        else:
            cmd_list = ["microsoft-edge"]
        for cmd in cmd_list:
            found = shutil.which(cmd)
            if found:
                candidates.append(Path(found))

    for cand in candidates:
        if cand.is_file():
            return cand
    return None


def prepare_isolated_profile(
    slot: str,
    *,
    lang: str = "en-US",
    profiles_root: Optional[Path] = None,
) -> Path:
    """Create and pre-seed an isolated Chromium user-data-dir with aligned language prefs."""
    clean = slot.strip()
    if not clean or any(ch in clean for ch in "/\\:*?\"<>| ") or clean in (".", ".."):
        raise ValueError(f"Invalid browser slot name: {slot!r}")

    root = profiles_root or default_browser_profiles_dir()
    profile_root = root / clean
    default_dir = profile_root / "Default"
    default_dir.mkdir(parents=True, exist_ok=True)

    base_lang = lang.split("-")[0]
    lang_list = f"{lang},{base_lang}" if base_lang and base_lang != lang else lang

    pref_file = default_dir / "Preferences"
    if not pref_file.is_file():
        seed = {
            "intl": {
                "selected_languages": lang_list,
                "accept_languages": lang_list,
            },
            "spellcheck": {"dictionaries": [lang], "dictionary": ""},
            "signin": {"allowed": False},
            "browser": {"signin": {"allowed_on_next_startup": False}},
            "credentials_enable_service": False,
            "autofill": {"profile_enabled": False, "credit_card_enabled": False},
            "webrtc": {
                "ip_handling_policy": "disable_non_proxied_udp",
                "multiple_routes_enabled": False,
                "nonproxied_udp_enabled": False,
            },
            "profile": {
                "default_content_setting_values": {
                    "geolocation": 2,
                }
            },
        }
        atomic_write_text(pref_file, json.dumps(seed, indent=2) + "\n")
    else:
        # Enforce language, anti-leak & block-all geolocation prefs even on pre-existing slots
        try:
            existing = json.loads(pref_file.read_text(encoding="utf-8-sig"))
            if isinstance(existing, dict):
                changed = False
                intl = existing.setdefault("intl", {})
                if isinstance(intl, dict) and (
                    intl.get("accept_languages") != lang_list
                    or intl.get("selected_languages") != lang_list
                ):
                    intl["accept_languages"] = lang_list
                    intl["selected_languages"] = lang_list
                    changed = True
                if existing.get("credentials_enable_service") is not False:
                    existing["credentials_enable_service"] = False
                    changed = True
                wrtc = existing.setdefault("webrtc", {})
                if isinstance(wrtc, dict):
                    if wrtc.get("ip_handling_policy") != "disable_non_proxied_udp":
                        wrtc["ip_handling_policy"] = "disable_non_proxied_udp"
                        changed = True
                    if wrtc.get("multiple_routes_enabled") is not False:
                        wrtc["multiple_routes_enabled"] = False
                        changed = True
                    if wrtc.get("nonproxied_udp_enabled") is not False:
                        wrtc["nonproxied_udp_enabled"] = False
                        changed = True
                prof = existing.setdefault("profile", {})
                if isinstance(prof, dict):
                    dcsv = prof.setdefault("default_content_setting_values", {})
                    if isinstance(dcsv, dict) and dcsv.get("geolocation") != 2:
                        dcsv["geolocation"] = 2
                        changed = True
                    cs = prof.get("content_settings")
                    if isinstance(cs, dict):
                        excs = cs.get("exceptions")
                        if isinstance(excs, dict) and isinstance(excs.get("geolocation"), dict):
                            geo_exc = excs["geolocation"]
                            for origin_key in list(geo_exc.keys()):
                                low_k = str(origin_key).lower()
                                if any(
                                    dom in low_k
                                    for dom in ("claude.ai", "anthropic.com", "claude.com", "stripe.com", "cloudflare.com")
                                ):
                                    geo_exc.pop(origin_key, None)
                                    changed = True
                if changed:
                    atomic_write_text(pref_file, json.dumps(existing, indent=2) + "\n")
        except Exception:
            pass

    # Always merge Local State so app_locale & dns_over_https.mode="off" stay enforced on every launch!
    local_state = profile_root / "Local State"
    ls_data: Dict[str, Any] = {}
    if local_state.is_file():
        try:
            parsed_ls = json.loads(local_state.read_text(encoding="utf-8-sig"))
            if isinstance(parsed_ls, dict):
                ls_data = parsed_ls
        except Exception:
            ls_data = {}
    ls_intl = ls_data.setdefault("intl", {})
    if isinstance(ls_intl, dict):
        ls_intl["app_locale"] = lang
    ls_data["dns_over_https"] = {"mode": "off", "templates": ""}
    ls_data["async_dns"] = {"enabled": False}
    atomic_write_text(local_state, json.dumps(ls_data, indent=2) + "\n")

    return profile_root


def prepare_isolated_firefox_profile(
    slot: str,
    *,
    lang: str = "en-US",
    proxy_url: Optional[str] = None,
    force_webrtc_proxy_policy: bool = False,
    profiles_root: Optional[Path] = None,
) -> Path:
    """Create and harden an isolated Firefox profile directory with anti-leak user.js.

    Provides a clean Gecko/SpiderMonkey/NSS engine alternative whenever Chromium hits
    stateless Sift/hCaptcha fingerprint caching. Enforces target language, blocks HTML5
    geolocation, disables built-in DoH (network.trr.mode=5) & QUIC/HTTP3, and pins explicit
    HTTP/SOCKS5 proxy settings when requested.
    """
    clean = slot.strip()
    if not clean or any(ch in clean for ch in "/\\:*?\"<>| ") or clean in (".", ".."):
        raise ValueError(f"Invalid browser slot name: {slot!r}")

    root = profiles_root or default_browser_profiles_dir()
    profile_root = root / clean
    profile_root.mkdir(parents=True, exist_ok=True)

    base_lang = lang.split("-")[0]
    lang_list = f"{lang}, {base_lang}" if base_lang and base_lang != lang else lang
    lines = [
        "// Managed by claude-env-shield isolated Firefox slot",
        f'user_pref("intl.accept_languages", {json.dumps(lang_list)});',
        f'user_pref("intl.locale.requested", {json.dumps(lang)});',
        'user_pref("geo.enabled", false);',
        'user_pref("network.trr.mode", 5);',
        'user_pref("network.http.http3.enable", false);',
        f'user_pref("media.peerconnection.ice.proxy_only", {"true" if force_webrtc_proxy_policy else "false"});',
        'user_pref("browser.shell.checkDefaultBrowser", false);',
        'user_pref("datareporting.healthreport.uploadEnabled", false);',
        'user_pref("toolkit.telemetry.enabled", false);',
    ]

    cleaned_proxy = (proxy_url or "").strip()
    if cleaned_proxy and not cleaned_proxy.lower().startswith("direct"):
        parse_src = cleaned_proxy if "://" in cleaned_proxy else f"http://{cleaned_proxy}"
        parsed = urllib.parse.urlparse(parse_src)
        if parsed.username or parsed.password:
            raise ValueError("Firefox isolated profile does not embed proxy credentials; use a local auth-free forwarder.")
        phost = parsed.hostname or "127.0.0.1"
        pport = int(parsed.port or (1080 if parsed.scheme.startswith("socks") else 7898))
        lines.append('user_pref("network.proxy.type", 1);')
        lines.append('user_pref("network.proxy.no_proxies_on", "localhost, 127.0.0.1");')
        if parsed.scheme.lower().startswith("socks"):
            lines.append(f'user_pref("network.proxy.socks", {json.dumps(phost)});')
            lines.append(f'user_pref("network.proxy.socks_port", {pport});')
            lines.append('user_pref("network.proxy.socks_version", 5);')
            lines.append('user_pref("network.proxy.socks_remote_dns", true);')
        else:
            lines.append(f'user_pref("network.proxy.http", {json.dumps(phost)});')
            lines.append(f'user_pref("network.proxy.http_port", {pport});')
            lines.append(f'user_pref("network.proxy.ssl", {json.dumps(phost)});')
            lines.append(f'user_pref("network.proxy.ssl_port", {pport});')
            lines.append('user_pref("network.proxy.share_proxy_settings", true);')
    else:
        lines.append('user_pref("network.proxy.type", 0);')

    atomic_write_text(profile_root / "user.js", "\n".join(lines) + "\n")
    return profile_root


def build_isolated_firefox_launch_command(
    *,
    executable: Path,
    profile_dir: Path,
    url: Optional[str] = "https://claude.ai",
) -> List[str]:
    """Build native isolated Firefox launch command (-no-remote -profile <dir>)."""
    args = [str(executable), "-no-remote", "-profile", str(profile_dir)]
    if url:
        args.append(url)
    return args


def _is_profile_dir_in_use(profile_dir: Path) -> bool:
    """Detect whether an existing Chromium process is already using profile_dir (safely cleaning stale same-host locks)."""
    if sys.platform != "win32":
        lock_file = profile_dir / "SingletonLock"
        if lock_file.is_symlink():
            try:
                target = os.readlink(lock_file)
                if "-" in target:
                    lock_host, pid_s = target.rsplit("-", 1)
                    if pid_s.isdigit():
                        same_host = lock_host == socket.gethostname()
                        if same_host:
                            try:
                                os.kill(int(pid_s), 0)
                                return True
                            except ProcessLookupError:
                                # Stale SingletonLock left by dead process on THIS host -> clean up safely!
                                for stale in ("SingletonLock", "SingletonSocket", "SingletonCookie"):
                                    sp = profile_dir / stale
                                    if sp.exists() or sp.is_symlink():
                                        try:
                                            sp.unlink()
                                        except OSError:
                                            pass
                                return False
                            except PermissionError:
                                return True
                        return True
            except OSError:
                pass
        for lock_name in ("SingletonLock", "SingletonSocket"):
            if (profile_dir / lock_name).exists() or (profile_dir / lock_name).is_symlink():
                return True
        return False
    try:
        needle = str(profile_dir.resolve()).lower()
        proc = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "Get-CimInstance Win32_Process -Filter \"Name='chrome.exe' OR Name='msedge.exe' OR Name='firefox.exe'\" "
                "-ErrorAction SilentlyContinue | Select-Object -ExpandProperty CommandLine",
            ],
            capture_output=True,
            text=True,
            timeout=8,
        )
        for line in proc.stdout.splitlines():
            if needle in line.lower():
                return True
    except Exception:
        pass
    return False


def build_isolated_launch_command(
    *,
    executable: Path,
    profile_dir: Path,
    proxy_url: Optional[str] = "http://127.0.0.1:7898",
    lang: str = "en-US",
    url: Optional[str] = "https://claude.ai",
    disable_quic: bool = True,
    disable_doh: bool = True,
    force_webrtc_proxy_policy: bool = False,
    host_resolver_rules: Optional[str] = None,
    platform_name: Optional[str] = None,
) -> List[str]:
    """Construct hardened Chromium launch arguments for an isolated profile (v1.0.0).

    Uses real Chromium switch `--disable-features=DnsOverHttps` (paired with Local State
    `dns_over_https.mode="off"`), explicit `--accept-lang`, macOS `-AppleLanguages`, and
    optional `--host-resolver-rules` to eliminate local DNS leaks.
    """
    plat = platform_name or sys.platform
    base_lang = lang.split("-")[0]
    lang_list = f"{lang},{base_lang}" if base_lang and base_lang != lang else lang
    args = [
        str(executable),
        f"--user-data-dir={profile_dir}",
        f"--lang={lang}",
        f"--accept-lang={lang_list}",
        "--no-first-run",
        "--no-default-browser-check",
    ]
    if plat == "darwin":
        args.extend(["-AppleLanguages", f'("{lang}")'])
    if proxy_url:
        args.append(f"--proxy-server={proxy_url}")
    if disable_quic:
        args.append("--disable-quic")
    if disable_doh:
        args.append("--disable-features=DnsOverHttps")
    if force_webrtc_proxy_policy:
        args.append("--force-webrtc-ip-handling-policy=disable_non_proxied_udp")
    if host_resolver_rules:
        args.append(f"--host-resolver-rules={host_resolver_rules}")
    if url:
        args.append(url)
    return args


def _normalize_proxy_url_for_chromium(proxy_url: Optional[str]) -> Optional[str]:
    """Normalize proxy URL for Chromium `--proxy-server` (maps socks5h->socks5, blocks embedded credentials)."""
    if not proxy_url:
        return None
    cleaned = proxy_url.strip()
    if not cleaned or cleaned.lower().startswith("direct"):
        return None
    parse_src = cleaned if "://" in cleaned else f"http://{cleaned}"
    parsed = urllib.parse.urlparse(parse_src)
    if parsed.username or parsed.password:
        raise ValueError(
            "Chromium --proxy-server does not support embedded user:pass@ credentials (and leaks them in process argv). "
            "Route through a local auth-free forwarder (e.g. Clash/Mihomo listener on 127.0.0.1:7898)."
        )
    if cleaned.lower().startswith("socks5h://"):
        return "socks5://" + cleaned[len("socks5h://") :]
    return cleaned


def _build_default_host_resolver_rules(proxy_url: Optional[str]) -> Optional[str]:
    """Build Chromium --host-resolver-rules excluding loopback + the configured proxy host itself."""
    if not proxy_url or proxy_url.lower().startswith("direct"):
        return None
    excludes = ["127.0.0.1", "localhost"]
    try:
        parse_src = proxy_url if "://" in proxy_url else f"http://{proxy_url}"
        phost = urllib.parse.urlparse(parse_src).hostname
        if phost and phost not in excludes:
            excludes.append(phost)
    except Exception:
        pass
    return "MAP * ~NOTFOUND , EXCLUDE " + ",".join(excludes)


def launch_isolated_browser(
    slot: str,
    *,
    browser: str = "chrome",
    proxy_url: Optional[str] = "http://127.0.0.1:7898",
    lang: Optional[str] = None,
    tz: Optional[str] = None,
    url: Optional[str] = "https://claude.ai",
    profiles_root: Optional[Path] = None,
    home: Optional[Path] = None,
    allow_banned_slot: bool = False,
    allow_tz_mismatch: bool = False,
    verify_egress: bool = True,
    force_webrtc_proxy_policy: bool = False,
    host_resolver_rules: Optional[str] = None,
    dry_run: bool = False,
    platform_name: Optional[str] = None,
) -> Dict[str, Any]:
    """Verify ban-ledger (slot + live egress IP + active-slot collision), OS TZ & lock, then launch native browser."""
    from .align import recommended_lang_for_country
    from .ban_ledger import check_ban_ledger_collisions

    plat = platform_name or sys.platform
    h_eff = home or Path.home()
    clean_slot = slot.strip()
    if not clean_slot or any(ch in clean_slot for ch in "/\\:*?\"<>| ") or clean_slot in (".", ".."):
        raise ValueError(f"Invalid browser slot name: {slot!r}")

    eff_lang = (lang or "").strip() or None
    eff_tz = (tz or "").strip() or None
    egress_hash: Optional[str] = None
    egress_s24: Optional[str] = None
    warnings: List[str] = []

    if not allow_banned_slot:
        chk = check_ban_ledger_collisions(browser_slot=clean_slot, home=h_eff)
        if not chk["ok"]:
            kinds = ", ".join(c["kind"] for c in chk["collisions"])
            raise RuntimeError(
                f"Refusing to launch browser slot '{clean_slot}' because ban-ledger.json reported collision(s): {kinds}. "
                "Delete any banned slot (`ces browser delete-slot`) and use a brand-new slot & clean IP."
            )

    chromium_proxy_url = _normalize_proxy_url_for_chromium(proxy_url)

    # Live pre-launch egress verification & region-aligned lang/tz auto-derivation (skipped in dry-run)
    if not dry_run and verify_egress:
        from .probes import probe_egress_metadata, probe_http_proxy_egress

        probe_target = proxy_url if proxy_url else "direct"
        _, hp = probe_http_proxy_egress(probe_target, timeout=6.0)
        if hp.get("ok"):
            egress_hash = hp.get("egress_hash")
            egress_s24 = hp.get("egress_subnet24_hash")
            if not allow_banned_slot:
                live_chk = check_ban_ledger_collisions(
                    egress_hash=egress_hash,
                    egress_subnet24_hash=egress_s24,
                    browser_slot=clean_slot,
                    home=h_eff,
                )
                if not live_chk["ok"]:
                    kinds = ", ".join(c["kind"] for c in live_chk["collisions"])
                    raise RuntimeError(
                        f"Refusing to launch browser slot '{clean_slot}': live exit IP failed ban-ledger check ({kinds}). "
                        "Rotate to a brand-new static residential IP before launching."
                    )
                for w in live_chk.get("warnings") or []:
                    warnings.append(w["detail"])
        else:
            raise RuntimeError(
                f"Refusing to launch browser slot '{clean_slot}': pre-launch egress probe failed ({hp.get('status')}). "
                "Verify proxy/VPN connectivity first, or pass --skip-egress-check to override."
            )

        if not eff_lang or not eff_tz:
            meta = probe_egress_metadata(probe_target, timeout=6.0)
            if meta.get("ok"):
                if not eff_lang and meta.get("country_code"):
                    eff_lang = recommended_lang_for_country(meta.get("country_code"))
                if not eff_tz and meta.get("iana_timezone"):
                    eff_tz = str(meta["iana_timezone"])

    eff_lang = eff_lang or "en-US"

    exe = find_browser_executable(browser, platform_name=plat)
    if exe is None:
        raise FileNotFoundError(f"Browser executable not found for '{browser}'.")

    # Check concurrent profile lock BEFORE mutating Preferences / Local State!
    target_pdir = (profiles_root or default_browser_profiles_dir(home)) / clean_slot
    if not dry_run and target_pdir.exists() and _is_profile_dir_in_use(target_pdir):
        raise RuntimeError(
            f"Browser slot '{clean_slot}' is already running ({target_pdir}). Close that isolated browser window first "
            "so Chromium does not silently ignore --proxy-server and security flags."
        )

    # Check OS timezone coherence BEFORE launching on Windows/macOS (where Chromium ignores TZ env)
    if eff_tz and plat in ("win32", "darwin"):
        warnings.append(
            f"Native Chrome/Edge on {plat} ignores the TZ environment variable; "
            f"align OS timezone via `ces align --tz {eff_tz} --apply` (or use a locale-aligned Linux/VM)."
        )
        if not dry_run and not allow_tz_mismatch:
            from .env_check import _tz_matches, inspect_os_locale_and_timezone

            os_tz_info = inspect_os_locale_and_timezone(platform_name=plat)
            win_tz = str((os_tz_info.get("windows") or {}).get("timezone") or "")
            mac_tz = str(os_tz_info.get("macos_timezone") or os_tz_info.get("unix_iana_timezone") or "")
            cur_os_tz = win_tz or mac_tz
            if cur_os_tz and not _tz_matches(cur_os_tz, eff_tz):
                raise RuntimeError(
                    f"Refusing to launch browser on {plat}: OS timezone ({cur_os_tz}) does not match target '{eff_tz}', "
                    f"and native Chrome ignores TZ env! Align OS timezone first (`ces align --tz {eff_tz} --apply`) "
                    "or pass --allow-tz-mismatch to override."
                )

    is_firefox = browser.lower().strip() == "firefox"
    if is_firefox:
        warnings.append(
            "Firefox isolated slot uses clean Gecko/SpiderMonkey/NSS fingerprints. Keep any Firefox built-in VPN icon OFF so traffic stays on your pinned residential exit."
        )
        pdir = prepare_isolated_firefox_profile(
            clean_slot,
            lang=eff_lang,
            proxy_url=proxy_url,
            force_webrtc_proxy_policy=force_webrtc_proxy_policy,
            profiles_root=profiles_root or default_browser_profiles_dir(home),
        )
        cmd = build_isolated_firefox_launch_command(
            executable=exe,
            profile_dir=pdir,
            url=url,
        )
    else:
        pdir = prepare_isolated_profile(clean_slot, lang=eff_lang, profiles_root=profiles_root or default_browser_profiles_dir(home))
        eff_resolver_rules = host_resolver_rules if host_resolver_rules is not None else _build_default_host_resolver_rules(chromium_proxy_url)
        cmd = build_isolated_launch_command(
            executable=exe,
            profile_dir=pdir,
            proxy_url=chromium_proxy_url,
            lang=eff_lang,
            url=url,
            force_webrtc_proxy_policy=force_webrtc_proxy_policy,
            host_resolver_rules=eff_resolver_rules,
            platform_name=plat,
        )
    launch_env = dict(os.environ)
    if eff_tz:
        launch_env["TZ"] = eff_tz
    if eff_lang:
        norm_lang = eff_lang.replace("-", "_")
        if "_" not in norm_lang and norm_lang.lower() == "en":
            norm_lang = "en_US"
        launch_env["LANG"] = f"{norm_lang}.UTF-8"
        if plat.startswith("linux"):
            launch_env["LC_ALL"] = f"{norm_lang}.UTF-8"
            launch_env["LANGUAGE"] = norm_lang
    if dry_run:
        return {
            "launched": False,
            "dry_run": True,
            "profile_dir": str(pdir),
            "lang": eff_lang,
            "tz": eff_tz,
            "tz_env_effective": plat.startswith("linux"),
            "warnings": warnings,
            "command": cmd,
        }
    proc = subprocess.Popen(
        cmd,
        env=launch_env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    return {
        "launched": True,
        "pid": proc.pid,
        "browser": browser,
        "profile_dir": str(pdir),
        "lang": eff_lang,
        "tz": eff_tz,
        "egress_hash": egress_hash,
        "tz_env_effective": plat.startswith("linux"),
        "warnings": warnings,
        "command": cmd,
    }


def delete_browser_slot(
    slot: str,
    *,
    backup_root: Path,
    profiles_root: Optional[Path] = None,
    home: Optional[Path] = None,
    use_os_trash: bool = True,
) -> Dict[str, Any]:
    """Safely recycle an entire isolated browser slot directory (~/.ces-browser-profiles/<slot>)."""
    clean = slot.strip()
    if not clean or any(ch in clean for ch in "/\\:*?\"<>| ") or clean in (".", ".."):
        raise ValueError(f"Invalid browser slot name: {slot!r}")
    root = profiles_root or default_browser_profiles_dir(home)
    target = root / clean
    if not target.is_dir():
        raise FileNotFoundError(f"Isolated browser slot not found: {clean}")
    tx = BackupTransaction(backup_root, label=f"ces-browser-slot-del-{clean}")
    entry = tx.quarantine_move(target, scope="browser", use_os_trash=use_os_trash)
    # Remove any active egress binding for the deleted slot so reusing a clean IP with a new slot never deadlocks
    try:
        from .ban_ledger import load_ban_ledger, save_ban_ledger

        h_eff = home or Path.home()
        ledger = load_ban_ledger(home=h_eff)
        bindings = ledger.get("active_slot_egress_bindings")
        if isinstance(bindings, dict) and clean in bindings:
            bindings.pop(clean, None)
            save_ban_ledger(ledger, home=h_eff)
    except Exception:
        pass
    return {"deleted_slot": clean, "operation": entry["operation"], "backup_dir": str(tx.run_dir)}


def _matches_domain(name: str, domains: Sequence[str]) -> bool:
    low = name.lower()
    return any(d.lower() in low for d in domains)


def all_chromium_user_data_roots(
    home: Optional[Path] = None, platform_name: Optional[str] = None
) -> List[Tuple[str, Path]]:
    """Return (browser_name, user_data_root) across Chrome, Edge, Brave, Vivaldi, Opera, Arc & CES isolated slots."""
    explicit_home = home is not None
    h = home or Path.home()
    plat = platform_name or sys.platform
    roots: List[Tuple[str, Path]] = []

    if plat == "win32":
        local = (
            h / "AppData" / "Local"
            if explicit_home
            else Path(os.environ.get("LOCALAPPDATA", str(h / "AppData" / "Local")))
        )
        roam = (
            h / "AppData" / "Roaming"
            if explicit_home
            else Path(os.environ.get("APPDATA", str(h / "AppData" / "Roaming")))
        )
        arc_pkgs = (
            sorted((local / "Packages").glob("TheBrowserCompany.Arc_*"))
            if (local / "Packages").is_dir()
            else []
        )
        roots.extend(
            [
                ("chrome", local / "Google" / "Chrome" / "User Data"),
                ("chrome-beta", local / "Google" / "Chrome Beta" / "User Data"),
                ("chrome-canary", local / "Google" / "Chrome SxS" / "User Data"),
                ("chromium", local / "Chromium" / "User Data"),
                ("edge", local / "Microsoft" / "Edge" / "User Data"),
                ("edge-beta", local / "Microsoft" / "Edge Beta" / "User Data"),
                ("edge-canary", local / "Microsoft" / "Edge SxS" / "User Data"),
                ("brave", local / "BraveSoftware" / "Brave-Browser" / "User Data"),
                ("vivaldi", local / "Vivaldi" / "User Data"),
                ("opera", roam / "Opera Software" / "Opera Stable"),
                ("opera-gx", roam / "Opera Software" / "Opera GX Stable"),
                *[("arc", p / "LocalCache" / "Local" / "Arc" / "User Data") for p in arc_pkgs],
                # Electron desktop apps with embedded Chromium webviews (strictly surgical Claude-only scrub!)
                ("electron:codex", roam / "Codex"),
                ("electron:chatgpt", roam / "ChatGPT"),
                ("electron:cursor", roam / "Cursor"),
                ("electron:windsurf", roam / "Windsurf"),
                ("electron:antigravity", roam / "Antigravity"),
            ]
        )
    elif plat == "darwin":
        app_sup = h / "Library" / "Application Support"
        roots.extend(
            [
                ("chrome", app_sup / "Google" / "Chrome"),
                ("chrome-beta", app_sup / "Google" / "Chrome Beta"),
                ("chrome-canary", app_sup / "Google" / "Chrome Canary"),
                ("chromium", app_sup / "Chromium"),
                ("edge", app_sup / "Microsoft Edge"),
                ("edge-beta", app_sup / "Microsoft Edge Beta"),
                ("brave", app_sup / "BraveSoftware" / "Brave-Browser"),
                ("arc", app_sup / "Arc" / "User Data"),
                ("vivaldi", app_sup / "Vivaldi"),
                ("opera", app_sup / "com.operasoftware.Opera"),
                # Electron desktop apps with embedded Chromium webviews (strictly surgical Claude-only scrub!)
                ("electron:codex", app_sup / "Codex"),
                ("electron:chatgpt", app_sup / "ChatGPT"),
                ("electron:cursor", app_sup / "Cursor"),
                ("electron:windsurf", app_sup / "Windsurf"),
                ("electron:antigravity", app_sup / "Antigravity"),
            ]
        )
    else:
        xdg = h / ".config" if explicit_home else Path(os.environ.get("XDG_CONFIG_HOME", str(h / ".config")))
        roots.extend(
            [
                ("chrome", xdg / "google-chrome"),
                ("chromium", xdg / "chromium"),
                ("chromium-snap", h / "snap" / "chromium" / "common" / "chromium"),
                ("chrome-flatpak", h / ".var" / "app" / "com.google.Chrome" / "config" / "google-chrome"),
                ("brave-flatpak", h / ".var" / "app" / "com.brave.Browser" / "config" / "BraveSoftware" / "Brave-Browser"),
                ("edge", xdg / "microsoft-edge"),
                ("brave", xdg / "BraveSoftware" / "Brave-Browser"),
                ("vivaldi", xdg / "vivaldi"),
                ("opera", xdg / "opera"),
                ("electron:codex", xdg / "Codex"),
                ("electron:chatgpt", xdg / "ChatGPT"),
                ("electron:cursor", xdg / "Cursor"),
                ("electron:windsurf", xdg / "Windsurf"),
                ("electron:antigravity", xdg / "Antigravity"),
            ]
        )

    # Also include CES's own isolated browser slots (~/.ces-browser-profiles/<slot>)
    iso_root = default_browser_profiles_dir(h)
    if iso_root.is_dir():
        for slot_dir in sorted(iso_root.iterdir()):
            if slot_dir.is_dir():
                roots.append((f"ces-slot:{slot_dir.name}", slot_dir))

    return roots


def _iter_chromium_profiles(root: Path) -> List[Path]:
    if not root.is_dir():
        return []
    out: List[Path] = []
    for prof in sorted(root.iterdir()):
        if prof.is_dir() and (
            prof.name in ("Default", "Guest Profile") or prof.name.startswith("Profile ")
        ):
            out.append(prof)
    # Opera Stable / Opera GX & Electron apps (Codex, Cursor, Antigravity, ChatGPT) store
    # Cookies, IndexedDB, Local Storage directly under the user-data root and/or Partitions/*
    if not out and any(
        (root / marker).exists()
        for marker in ("Preferences", "History", "Cookies", Path("Network") / "Cookies", "Local Storage", "IndexedDB")
    ):
        out.append(root)
    part_dir = root / "Partitions"
    if part_dir.is_dir():
        try:
            for psub in sorted(part_dir.iterdir()):
                if psub.is_dir() and any(
                    (psub / marker).exists()
                    for marker in ("Cookies", Path("Network") / "Cookies", "Local Storage", "IndexedDB", "WebStorage")
                ):
                    out.append(psub)
        except OSError:
            pass
    return out


def _find_matching_webstorage_buckets(prof: Path, domains: Sequence[str]) -> Tuple[List[Tuple[Path, str]], bool]:
    """Query Chromium 115+ WebStorage/QuotaManager SQLite (host + storage_key) for target domain buckets.

    Returns ([(matched_bucket_dir, matched_host_or_key), ...], locked_flag).
    """
    ws_dir = prof / "WebStorage"
    qm = ws_dir / "QuotaManager"
    if not qm.is_file():
        return [], False
    matched: List[Tuple[Path, str]] = []
    locked = False
    with tempfile.TemporaryDirectory(prefix="ces-qm-") as td:
        tmp = Path(td)
        try:
            snap = tmp / "QuotaManager"
            shutil.copy2(qm, snap)
            for sfx in ("-wal", "-shm", "-journal"):
                sc = qm.with_name(qm.name + sfx)
                if sc.is_file():
                    shutil.copy2(sc, tmp / sc.name)
            conn = sqlite3.connect(str(snap))
            try:
                cols = {str(r[1]).lower() for r in conn.execute("PRAGMA table_info(buckets)").fetchall()}
                if "storage_key" in cols:
                    rows = conn.execute("SELECT id, host, storage_key FROM buckets").fetchall()
                    for bid, host, skey in rows:
                        host_s = str(host or "")
                        skey_s = str(skey or "")
                        if (host_s and _matches_domain(host_s, domains)) or (
                            skey_s and _matches_domain(skey_s, domains)
                        ):
                            bpath = ws_dir / str(bid)
                            if bpath.is_dir():
                                matched.append((bpath, host_s or skey_s))
                elif "host" in cols:
                    rows = conn.execute("SELECT id, host FROM buckets").fetchall()
                    for bid, host in rows:
                        host_s = str(host or "")
                        if host_s and _matches_domain(host_s, domains):
                            bpath = ws_dir / str(bid)
                            if bpath.is_dir():
                                matched.append((bpath, host_s))
            finally:
                conn.close()
        except (OSError, sqlite3.Error):
            locked = True
    return matched, locked


def audit_claude_browser_site_data(
    *,
    domains: Sequence[str] = DEFAULT_TARGET_DOMAINS,
    include_antifraud_domains: bool = False,
    home: Optional[Path] = None,
    platform_name: Optional[str] = None,
) -> Dict[str, Any]:
    """Scan Chromium (Chrome/Edge/Brave/Vivaldi/Opera/Arc/CES slots) & Firefox for site-scoped storage & WebStorage buckets."""
    target_domains = resolve_target_domains(domains, include_antifraud=include_antifraud_domains)
    paths = platform_paths(home=home, platform_name=platform_name)
    hits: List[Dict[str, Any]] = []
    locked_quotamanager_count = 0

    for bname, root in all_chromium_user_data_roots(home=home, platform_name=platform_name):
        for prof in _iter_chromium_profiles(root):
            for rel_dir in ("IndexedDB", "databases", "File System"):
                base = prof / rel_dir
                if not base.is_dir():
                    continue
                for child in sorted(base.iterdir()):
                    if _matches_domain(child.name, target_domains):
                        hits.append(
                            {
                                "browser": bname,
                                "profile": prof.name,
                                "kind": rel_dir,
                                "path": str(child),
                            }
                        )
            buckets, qm_locked = _find_matching_webstorage_buckets(prof, target_domains)
            if qm_locked:
                locked_quotamanager_count += 1
            for bpath, matched_host in buckets:
                hits.append(
                    {
                        "browser": bname,
                        "profile": prof.name,
                        "kind": "WebStorage/bucket",
                        "matched_host": matched_host,
                        "path": str(bpath),
                    }
                )

    # Firefox storage/default/https+++claude.ai (plus deduplicated Snap/Flatpak Firefox on Linux)
    ff_roots = list(paths["firefox_roots"])
    if (platform_name or sys.platform).startswith("linux"):
        h_eff = home or Path.home()
        for extra_ff in (
            h_eff / "snap" / "firefox" / "common" / ".mozilla" / "firefox",
            h_eff / ".var" / "app" / "org.mozilla.firefox" / ".mozilla" / "firefox",
        ):
            if extra_ff not in ff_roots:
                ff_roots.append(extra_ff)
    for root in ff_roots:
        if not root.is_dir():
            continue
        for prof in sorted(root.iterdir()):
            storage_default = prof / "storage" / "default"
            if not storage_default.is_dir():
                continue
            for child in sorted(storage_default.iterdir()):
                if _matches_domain(child.name, target_domains):
                    hits.append(
                        {
                            "browser": "firefox",
                            "profile": prof.name,
                            "kind": "storage/default",
                            "path": str(child),
                        }
                    )

    # macOS Safari WebsiteData (plaintext & modern Safari 17/18 hashed origin files) + LocalStorage with TCC guard!
    tcc_denied_paths: List[str] = []
    if (platform_name or sys.platform) == "darwin":
        h_eff = home or Path.home()
        safari_wd = h_eff / "Library" / "Containers" / "com.apple.Safari" / "Data" / "Library" / "WebKit" / "WebsiteData"
        try:
            if safari_wd.is_dir():
                seen_saf = set()
                for child in sorted(safari_wd.rglob("*")):
                    if child.is_dir() and _matches_domain(child.name, target_domains):
                        key = str(child)
                        if key not in seen_saf:
                            seen_saf.add(key)
                            hits.append(
                                {
                                    "browser": "safari",
                                    "profile": "Default",
                                    "kind": "WebKit/WebsiteData",
                                    "path": key,
                                }
                            )
                    elif child.is_file() and child.name == "origin":
                        try:
                            raw_orig = child.read_bytes()[:4096].decode("utf-8", errors="ignore")
                            if _matches_domain(raw_orig, target_domains):
                                parent_key = str(child.parent)
                                if parent_key not in seen_saf:
                                    seen_saf.add(parent_key)
                                    hits.append(
                                        {
                                            "browser": "safari",
                                            "profile": "Default",
                                            "kind": "WebKit/WebsiteData/hashed-origin",
                                            "path": parent_key,
                                        }
                                    )
                        except OSError:
                            pass
        except PermissionError:
            tcc_denied_paths.append(str(safari_wd))

        for safari_ls in (
            h_eff / "Library" / "Containers" / "com.apple.Safari" / "Data" / "Library" / "Safari" / "LocalStorage",
            h_eff / "Library" / "Safari" / "LocalStorage",
        ):
            try:
                if safari_ls.is_dir():
                    for child in sorted(safari_ls.iterdir()):
                        if _matches_domain(child.name, target_domains):
                            hits.append(
                                {
                                    "browser": "safari",
                                    "profile": "Default",
                                    "kind": "Safari/LocalStorage",
                                    "path": str(child),
                                }
                            )
            except PermissionError:
                tcc_denied_paths.append(str(safari_ls))

    return {
        "domains": list(target_domains),
        "hit_count": len(hits),
        "locked_quotamanager_count": locked_quotamanager_count,
        "tcc_denied_paths": tcc_denied_paths,
        "hits": hits,
        "note": (
            "Covers IndexedDB, databases, File System, Chromium 115+ WebStorage QuotaManager buckets (host+storage_key), "
            "and Firefox storage/default across Chrome, Edge, Brave, Vivaldi, Opera, Arc, Firefox & CES slots. "
            "For Chromium/Firefox shared caches (Local Storage, Service Worker, Trust Tokens, HSTS, Sessions, Extension storage), "
            "use an isolated profile slot (`ces browser launch` / `delete-slot`) or pass --purge-deep-browser-caches."
        ),
    }


def clean_claude_browser_site_data(
    *,
    backup_root: Path,
    domains: Sequence[str] = DEFAULT_TARGET_DOMAINS,
    include_antifraud_domains: bool = False,
    purge_deep_shared_caches: bool = False,
    home: Optional[Path] = None,
    platform_name: Optional[str] = None,
    use_os_trash: bool = True,
    allow_running_browsers: Optional[bool] = None,
) -> Dict[str, Any]:
    """Backup and recycle Claude/Anthropic (and optional antifraud) browser storage folders."""
    from .browser_sqlite import detect_running_browsers

    audit = audit_claude_browser_site_data(
        domains=domains,
        include_antifraud_domains=include_antifraud_domains,
        home=home,
        platform_name=platform_name,
    )
    effective_allow = (home is not None) if allow_running_browsers is None else allow_running_browsers
    if not effective_allow and (
        audit["hits"] or purge_deep_shared_caches or audit.get("locked_quotamanager_count", 0) > 0
    ):
        running = detect_running_browsers()
        active = [b for b, procs in sorted(running.items()) if procs]
        if active:
            raise RuntimeError(
                "Refusing to clean browser storage/deep caches while browser(s) are running: "
                + ", ".join(active)
                + ". Close all browsers completely (including background tray processes) and retry."
            )
        if audit.get("locked_quotamanager_count", 0) > 0:
            raise RuntimeError(
                "Chromium WebStorage/QuotaManager database is locked; close all browsers completely and retry."
            )

    if not audit["hits"] and not purge_deep_shared_caches:
        return {**audit, "cleaned_count": 0, "failed_paths": [], "backup_dir": None}

    tx = BackupTransaction(backup_root, label="ces-browser-sites")
    cleaned: List[Dict[str, Any]] = []
    failed_paths: List[Dict[str, Any]] = []
    for item in audit["hits"]:
        p = Path(item["path"])
        if not p.exists():
            continue
        entry = tx.quarantine_move(p, scope="browser", use_os_trash=use_os_trash)
        cleaned.append({"path": str(p), "operation": entry["operation"]})

    # Optional deep purge of shared Chromium & Firefox caches (WITH real OS cache roots + SQLite -wal/-shm/-journal sidecars!)
    def _quarantine_with_sidecars(dp: Path) -> None:
        targets = [dp]
        if dp.is_file():
            for sfx in ("-wal", "-shm", "-journal"):
                sc = dp.with_name(dp.name + sfx)
                if sc.exists():
                    targets.append(sc)
        for t in targets:
            try:
                entry = tx.quarantine_move(t, scope="browser-deep-cache", use_os_trash=use_os_trash)
                cleaned.append({"path": str(t), "operation": entry["operation"]})
            except OSError as exc:
                failed_paths.append({"path": str(t), "error": str(exc)})

    if purge_deep_shared_caches:
        deep_rel_paths = (
            Path("Local Storage") / "leveldb",
            Path("Session Storage"),
            Path("Service Worker"),
            Path("SharedStorage"),
            Path("Shared Dictionary"),
            Path("Network") / "TransportSecurity",
            Path("Network") / "Network Persistent State",
            Path("Network") / "Trust Tokens",
            Path("Network") / "Reporting and NEL",
            Path("WebStorage") / "QuotaManager",
            Path("QuotaManager"),
            Path("DIPS"),
            Path("Visited Links"),
            Path("Cache") / "Cache_Data",
            Path("Code Cache"),
            Path("GPUCache"),
            Path("DawnCache"),
            Path("DawnGraphiteCache"),
            Path("DawnWebGPUCache"),
            Path("Sessions"),
            Path("Local Extension Settings"),
            Path("Sync Extension Settings"),
            Path("Storage") / "ext",
        )
        target_doms_eff = resolve_target_domains(domains, include_antifraud=include_antifraud_domains)
        for _, root in all_chromium_user_data_roots(home=home, platform_name=platform_name):
            for prof in _iter_chromium_profiles(root):
                for rel in deep_rel_paths:
                    dp = prof / rel
                    if dp.exists():
                        _quarantine_with_sidecars(dp)
                # Surgically scrub target-domain site settings & zoom entries from Chromium Preferences
                pref_f = prof / "Preferences"
                if pref_f.is_file():
                    try:
                        pdata = json.loads(pref_f.read_text(encoding="utf-8-sig"))
                        if isinstance(pdata, dict):
                            p_changed = False
                            prof_node = pdata.get("profile")
                            if isinstance(prof_node, dict):
                                cs = prof_node.get("content_settings")
                                if isinstance(cs, dict) and isinstance(cs.get("exceptions"), dict):
                                    for exc_map in cs["exceptions"].values():
                                        if isinstance(exc_map, dict):
                                            for k in [k for k in list(exc_map.keys()) if _matches_domain(str(k), target_doms_eff)]:
                                                del exc_map[k]
                                                p_changed = True
                                for zkey in ("per_host_zoom_levels",):
                                    zmap = prof_node.get(zkey)
                                    if isinstance(zmap, dict):
                                        for k in [k for k in list(zmap.keys()) if _matches_domain(str(k), target_doms_eff)]:
                                            del zmap[k]
                                            p_changed = True
                            part_node = pdata.get("partition")
                            if isinstance(part_node, dict) and isinstance(part_node.get("per_host_zoom_levels"), dict):
                                for zsub in part_node["per_host_zoom_levels"].values():
                                    if isinstance(zsub, dict):
                                        for k in [k for k in list(zsub.keys()) if _matches_domain(str(k), target_doms_eff)]:
                                            del zsub[k]
                                            p_changed = True
                            if p_changed:
                                tx.snapshot_copy(pref_f, scope="browser-deep-cache", note="Pre-scrub Preferences site exceptions")
                                atomic_write_text(pref_f, json.dumps(pdata, ensure_ascii=False, indent=2) + "\n")
                                cleaned.append({"path": str(pref_f), "operation": "scrub-preferences"})
                    except Exception:
                        pass

        # Real OS Chromium HTTP/Code cache directories (macOS ~/Library/Caches, Linux ~/.cache, Windows Opera LOCALAPPDATA)
        plat_eff = platform_name or sys.platform
        h_eff = home or Path.home()
        explicit_home = home is not None
        os_chromium_cache_roots: List[Path] = []
        if plat_eff == "darwin":
            caches = h_eff / "Library" / "Caches"
            os_chromium_cache_roots.extend(
                [
                    caches / "Google" / "Chrome",
                    caches / "Google" / "Chrome Beta",
                    caches / "Google" / "Chrome Canary",
                    caches / "Microsoft Edge",
                    caches / "Microsoft Edge Beta",
                    caches / "BraveSoftware" / "Brave-Browser",
                    caches / "Vivaldi",
                    caches / "company.thebrowser.Browser",
                    caches / "Arc",
                    caches / "com.operasoftware.Opera",
                ]
            )
            # Safari deep HSTS & sandbox cache cleanup (TCC-safe)
            for saf_deep in (
                h_eff / "Library" / "Containers" / "com.apple.Safari" / "Data" / "Library" / "Cookies" / "HSTS.plist",
                h_eff / "Library" / "Cookies" / "HSTS.plist",
                h_eff / "Library" / "Containers" / "com.apple.Safari" / "Data" / "Library" / "Caches",
            ):
                try:
                    if saf_deep.exists():
                        _quarantine_with_sidecars(saf_deep)
                except PermissionError:
                    failed_paths.append({"path": str(saf_deep), "error": "PermissionError (macOS TCC)"})
        elif plat_eff == "win32":
            local_app = (
                h_eff / "AppData" / "Local"
                if explicit_home
                else Path(os.environ.get("LOCALAPPDATA", str(h_eff / "AppData" / "Local")))
            )
            os_chromium_cache_roots.extend(
                [
                    local_app / "Opera Software" / "Opera Stable" / "Cache",
                    local_app / "Opera Software" / "Opera Stable" / "Code Cache",
                    local_app / "Opera Software" / "Opera GX Stable" / "Cache",
                    local_app / "Opera Software" / "Opera GX Stable" / "Code Cache",
                ]
            )
        else:
            xdg_cache = h_eff / ".cache" if explicit_home else Path(os.environ.get("XDG_CACHE_HOME", str(h_eff / ".cache")))
            os_chromium_cache_roots.extend(
                [
                    xdg_cache / "google-chrome",
                    xdg_cache / "chromium",
                    xdg_cache / "microsoft-edge",
                    xdg_cache / "BraveSoftware" / "Brave-Browser",
                    xdg_cache / "vivaldi",
                    xdg_cache / "opera",
                    h_eff / "snap" / "chromium" / "common" / ".cache" / "chromium",
                    h_eff / ".var" / "app" / "com.google.Chrome" / "cache" / "google-chrome",
                    h_eff / ".var" / "app" / "com.brave.Browser" / "cache" / "BraveSoftware" / "Brave-Browser",
                ]
            )
        for croot in os_chromium_cache_roots:
            if not croot.is_dir():
                continue
            profs = _iter_chromium_profiles(croot)
            for prof in profs:
                for sub_c in ("Cache", "Code Cache"):
                    dp = prof / sub_c
                    if dp.exists():
                        _quarantine_with_sidecars(dp)
            if not profs:
                for sub_c in ("Cache", "Code Cache", "Cache_Data"):
                    dp = croot / sub_c
                    if dp.exists():
                        _quarantine_with_sidecars(dp)
            if croot.name == "Cache" and croot.is_dir():
                _quarantine_with_sidecars(croot)

        ff_deep_paths = (
            "webappsstore.sqlite",
            "storage.sqlite",
            "permissions.sqlite",
            "content-prefs.sqlite",
            "SiteSecurityServiceState.txt",
            "AlternateServices.bin",
            "security_state",
            "cache2",
            "sessionstore.jsonlz4",
            "sessionstore-backups",
            "formhistory.sqlite",
            str(Path("storage") / "ls-archive.sqlite"),
        )
        paths = platform_paths(home=home, platform_name=platform_name)
        ff_profile_roots = list(paths["firefox_roots"])
        # Real OS Firefox cache2 roots (Windows LOCALAPPDATA, macOS ~/Library/Caches, Linux ~/.cache + Snap/Flatpak!)
        if plat_eff == "win32":
            local_app = (
                h_eff / "AppData" / "Local"
                if explicit_home
                else Path(os.environ.get("LOCALAPPDATA", str(h_eff / "AppData" / "Local")))
            )
            ff_profile_roots.append(local_app / "Mozilla" / "Firefox" / "Profiles")
        elif plat_eff == "darwin":
            ff_profile_roots.append(h_eff / "Library" / "Caches" / "Firefox" / "Profiles")
        else:
            xdg_cache = h_eff / ".cache" if explicit_home else Path(os.environ.get("XDG_CACHE_HOME", str(h_eff / ".cache")))
            ff_profile_roots.extend(
                [
                    xdg_cache / "mozilla" / "firefox",
                    h_eff / "snap" / "firefox" / "common" / ".mozilla" / "firefox",
                    h_eff / "snap" / "firefox" / "common" / ".cache" / "mozilla" / "firefox",
                    h_eff / ".var" / "app" / "org.mozilla.firefox" / ".mozilla" / "firefox",
                    h_eff / ".var" / "app" / "org.mozilla.firefox" / "cache" / "mozilla" / "firefox",
                ]
            )
        for root in ff_profile_roots:
            if not root.is_dir():
                continue
            for prof in sorted(root.iterdir()):
                if not prof.is_dir():
                    continue
                for rel_s in ff_deep_paths:
                    dp = prof / rel_s
                    if dp.exists():
                        _quarantine_with_sidecars(dp)
                # Surgically strip target-domain saved credentials from Firefox logins.json / logins-backup.json
                for login_fname in ("logins.json", "logins-backup.json"):
                    lf = prof / login_fname
                    if lf.is_file():
                        try:
                            ldata = json.loads(lf.read_text(encoding="utf-8-sig"))
                            if isinstance(ldata, dict) and isinstance(ldata.get("logins"), list):
                                orig_len = len(ldata["logins"])
                                kept_logins = [
                                    item
                                    for item in ldata["logins"]
                                    if not (
                                        isinstance(item, dict)
                                        and any(
                                            _matches_domain(str(item.get(k) or ""), target_doms_eff)
                                            for k in ("hostname", "httpRealm", "formSubmitURL")
                                        )
                                    )
                                ]
                                if len(kept_logins) < orig_len:
                                    ldata["logins"] = kept_logins
                                    tx.snapshot_copy(lf, scope="browser-deep-cache", note=f"Pre-scrub Firefox {login_fname}")
                                    atomic_write_text(lf, json.dumps(ldata, ensure_ascii=False, indent=2) + "\n")
                                    cleaned.append({"path": str(lf), "operation": "scrub-firefox-logins"})
                        except Exception:
                            pass

    return {
        **audit,
        "cleaned_count": len(cleaned),
        "cleaned": cleaned,
        "failed_paths": failed_paths,
        "backup_dir": str(tx.run_dir) if cleaned else None,
    }


FF_LANG_MARKER_BEGIN = "// CES_BROWSER_LANG_BEGIN"
FF_LANG_MARKER_END = "// CES_BROWSER_LANG_END"


def _browser_family_for_key(bkey: str) -> str:
    low = bkey.lower()
    if low.startswith("ces-slot:"):
        return "slots"
    if low.startswith("chrome"):
        return "chrome"
    if low.startswith("chromium"):
        return "chromium"
    if low.startswith("edge"):
        return "edge"
    if low.startswith("brave"):
        return "brave"
    if low.startswith("vivaldi"):
        return "vivaldi"
    if low.startswith("opera"):
        return "opera"
    if low.startswith("arc"):
        return "arc"
    return low


def _extract_firefox_pref_value(text: str, pref_name: str) -> Optional[str]:
    import re

    pattern = re.compile(rf'user_pref\(\s*"{re.escape(pref_name)}"\s*,\s*"([^"]*)"\s*\)\s*;')
    matches = pattern.findall(text)
    return matches[-1] if matches else None


def _upsert_firefox_lang_block(existing: str, lang: str, lang_list_spaced: str) -> str:
    block = (
        f"{FF_LANG_MARKER_BEGIN}\n"
        f'user_pref("intl.accept_languages", "{lang_list_spaced}");\n'
        f'user_pref("intl.locale.requested", "{lang}");\n'
        f"{FF_LANG_MARKER_END}\n"
    )
    if FF_LANG_MARKER_BEGIN in existing and FF_LANG_MARKER_END in existing:
        head = existing.split(FF_LANG_MARKER_BEGIN, 1)[0]
        tail = existing.split(FF_LANG_MARKER_END, 1)[1].lstrip("\r\n")
        return head + block + tail
    sep = "" if (not existing or existing.endswith("\n")) else "\n"
    return existing + sep + block


def align_browser_languages(
    *,
    lang: str = "en-US",
    browser: str = "all",
    apply: bool = False,
    skip_running: bool = False,
    backup_root: Optional[Path] = None,
    home: Optional[Path] = None,
    platform_name: Optional[str] = None,
) -> Dict[str, Any]:
    """Audit or align Accept-Language, selected_languages, and UI app_locale across ALL installed browsers.

    Covers Chrome (Stable/Beta/Canary), Edge (Stable/Beta/Canary), Firefox (standard/Snap/Flatpak via
    managed user.js block), Brave, Vivaldi, Opera, Opera GX, Arc, Chromium, and all CES isolated slots.
    """
    from .browser_sqlite import detect_running_browsers

    clean_lang = str(lang or "en-US").strip()
    if not clean_lang or any(ch in clean_lang for ch in " ;&|\"'`$<>"):
        raise ValueError(f"Invalid language tag: {lang!r}")
    base_lang = clean_lang.split("-")[0]
    lang_list = f"{clean_lang},{base_lang}" if base_lang and base_lang != clean_lang else clean_lang
    ff_lang_list = f"{clean_lang}, {base_lang}" if base_lang and base_lang != clean_lang else clean_lang

    filter_key = (browser or "all").lower().strip()
    want_all = filter_key == "all"

    paths = platform_paths(home=home, platform_name=platform_name)
    chromium_roots = [
        (bname, root)
        for bname, root in all_chromium_user_data_roots(home=home, platform_name=platform_name)
        if not bname.startswith("electron:")
        and (want_all or _browser_family_for_key(bname) == filter_key)
    ]
    want_firefox = want_all or filter_key == "firefox"

    running_map: Dict[str, List[str]] = detect_running_browsers() if (apply and home is None) else {}

    def _is_family_running(bkey: str) -> bool:
        fam = _browser_family_for_key(bkey)
        if fam == "slots":
            return False
        if fam == "chromium":
            return bool(running_map.get("chrome"))
        return bool(running_map.get(fam))

    candidates: List[Dict[str, Any]] = []
    updated: List[Dict[str, Any]] = []
    skipped_running: List[str] = []
    tx: Optional[BackupTransaction] = None

    def _ensure_tx() -> BackupTransaction:
        nonlocal tx
        if tx is None:
            tx = BackupTransaction(backup_root or ((home or Path.home()) / ".ces-backups"), label="ces-browser-lang")
        return tx

    # 1. Inspect ALL Chromium browsers (Chrome, Edge, Brave, Vivaldi, Opera, Opera GX, Arc, Chromium, CES slots)
    pending_running_families: set[str] = set()
    chromium_work: List[Tuple[str, Path, str, str]] = []  # (bname, file_path, kind, profile_label)
    for bname, root in chromium_roots:
        if not root.is_dir():
            continue
        ls_file = root / "Local State"
        if ls_file.is_file():
            try:
                ls_data = json.loads(ls_file.read_text(encoding="utf-8-sig"))
            except Exception:
                ls_data = None
            if isinstance(ls_data, dict):
                cur_app = str((ls_data.get("intl") or {}).get("app_locale") or "")
                needs = cur_app.lower() != clean_lang.lower()
                candidates.append(
                    {
                        "browser": bname,
                        "profile": "Local State",
                        "path": str(ls_file),
                        "current_app_locale": cur_app or "(unset)",
                        "target_lang": clean_lang,
                        "needs_update": needs,
                    }
                )
                if needs:
                    chromium_work.append((bname, ls_file, "local_state", "Local State"))
                    if _is_family_running(bname):
                        pending_running_families.add(_browser_family_for_key(bname))

        prof_dirs: List[Tuple[str, Path]] = []
        for sub in sorted(root.iterdir()):
            if sub.is_dir() and (sub.name in ("Default", "Guest Profile") or sub.name.startswith("Profile ")):
                prof_dirs.append((sub.name, sub))
        # Opera / Opera GX keep Preferences directly under root when no Default/ folder exists
        if (root / "Preferences").is_file() and not any(d == root for _, d in prof_dirs):
            prof_dirs.append(("Root", root))

        for prof_name, pdir in prof_dirs:
            pref_file = pdir / "Preferences"
            if not pref_file.is_file():
                continue
            try:
                prefs = json.loads(pref_file.read_text(encoding="utf-8-sig"))
            except Exception:
                continue
            if not isinstance(prefs, dict):
                continue
            intl = prefs.get("intl") if isinstance(prefs.get("intl"), dict) else {}
            cur_al = str(intl.get("accept_languages") or "")
            cur_sl = str(intl.get("selected_languages") or "")
            needs = cur_al != lang_list or cur_sl != lang_list
            candidates.append(
                {
                    "browser": bname,
                    "profile": prof_name,
                    "path": str(pref_file),
                    "current_accept_languages": cur_al or "(default)",
                    "current_selected_languages": cur_sl or "(default)",
                    "target_languages": lang_list,
                    "needs_update": needs,
                }
            )
            if needs:
                chromium_work.append((bname, pref_file, "preferences", prof_name))
                if _is_family_running(bname):
                    pending_running_families.add(_browser_family_for_key(bname))

    # 2. Inspect ALL Firefox profiles (prefs.js + user.js)
    firefox_work: List[Tuple[Path, str]] = []
    if want_firefox:
        for ff_root in paths.get("firefox_roots") or []:
            if not ff_root.is_dir():
                continue
            for sub in sorted(ff_root.iterdir()):
                if not sub.is_dir():
                    continue
                prefs_js = sub / "prefs.js"
                user_js = sub / "user.js"
                if not prefs_js.is_file() and not user_js.is_file():
                    continue
                p_txt = prefs_js.read_text(encoding="utf-8", errors="ignore") if prefs_js.is_file() else ""
                u_txt = user_js.read_text(encoding="utf-8", errors="ignore") if user_js.is_file() else ""
                cur_al = _extract_firefox_pref_value(u_txt, "intl.accept_languages") or _extract_firefox_pref_value(p_txt, "intl.accept_languages") or ""
                cur_req = _extract_firefox_pref_value(u_txt, "intl.locale.requested") or _extract_firefox_pref_value(p_txt, "intl.locale.requested") or ""
                norm_al = cur_al.replace(" ", "").lower()
                needs = (norm_al != lang_list.lower()) or (cur_req.lower() != clean_lang.lower())
                candidates.append(
                    {
                        "browser": "firefox",
                        "profile": sub.name,
                        "path": str(user_js),
                        "current_accept_languages": cur_al or "(follows OS)",
                        "current_locale_requested": cur_req or "(follows OS)",
                        "target_languages": ff_lang_list,
                        "target_lang": clean_lang,
                        "needs_update": needs,
                    }
                )
                if needs:
                    firefox_work.append((sub, sub.name))
                    if _is_family_running("firefox"):
                        pending_running_families.add("firefox")

    if apply and pending_running_families and not skip_running:
        raise RuntimeError(
            "Close running browser(s) before aligning Preferences/Local State/user.js: "
            + ", ".join(sorted(pending_running_families))
            + " (or pass --skip-running to align all closed browsers now)."
        )

    if apply:
        for bname, fpath, kind, prof_name in chromium_work:
            if skip_running and _is_family_running(bname):
                fam = _browser_family_for_key(bname)
                if fam not in skipped_running:
                    skipped_running.append(fam)
                continue
            try:
                data = json.loads(fpath.read_text(encoding="utf-8-sig"))
            except Exception:
                continue
            if not isinstance(data, dict):
                continue
            _ensure_tx().snapshot_copy(fpath, scope="browser-lang", note=f"Pre-align {bname} {prof_name}")
            intl_w = data.setdefault("intl", {})
            if isinstance(intl_w, dict):
                if kind == "local_state":
                    intl_w["app_locale"] = clean_lang
                else:
                    intl_w["accept_languages"] = lang_list
                    intl_w["selected_languages"] = lang_list
            atomic_write_text(fpath, json.dumps(data, ensure_ascii=False, indent=2) + "\n")
            updated.append({"browser": bname, "profile": prof_name, "path": str(fpath)})

        for pdir, prof_name in firefox_work:
            if skip_running and _is_family_running("firefox"):
                if "firefox" not in skipped_running:
                    skipped_running.append("firefox")
                continue
            user_js = pdir / "user.js"
            existing_u = user_js.read_text(encoding="utf-8", errors="ignore") if user_js.is_file() else ""
            if user_js.is_file():
                _ensure_tx().snapshot_copy(user_js, scope="browser-lang", note=f"Pre-align firefox {prof_name} user.js")
            new_u = _upsert_firefox_lang_block(existing_u, clean_lang, ff_lang_list)
            atomic_write_text(user_js, new_u)
            updated.append({"browser": "firefox", "profile": prof_name, "path": str(user_js)})

    return {
        "mode": "apply" if apply else "dry-run",
        "target_lang": clean_lang,
        "target_languages": lang_list,
        "browser_filter": browser,
        "inspected_count": len(candidates),
        "needs_update_count": sum(1 for c in candidates if c.get("needs_update")),
        "updated_count": len(updated),
        "skipped_running_browsers": sorted(skipped_running),
        "candidates": candidates,
        "updated": updated,
        "backup_dir": str(tx.run_dir) if tx is not None else None,
    }
