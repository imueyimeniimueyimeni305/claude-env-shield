/**
 * claude-env-shield — Generic Clash Verge Rev / Mihomo JS Override Script (v1.1.0)
 *
 * Traffic Architecture:
 *   AI / Target Services : Device -> [Upstream-Relay ->] Residential-Exit -> Target
 *   Claude Code CLI      : 127.0.0.1:7898 (dedicated mixed listener) -> Residential-Exit
 *   General Global Web   : Device -> Daily-Proxy -> Target
 *   LAN / Localhost      : Device -> DIRECT
 *
 * Single-Hop vs Chained Relay:
 *   - Chained (default): keep `USE_UPSTREAM_RELAY = true` and import a base YAML/subscription
 *     with your upstream relay proxy(ies).
 *   - Single-Hop (direct residential): set `USE_UPSTREAM_RELAY = false` to connect directly
 *     to `RESIDENTIAL_EXIT` without an intermediate relay.
 *
 * Safety Properties:
 *   - Residential-Exit contains ZERO DIRECT or auto-failover fallback members.
 *   - Dedicated 127.0.0.1:7898 listener lets you pin Claude Code via HTTPS_PROXY.
 *   - Drops UDP/443 and UDP/8443 (QUIC/HTTP3) globally so browsers fall back cleanly to TCP.
 *   - Forces DoH DNS with ipv6: false and tun.auto-route: true + strict-route: true.
 *
 * Replace the RFC 5737 placeholder IP/credentials below with your own residential exit.
 */

const USE_UPSTREAM_RELAY = true;

const GROUPS = {
  UPSTREAM: "Upstream-Relay",
  RESIDENTIAL: "Residential-Exit",
  DAILY: "Daily-Proxy",
};

const RESIDENTIAL_EXIT = {
  name: "Static-Residential-01",
  type: "socks5",
  server: "198.51.100.20", // REPLACE with your static residential IPv4
  port: 1080,              // REPLACE with your SOCKS5 port
  username: "YOUR_RESIDENTIAL_USERNAME",
  password: "YOUR_RESIDENTIAL_PASSWORD",
  udp: true,
  ...(USE_UPSTREAM_RELAY ? { "dialer-proxy": GROUPS.UPSTREAM } : {}),
};

function main(config) {
  const upstreamProxies = Array.isArray(config.proxies) ? [...config.proxies] : [];
  const providerNames =
    config["proxy-providers"] && typeof config["proxy-providers"] === "object"
      ? Object.keys(config["proxy-providers"])
      : [];

  if (USE_UPSTREAM_RELAY && upstreamProxies.length === 0 && providerNames.length === 0) {
    throw new Error(
      "claude-env-shield: config.proxies and proxy-providers are both empty. Import a base YAML/subscription first, or set USE_UPSTREAM_RELAY = false for single-hop mode."
    );
  }

  const upstreamNames = upstreamProxies.map((p) => p.name);
  const allProxies = [...upstreamProxies, RESIDENTIAL_EXIT];

  // Merge with any existing listeners instead of clobbering user-defined listeners,
  // and auto-bump port if 7898 collides with mixed-port / port / socks-port.
  const corePorts = new Set(
    [config["mixed-port"], config.port, config["socks-port"]]
      .map(Number)
      .filter((n) => Number.isFinite(n) && n > 0)
  );
  let dedicatedPort = 7898;
  while (corePorts.has(dedicatedPort) && dedicatedPort < 65535) dedicatedPort += 1;
  const existingListeners = Array.isArray(config.listeners) ? config.listeners : [];
  const dedicatedListener = {
    name: "ces-residential-mixed",
    type: "mixed",
    port: dedicatedPort,
    listen: "127.0.0.1",
    proxy: GROUPS.RESIDENTIAL,
    udp: true,
  };
  const mergedListeners = [
    ...existingListeners.filter(
      (l) => l && l.name !== dedicatedListener.name && Number(l.port) !== dedicatedListener.port
    ),
    dedicatedListener,
  ];

  const proxyGroups = [];
  if (USE_UPSTREAM_RELAY) {
    const upstreamGroup = {
      name: GROUPS.UPSTREAM,
      type: "select",
      ...(upstreamNames.length > 0 ? { proxies: upstreamNames } : {}),
      ...(providerNames.length > 0 ? { use: providerNames } : {}),
    };
    proxyGroups.push(upstreamGroup);
  }

  // Fail-closed: NEVER add DIRECT or fallback groups to Residential-Exit.
  proxyGroups.push({
    name: GROUPS.RESIDENTIAL,
    type: "select",
    proxies: [RESIDENTIAL_EXIT.name],
  });

  proxyGroups.push({
    name: GROUPS.DAILY,
    type: "select",
    proxies: [
      ...(USE_UPSTREAM_RELAY ? [GROUPS.UPSTREAM] : []),
      ...upstreamNames,
      GROUPS.RESIDENTIAL,
    ],
    ...(providerNames.length > 0 ? { use: providerNames } : {}),
  });

  // Pin DoH through Upstream-Relay (chained mode) OR Residential-Exit (single-hop mode) — NEVER bare direct DoH!
  // Avoid circular DNS bootstrap deadlock: when first-hop proxies or proxy-providers use domain hostnames,
  // keep `proxy-server-nameserver` unpinned DoH (and preserve any pinned `config.hosts`) while keeping app `nameserver` pinned.
  const dohGroup = USE_UPSTREAM_RELAY ? GROUPS.UPSTREAM : GROUPS.RESIDENTIAL;
  const bareDoh = ["https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"];
  const dohServers = bareDoh.map((u) => `${u}#${dohGroup}`);
  const isLiteralIp = (s) => /^\d+\.\d+\.\d+\.\d+$/.test(String(s || "").trim()) || String(s || "").includes(":");
  const hasDomainFirstHop =
    providerNames.length > 0 ||
    allProxies.some((p) => p && !p["dialer-proxy"] && p.server && !isLiteralIp(p.server));
  const hasHosts = Boolean(config.hosts && typeof config.hosts === "object" && Object.keys(config.hosts).length > 0);

  const dns = {
    enable: true,
    ipv6: false,
    listen: "0.0.0.0:1053",
    "enhanced-mode": "fake-ip",
    "fake-ip-range": "198.18.0.1/16",
    "use-hosts": hasHosts,
    "default-nameserver": bareDoh,
    nameserver: dohServers,
    "proxy-server-nameserver": hasDomainFirstHop ? bareDoh : dohServers,
    "proxy-server-nameserver-policy": {},
    "nameserver-policy": {},
    fallback: [],
  };

  // Rule ordering is semantically strict:
  // 1. Drop QUIC (UDP/443 and UDP/8443) globally so browsers fall back cleanly to proxied TCP
  // 2. Pin AI, Cloudflare Turnstile, OAuth, Stripe billing & STUN strictly to Residential-Exit
  // 3. Keep LAN / private subnets DIRECT
  // 4. Final MATCH fallback
  const rules = [
    // Prevent QUIC / HTTP3 UDP proxy bypass across Chrome/Edge/AI/Cloudflare/Google endpoints
    "AND,((NETWORK,UDP),(DST-PORT,443)),REJECT",
    "AND,((NETWORK,UDP),(DST-PORT,8443)),REJECT",

    // Anthropic / Claude / Claude Code, Billing, Turnstile, OAuth & STUN (anti-split-brain)
    `DOMAIN-SUFFIX,anthropic.com,${GROUPS.RESIDENTIAL}`,
    `DOMAIN-SUFFIX,claude.ai,${GROUPS.RESIDENTIAL}`,
    `DOMAIN-SUFFIX,claude.com,${GROUPS.RESIDENTIAL}`,
    `DOMAIN-SUFFIX,claudeusercontent.com,${GROUPS.RESIDENTIAL}`,
    `DOMAIN-SUFFIX,stripe.com,${GROUPS.RESIDENTIAL}`,
    `DOMAIN-SUFFIX,stripe.network,${GROUPS.RESIDENTIAL}`,
    `DOMAIN-SUFFIX,link.com,${GROUPS.RESIDENTIAL}`,
    `DOMAIN-SUFFIX,challenges.cloudflare.com,${GROUPS.RESIDENTIAL}`,
    `DOMAIN-SUFFIX,cloudflareinsights.com,${GROUPS.RESIDENTIAL}`,
    `DOMAIN-SUFFIX,accounts.google.com,${GROUPS.RESIDENTIAL}`,
    `DOMAIN-SUFFIX,appleid.apple.com,${GROUPS.RESIDENTIAL}`,
    `DOMAIN-SUFFIX,idmsa.apple.com,${GROUPS.RESIDENTIAL}`,
    `DOMAIN-SUFFIX,gstatic.com,${GROUPS.RESIDENTIAL}`,
    `DOMAIN-SUFFIX,hcaptcha.com,${GROUPS.RESIDENTIAL}`,
    `DOMAIN-SUFFIX,recaptcha.net,${GROUPS.RESIDENTIAL}`,
    `DOMAIN-SUFFIX,arkoselabs.com,${GROUPS.RESIDENTIAL}`,
    `DOMAIN-SUFFIX,funcaptcha.com,${GROUPS.RESIDENTIAL}`,
    `DOMAIN-SUFFIX,sentry.io,${GROUPS.RESIDENTIAL}`,
    `DOMAIN-SUFFIX,statsigapi.net,${GROUPS.RESIDENTIAL}`,
    `DOMAIN-SUFFIX,segment.io,${GROUPS.RESIDENTIAL}`,
    `DOMAIN-SUFFIX,intercom.io,${GROUPS.RESIDENTIAL}`,
    `DOMAIN-SUFFIX,intercomcdn.com,${GROUPS.RESIDENTIAL}`,
    `DOMAIN-SUFFIX,stun.cloudflare.com,${GROUPS.RESIDENTIAL}`,
    `DOMAIN-SUFFIX,stun.l.google.com,${GROUPS.RESIDENTIAL}`,
    `DOMAIN-SUFFIX,stun1.l.google.com,${GROUPS.RESIDENTIAL}`,
    `DOMAIN-SUFFIX,stun2.l.google.com,${GROUPS.RESIDENTIAL}`,
    `DOMAIN-SUFFIX,stun3.l.google.com,${GROUPS.RESIDENTIAL}`,
    `DOMAIN-SUFFIX,stun4.l.google.com,${GROUPS.RESIDENTIAL}`,

    // OpenAI / ChatGPT (optional: pin to same consistent exit)
    `DOMAIN-SUFFIX,openai.com,${GROUPS.RESIDENTIAL}`,
    `DOMAIN-SUFFIX,chatgpt.com,${GROUPS.RESIDENTIAL}`,
    `DOMAIN-SUFFIX,oaistatic.com,${GROUPS.RESIDENTIAL}`,
    `DOMAIN-SUFFIX,oaiusercontent.com,${GROUPS.RESIDENTIAL}`,

    // Public IP / WebRTC leak verification endpoints
    `DOMAIN-SUFFIX,ipify.org,${GROUPS.RESIDENTIAL}`,
    `DOMAIN-SUFFIX,ipwho.is,${GROUPS.RESIDENTIAL}`,
    `DOMAIN-SUFFIX,ipapi.co,${GROUPS.RESIDENTIAL}`,
    `DOMAIN-SUFFIX,ifconfig.me,${GROUPS.RESIDENTIAL}`,
    `DOMAIN-SUFFIX,icanhazip.com,${GROUPS.RESIDENTIAL}`,
    `DOMAIN-SUFFIX,browserleaks.com,${GROUPS.RESIDENTIAL}`,

    // Localhost & RFC1918 LAN stay DIRECT
    "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
    "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
    "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve",
    "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
    "GEOIP,LAN,DIRECT,no-resolve",

    // Default fallback
    `MATCH,${GROUPS.DAILY}`,
  ];

  const existingTun = config.tun && typeof config.tun === "object" ? { ...config.tun } : {};
  delete existingTun["inet6-address"];
  delete existingTun["inet6-route-address"];

  return {
    ...config,
    ipv6: false,
    proxies: allProxies,
    listeners: mergedListeners,
    "proxy-groups": proxyGroups,
    dns: {
      ...dns,
      "direct-nameserver": [],
      "direct-nameserver-follow-policy": false,
      "respect-rules": false,
    },
    rules,
    tun: {
      ...existingTun,
      enable: true,
      "strict-route": true,
      "auto-route": true,
      "dns-hijack": ["any:53", "tcp://any:53"],
    },
    sniffer: {
      enable: true,
      "force-dns-mapping": true,
      "parse-pure-ip": true,
      sniff: {
        HTTP: { ports: [80, "8080-8880"] },
        TLS: { ports: [443, 8443] },
        QUIC: { ports: [443, 8443] },
      },
    },
  };
}
