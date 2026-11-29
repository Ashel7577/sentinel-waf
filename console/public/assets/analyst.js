// Analyst toolkit and Security assistant views. Logic lives in
// analyst-core.js and assistant-core.js (unit-tested); this file is UI only.
import * as A from './analyst-core.js';
import { ask, KB } from './assistant-core.js';

let C;
const dl = (name, text, type = 'text/plain') => { const a = document.createElement('a'); a.href = URL.createObjectURL(new Blob([text], { type })); a.download = name; a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 2000); };
const sevPill = s => `<span class="pill ${{ high: 'bad', medium: 'warn', low: 'info', info: 'mute' }[s] || 'mute'}">${s}</span>`;
const verdictPill = v => `<span class="pill ${v === 'malicious' ? 'bad' : v === 'suspicious' ? 'warn' : 'ok'}" style="font-size:13px;padding:4px 12px">${v.toUpperCase()}</span>`;
let catalog = [];

export function registerAnalyst(VIEWS, ctx) {
  C = ctx;
  VIEWS.toolkit = ['Analyst toolkit', viewToolkit];
  VIEWS.assistant = ['Security assistant', viewAssistant];
  fetch('/assets/catalog.json').then(r => r.json()).then(j => { catalog = j; }).catch(() => {});
}

const TOOLS = [
  ['url', 'Phishing URL analyser', 'Look-alike domains, homoglyphs, IP hosts, redirects'],
  ['email', 'E-mail header analyser', 'SPF / DKIM / DMARC, relay path, spoofing signs'],
  ['cisco', 'Cisco config auditor', '27 hardening checks with fixes'],
  ['cisco7', 'Cisco type 7 decoder', 'Reverse or create type 7 strings'],
  ['syslog', 'Syslog analyser', 'Cisco IOS / ASA logs: brute force, changes, scans'],
  ['blocklist', 'Blocklist export', 'Brain decisions → ACL, ASA, iptables, nginx, Cloudflare'],
  ['subnet', 'Subnet calculator', 'CIDR, wildcard masks, address scope'],
  ['hash', 'Hash tools', 'Identify a hash, hash a string or file'],
  ['report', 'Report writer', 'Incident report in Markdown'],
];

const SAMPLES = {
  url: ['https://novagear.shop.account-verify.top/login?session=8f2a', 'https://paypa1.com/signin', 'http://203.0.113.9/office365/login.php', 'https://novagear.shop@evil.example/', 'https://novagear.shop/go?url=https://evil.example/login', 'https://novagear.shop/product/3'],
  email: `Received: from mail.attacker.example (mail.attacker.example [203.0.113.66])
        by mx.novagear.shop with ESMTPS id 4Xyz; Sat, 29 Nov 2026 09:00:05 +0000
Received: from [10.8.0.4] (unknown [10.8.0.4])
        by mail.attacker.example with ESMTPSA; Sat, 29 Nov 2026 08:59:58 +0000
Authentication-Results: mx.novagear.shop;
       spf=fail (sender IP is 203.0.113.66) smtp.mailfrom=novagear-billing.com;
       dkim=none; dmarc=fail action=quarantine header.from=novagear.shop
From: "NovaGear Billing <billing@novagear.shop>" <billing@novagear-billing.com>
Reply-To: accounts-team@paypa1-billing.com
Return-Path: <bounce@novagear-billing.com>
To: kim@novagear.shop
Subject: Action required: invoice overdue, account suspended
Date: Sat, 29 Nov 2026 09:00:00 +0000
Message-ID: <20261129090000.123@mail.attacker.example>
X-Mailer: PHPMailer 6.1.4 (https://github.com/PHPMailer/PHPMailer)
MIME-Version: 1.0`,
  cisco: `hostname BRANCH-EDGE
version 15.2
enable password Cisco123
username admin privilege 15 password 7 0822455D0A16
service timestamps log uptime
ip http server
snmp-server community public RO
snmp-server community private RW
ntp server 10.0.0.1
!
interface GigabitEthernet0/0
 description WAN
 ip address 203.0.113.1 255.255.255.252
!
interface GigabitEthernet0/1
 description LAN
 ip address 10.10.0.1 255.255.255.0
 no ip proxy-arp
!
interface FastEthernet0/2
 switchport mode access
 spanning-tree portfast
!
interface FastEthernet0/3
!
line con 0
 exec-timeout 0 0
line vty 0 4
 transport input telnet ssh
 login local
!
end`,
  syslog: `*Nov 29 09:00:01.120: %SEC_LOGIN-4-LOGIN_FAILED: Login failed [user: admin] [Source: 203.0.113.66] [localport: 22] [Reason: Login Authentication Failed] at 09:00:01 UTC Sat Nov 29 2026
*Nov 29 09:00:04.300: %SEC_LOGIN-4-LOGIN_FAILED: Login failed [user: admin] [Source: 203.0.113.66] [localport: 22] [Reason: Login Authentication Failed] at 09:00:04 UTC Sat Nov 29 2026
*Nov 29 09:00:07.500: %SEC_LOGIN-4-LOGIN_FAILED: Login failed [user: root] [Source: 203.0.113.66] [localport: 22] [Reason: Login Authentication Failed] at 09:00:07 UTC Sat Nov 29 2026
*Nov 29 09:00:10.700: %SEC_LOGIN-4-LOGIN_FAILED: Login failed [user: cisco] [Source: 203.0.113.66] [localport: 22] [Reason: Login Authentication Failed] at 09:00:10 UTC Sat Nov 29 2026
*Nov 29 09:00:13.900: %SEC_LOGIN-4-LOGIN_FAILED: Login failed [user: admin] [Source: 203.0.113.66] [localport: 22] [Reason: Login Authentication Failed] at 09:00:13 UTC Sat Nov 29 2026
*Nov 29 09:00:17.010: %SEC_LOGIN-5-LOGIN_SUCCESS: Login Success [user: admin] [Source: 203.0.113.66] [localport: 22] at 09:00:17 UTC Sat Nov 29 2026
*Nov 29 09:01:02.440: %SYS-5-CONFIG_I: Configured from console by admin on vty0 (203.0.113.66)
*Nov 29 09:02:10.000: %SEC-6-IPACCESSLOGP: list OUTSIDE-IN denied tcp 198.51.100.7(41022) -> 10.10.0.5(22), 1 packet
*Nov 29 09:02:10.100: %SEC-6-IPACCESSLOGP: list OUTSIDE-IN denied tcp 198.51.100.7(41023) -> 10.10.0.5(23), 1 packet
*Nov 29 09:02:10.200: %SEC-6-IPACCESSLOGP: list OUTSIDE-IN denied tcp 198.51.100.7(41024) -> 10.10.0.5(445), 1 packet
*Nov 29 09:02:10.300: %SEC-6-IPACCESSLOGP: list OUTSIDE-IN denied tcp 198.51.100.7(41025) -> 10.10.0.5(3389), 1 packet
*Nov 29 09:02:10.400: %SEC-6-IPACCESSLOGP: list OUTSIDE-IN denied tcp 198.51.100.7(41026) -> 10.10.0.5(5900), 1 packet
*Nov 29 09:03:44.000: %PORT_SECURITY-2-PSECURE_VIOLATION: Security violation occurred, caused by MAC address 02ab.cd00.1234 on port FastEthernet0/7.
*Nov 29 09:04:12.000: %DHCP_SNOOPING-5-DHCP_SNOOPING_UNTRUSTED_PORT: DHCP_SNOOPING drop message on untrusted port, message type: DHCPOFFER, MAC sa: 02ab.cd00.9999
*Nov 29 09:05:00.000: %LINEPROTO-5-UPDOWN: Line protocol on Interface GigabitEthernet0/1, changed state to up`,
};

function viewToolkit(arg) {
  const { $, esc } = C();
  const v = $('#view');
  let tool = TOOLS.some(t => t[0] === arg) ? arg : 'url';
  v.innerHTML = `<div class="grid" style="grid-template-columns:250px minmax(0,1fr)">
    <div class="panel" style="align-self:start"><header><h3>Analyst toolkit</h3></header><div class="pad" style="display:flex;flex-direction:column;gap:6px" id="tl">${TOOLS.map(([id, n, d]) => `<a class="btn small" data-tool="${id}" href="#/toolkit/${id}" style="justify-content:flex-start;flex-direction:column;align-items:flex-start;gap:2px;white-space:normal;text-align:left"><b>${esc(n)}</b><span class="faint" style="font-weight:400;font-size:11.5px">${esc(d)}</span></a>`).join('')}</div></div>
    <div id="tw"></div></div>`;
  for (const b of v.querySelectorAll('[data-tool]')) b.style.borderColor = b.dataset.tool === tool ? 'var(--accent2)' : '';
  ({ url: toolUrl, email: toolEmail, cisco: toolCisco, cisco7: toolCisco7, syslog: toolSyslog, blocklist: toolBlocklist, subnet: toolSubnet, hash: toolHash, report: toolReport })[tool]($('#tw'));
  return { update() { if (tool === 'blocklist' || tool === 'report') { const w = $('#tw'); if (w && w._refresh) w._refresh(); } } };
}

const findingsTable = fs => fs.length ? `<table class="t"><tbody>${fs.map(f => `<tr><td style="width:90px">${sevPill(f.sev)}</td><td><b>${C().esc(f.msg)}</b>${f.detail ? `<div class="muted" style="font-size:12.5px">${C().esc(f.detail)}</div>` : ''}</td></tr>`).join('')}</tbody></table>` : '<div class="empty">No warning signs found.</div>';

function toolUrl(w) {
  const { esc } = C();
  w.innerHTML = `<div class="panel pad"><h3 style="margin-top:0">Phishing URL analyser</h3><p class="muted" style="margin-top:0">Paste a link from a suspicious e-mail, SMS or chat. Nothing is fetched: the link is analysed offline, so it is safe to check live phishing URLs.</p>
    <div class="filter"><input id="u" placeholder="https://..." value="${esc(SAMPLES.url[0])}"><button class="btn small primary" id="go">Analyse</button></div>
    <div style="display:flex;gap:6px;flex-wrap:wrap;margin-top:8px">${SAMPLES.url.map(s => `<button class="btn small" data-s="${esc(s)}">${esc(s.length > 46 ? s.slice(0, 46) + '…' : s)}</button>`).join('')}</div></div>
    <div class="panel" style="margin-top:14px" id="out"></div>`;
  const run = () => {
    const r = A.analyzeUrl(w.querySelector('#u').value);
    w.querySelector('#out').innerHTML = `<header><h3>Verdict</h3><div class="grow"></div>${verdictPill(r.verdict)}<span class="muted">risk score ${r.score}/100</span></header>
      ${r.parts.host ? `<div class="pad kv2" style="border-bottom:1px solid var(--line)"><div>Opens host</div><div class="mono">${esc(r.parts.host)}</div><div>Registrable domain</div><div class="mono"><b>${esc(r.parts.registrable)}</b> <span class="faint">(who really owns the site)</span></div><div>Scheme / port</div><div class="mono">${esc(r.parts.scheme)}${r.parts.port ? ' :' + esc(r.parts.port) : ''}</div><div>Path</div><div class="mono">${esc(r.parts.path + r.parts.query)}</div></div>` : ''}
      ${findingsTable(r.findings)}`;
  };
  w.querySelector('#go').onclick = run;
  w.querySelector('#u').onkeydown = e => { if (e.key === 'Enter') run(); };
  w.addEventListener('click', e => { const b = e.target.closest('[data-s]'); if (b) { w.querySelector('#u').value = b.dataset.s; run(); } });
  run();
}

function toolEmail(w) {
  const { esc } = C();
  w.innerHTML = `<div class="panel pad"><h3 style="margin-top:0">E-mail header analyser</h3><p class="muted" style="margin-top:0">In Outlook: File → Properties → Internet headers. In Gmail: ⋮ → Show original. Paste the headers (the body is ignored).</p>
    <textarea class="in mono" id="h" rows="12" style="font-size:12px">${esc(SAMPLES.email)}</textarea><button class="btn small primary" id="go">Analyse headers</button></div><div id="out" style="margin-top:14px"></div>`;
  const run = () => {
    const r = A.analyzeEmailHeaders(w.querySelector('#h').value);
    const ap = v => `<span class="pill ${/^pass/.test(v) ? 'ok' : /fail|none/.test(v) ? 'bad' : 'warn'}">${esc(v)}</span>`;
    w.querySelector('#out').innerHTML = `<div class="grid g2">
      <div class="panel"><header><h3>Verdict</h3><div class="grow"></div>${verdictPill(r.verdict)}<span class="muted">risk ${r.score}/100</span></header>
        <div class="pad kv2"><div>From</div><div class="mono">${esc(r.from)}</div><div>Reply-To</div><div class="mono">${esc(r.replyTo || '—')}</div><div>Return-Path</div><div class="mono">${esc(r.returnPath || '—')}</div><div>Subject</div><div>${esc(r.subject)}</div><div>Origin IP</div><div class="mono">${esc(r.originIp || 'not found')}</div>
        <div>SPF</div><div>${ap(r.auth.spf)}</div><div>DKIM</div><div>${ap(r.auth.dkim)}</div><div>DMARC</div><div>${ap(r.auth.dmarc)}</div></div>${findingsTable(r.findings)}</div>
      <div class="panel"><header><h3>Relay path (oldest first)</h3></header><table class="t"><thead><tr><th>#</th><th>From</th><th>By</th><th>IP</th><th>Delay</th></tr></thead><tbody>${r.hops.map((h, i) => `<tr><td>${i + 1}</td><td class="mono" style="font-size:12px">${esc(h.from)}</td><td class="mono" style="font-size:12px">${esc(h.by)}</td><td class="mono">${esc(h.ip)}</td><td class="n">${h.delay != null ? h.delay + ' s' : ''}</td></tr>`).join('') || '<tr><td colspan="5" class="empty">No Received headers.</td></tr>'}</tbody></table>
        ${r.originIp ? `<div class="pad"><button class="btn small" id="ask-ip">Did this IP attack the shop?</button></div>` : ''}</div></div>`;
    const b = w.querySelector('#ask-ip'); if (b) b.onclick = () => { sessionStorage.setItem('sentinel.ask', `what about ${r.originIp}`); location.hash = '#/assistant'; };
  };
  w.querySelector('#go').onclick = run;
  run();
}

function toolCisco(w) {
  const { esc } = C();
  w.innerHTML = `<div class="panel pad"><h3 style="margin-top:0">Cisco IOS config auditor</h3><p class="muted" style="margin-top:0">Paste <code>show running-config</code>. 27 CIS-style checks across management access, services, SNMP, logging and interfaces, each with the exact fix. Type 7 passwords found in the config are decoded to show why they are unsafe. Nothing leaves your browser.</p>
    <textarea class="in mono" id="c" rows="12" style="font-size:12px">${esc(SAMPLES.cisco)}</textarea><button class="btn small primary" id="go">Audit</button> <button class="btn small" id="dl">Download findings (.md)</button></div><div id="out" style="margin-top:14px"></div>`;
  let last;
  const run = () => {
    const r = last = A.auditCiscoConfig(w.querySelector('#c').value);
    const areas = [...new Set(r.checks.map(c => c.area))];
    w.querySelector('#out').innerHTML = `<div class="grid g4" style="margin-bottom:14px"><div class="panel kpi ${r.score >= 80 ? 'good' : r.score >= 50 ? 'amber' : 'alert'}"><div class="l">Hardening score</div><div class="v">${r.score}%</div><div class="s">${esc(r.hostname || 'device')} ${r.version ? '· IOS ' + esc(r.version) : ''}</div></div><div class="panel kpi good"><div class="l">Checks passed</div><div class="v">${r.passed}</div></div><div class="panel kpi alert"><div class="l">Checks failed</div><div class="v">${r.failed}</div></div><div class="panel kpi"><div class="l">Interfaces</div><div class="v">${r.interfaces}</div></div></div>
      ${areas.map(a => `<div class="panel" style="margin-bottom:12px"><header><h3>${esc(a)}</h3></header><table class="t"><tbody>${r.checks.filter(c => c.area === a).map(c => `<tr><td class="mono faint" style="width:44px">${c.id}</td><td style="width:84px"><span class="pill ${c.status === 'pass' ? 'ok' : c.status === 'fail' ? 'bad' : 'mute'}">${c.status}</span></td><td><b>${esc(c.title)}</b>${c.status === 'fail' ? `<div class="muted" style="font-size:12.5px">Fix: <span class="mono">${esc(c.fix)}</span></div>` : ''}${c.evidence && c.status === 'fail' ? `<div class="mono" style="font-size:11.5px;color:#fda4af">${esc(c.evidence)}</div>` : ''}</td><td style="width:80px">${sevPill(c.sev)}</td></tr>`).join('')}</tbody></table></div>`).join('')}`;
  };
  w.querySelector('#go').onclick = run;
  w.querySelector('#dl').onclick = () => { if (!last) run(); dl(`cisco-audit-${last.hostname || 'device'}.md`, `# Cisco IOS hardening audit: ${last.hostname}\n\nScore: ${last.score}% (${last.passed} passed, ${last.failed} failed)\n\n| ID | Status | Check | Severity | Fix |\n|---|---|---|---|---|\n${last.checks.map(c => `| ${c.id} | ${c.status} | ${c.title} | ${c.sev} | ${c.status === 'fail' ? c.fix.replace(/\|/g, '\\|') : ''} |`).join('\n')}\n`, 'text/markdown'); };
  run();
}

function toolCisco7(w) {
  w.innerHTML = `<div class="panel pad"><h3 style="margin-top:0">Cisco type 7 decoder</h3><p class="muted" style="margin-top:0">Type 7 is reversible obfuscation, not encryption. If you find <code>password 7 ...</code> in a config, treat that password as exposed and replace it with a type 8 or 9 secret.</p>
    <div class="grid g2"><div><label class="faint" style="font-size:12px">Type 7 string</label><div class="filter"><input id="h" value="0822455D0A16"><button class="btn small primary" id="dec">Decode</button></div><pre class="mono" id="o1" style="color:#fda4af;font-size:14px"></pre></div>
    <div><label class="faint" style="font-size:12px">Plain text (to show how weak it is)</label><div class="filter"><input id="p" value="Winter2026!"><button class="btn small" id="enc">Encode</button></div><pre class="mono" id="o2" style="font-size:14px"></pre></div></div></div>`;
  const dec = () => { try { w.querySelector('#o1').textContent = 'Password: ' + A.cisco7Decode(w.querySelector('#h').value); } catch (e) { w.querySelector('#o1').textContent = e.message; } };
  w.querySelector('#dec').onclick = dec;
  w.querySelector('#enc').onclick = () => { const s = Math.floor(Math.random() * 16); w.querySelector('#o2').textContent = `password 7 ${A.cisco7Encode(w.querySelector('#p').value, s)}`; };
  dec(); w.querySelector('#enc').click();
}

function toolSyslog(w) {
  const { esc } = C();
  w.innerHTML = `<div class="panel pad"><h3 style="margin-top:0">Syslog analyser</h3><p class="muted" style="margin-top:0">Paste Cisco IOS / ASA syslog (or <code>show logging</code>). Parses facility, severity and mnemonic, then raises alerts for brute force, a success after failures, configuration changes, ACL port scans, port-security, rogue DHCP and ARP-spoofing events.</p>
    <textarea class="in mono" id="s" rows="10" style="font-size:11.5px">${esc(SAMPLES.syslog)}</textarea><button class="btn small primary" id="go">Analyse</button></div><div id="out" style="margin-top:14px"></div>`;
  const run = () => {
    const r = A.analyzeSyslog(w.querySelector('#s').value);
    w.querySelector('#out').innerHTML = `<div class="grid g31"><div class="grid" style="align-content:start"><div class="panel"><header><h3>Alerts</h3><div class="grow"></div><span class="hint">${r.alerts.length} raised from ${r.events.length} messages</span></header>${findingsTable(r.alerts)}</div>
      <div class="panel"><header><h3>Parsed messages</h3></header><div class="scroll" style="max-height:420px"><table class="t"><thead><tr><th>Time</th><th>Severity</th><th>Mnemonic</th><th>Meaning</th><th>Source</th><th>User</th><th>Message</th></tr></thead><tbody>${r.events.map(e => `<tr><td class="mono" style="font-size:11.5px;white-space:nowrap">${esc(e.ts)}</td><td><span class="pill ${e.severity <= 2 ? 'bad' : e.severity <= 4 ? 'warn' : 'mute'}">${e.severity} ${e.sevName}</span></td><td class="mono" style="font-size:11.5px">${esc(e.mnemonic)}</td><td>${esc(e.note || '')}</td><td class="mono">${esc(e.src)}</td><td class="mono">${esc(e.user)}</td><td class="trunc" style="font-size:12px" title="${esc(e.msg)}">${esc(e.msg)}</td></tr>`).join('')}</tbody></table></div></div></div>
      <div class="grid" style="align-content:start"><div class="panel"><header><h3>By severity</h3></header><table class="t"><tbody>${r.bySev.map(([n, c]) => `<tr><td>${n}</td><td class="n">${c}</td></tr>`).join('')}</tbody></table></div>
      <div class="panel"><header><h3>Top denied sources</h3></header><table class="t"><tbody>${r.topDenied.map(([s, n]) => `<tr><td class="mono">${esc(s)}</td><td class="n">${n} pkts</td></tr>`).join('') || '<tr><td class="empty">No ACL denies.</td></tr>'}</tbody></table></div></div></div>`;
  };
  w.querySelector('#go').onclick = run;
  run();
}

function toolBlocklist(w) {
  const { esc } = C();
  const FORMATS = [['ios', 'Cisco IOS ACL'], ['asa', 'Cisco ASA'], ['iptables', 'iptables'], ['nftables', 'nftables'], ['nginx', 'nginx deny'], ['cloudflare', 'Cloudflare WAF expression'], ['plain', 'Plain list']];
  let fmt = 'ios';
  w.innerHTML = `<div class="panel pad"><h3 style="margin-top:0">Blocklist export</h3><p class="muted" style="margin-top:0">Push the brain's decisions to the rest of the network: every source it blocked or rate-limited and every network block a human approved, as ready-to-paste configuration for perimeter devices.</p>
    <div class="tabs" id="f">${FORMATS.map(([k, n]) => `<button data-f="${k}" class="${k === fmt ? 'on' : ''}">${n}</button>`).join('')}</div>
    <div style="display:flex;gap:8px;margin-top:10px"><label class="muted" style="font-size:12.5px"><input type="checkbox" id="rl" checked style="width:auto;margin:0 6px 0 0">include rate-limited sources</label><div style="flex:1"></div><button class="btn small" id="cp">Copy</button><button class="btn small" id="dl">Download</button></div>
    <pre class="mono" id="o" style="margin:10px 0 0;background:#04070c;border:1px solid var(--line);border-radius:10px;padding:12px;font-size:12px;white-space:pre-wrap;color:#cbd5e1;min-height:120px"></pre><div class="faint" id="n" style="font-size:12px;margin-top:6px"></div></div>`;
  const entries = () => {
    const b = C().S.brain || {};
    const out = [];
    for (const ip of Object.keys(b.blocked_ip || {})) out.push({ value: ip, comment: 'brain block' });
    for (const net of Object.keys(b.blocked_net || {})) out.push({ value: net, comment: 'approved network block' });
    if (w.querySelector('#rl').checked) for (const ip of Object.keys(b.rate_limited || {})) out.push({ value: ip, comment: 'rate-limited' });
    return out;
  };
  const draw = () => { const e = entries(); w.querySelector('#o').textContent = e.length ? A.exportBlocklist(e, fmt) : '! Nothing to export yet: the brain has not blocked anything in this run. Launch an attack in the Attack lab.'; w.querySelector('#n').textContent = `${e.length} entr${e.length === 1 ? 'y' : 'ies'} from run ${C().S.run ? C().S.run.id : ''}`; };
  w.querySelector('#f').onclick = e => { const b = e.target.closest('button'); if (b) { fmt = b.dataset.f; for (const x of w.querySelector('#f').children) x.classList.toggle('on', x === b); draw(); } };
  w.querySelector('#rl').onchange = draw;
  w.querySelector('#cp').onclick = () => navigator.clipboard && navigator.clipboard.writeText(w.querySelector('#o').textContent);
  w.querySelector('#dl').onclick = () => dl(`sentinel-blocklist.${fmt === 'cloudflare' ? 'txt' : fmt === 'iptables' ? 'sh' : 'cfg'}`, w.querySelector('#o').textContent);
  w._refresh = draw;
  draw();
}

function toolSubnet(w) {
  const { esc } = C();
  w.innerHTML = `<div class="panel pad"><h3 style="margin-top:0">Subnet calculator</h3><p class="muted" style="margin-top:0">CIDR or address + dotted mask. Gives the network, broadcast, host range, the Cisco wildcard mask, and whether the range is public, private or reserved.</p>
    <div class="filter"><input id="c" value="198.51.100.77/26"><button class="btn small primary" id="go">Calculate</button></div>
    <div class="filter" style="margin-top:8px"><input id="t" placeholder="Is this address inside it?  e.g. 198.51.100.100"><button class="btn small" id="chk">Check</button></div><div id="out" style="margin-top:12px"></div></div>`;
  let cur;
  const run = () => {
    try {
      const s = cur = A.subnetInfo(w.querySelector('#c').value);
      w.querySelector('#out').innerHTML = `<div class="kv2" style="font-size:14px"><div>Network</div><div class="mono"><b>${s.cidr}</b></div><div>Subnet mask</div><div class="mono">${s.mask}</div><div>Wildcard (ACL)</div><div class="mono">${s.wildcard}</div><div>First host</div><div class="mono">${s.first}</div><div>Last host</div><div class="mono">${s.last}</div><div>Broadcast</div><div class="mono">${s.broadcast}</div><div>Addresses</div><div>${s.size.toLocaleString()} (${s.usable.toLocaleString()} usable)</div><div>Class</div><div>${s.class}</div><div>Scope</div><div><span class="pill ${s.scope === 'public' ? 'info' : 'mute'}">${esc(s.scope)}</span></div><div>Cisco ACL entry</div><div class="mono">deny ip ${s.prefix === 32 ? 'host ' + s.network : s.network + ' ' + s.wildcard} any</div></div><div id="chk-o" style="margin-top:10px"></div>`;
    } catch (e) { w.querySelector('#out').innerHTML = `<div class="err" style="display:block">${esc(e.message)}</div>`; cur = null; }
  };
  w.querySelector('#go').onclick = run;
  w.querySelector('#c').onkeydown = e => { if (e.key === 'Enter') run(); };
  w.querySelector('#chk').onclick = () => { if (!cur) return; const ip = w.querySelector('#t').value; const o = w.querySelector('#chk-o'); if (o) o.innerHTML = `<span class="pill ${cur.contains(ip) ? 'ok' : 'mute'}">${esc(ip)} is ${cur.contains(ip) ? '' : 'not '}in ${cur.cidr}</span>`; };
  run();
}

function toolHash(w) {
  const { esc } = C();
  w.innerHTML = `<div class="grid g2"><div class="panel pad"><h3 style="margin-top:0">Identify a hash</h3><p class="muted" style="margin-top:0">From a breach dump, /etc/shadow, a database or a router config. Tells you the algorithm and whether it is fit for storing passwords.</p>
      <div class="filter"><input id="h" value="$1$mERr$hx5rVt7rPNoS4wqbXKX7m0"><button class="btn small primary" id="id">Identify</button></div><div id="io" style="margin-top:10px"></div></div>
    <div class="panel pad"><h3 style="margin-top:0">Hash text or a file</h3><p class="muted" style="margin-top:0">For IOCs: MD5, SHA-1, SHA-256 and SHA-512. Files are hashed in your browser and never uploaded.</p>
      <textarea class="in mono" id="t" rows="3">sentinel</textarea><input type="file" id="f" style="margin:4px 0 10px"><button class="btn small primary" id="go">Hash</button><div id="ho" style="margin-top:10px"></div></div></div>`;
  const ident = () => { const r = A.identifyHash(w.querySelector('#h').value); w.querySelector('#io').innerHTML = r.length ? r.map(x => `<div style="padding:6px 0"><b>${esc(x.name)}</b> <span class="muted">· ${esc(x.note)}</span></div>`).join('') : '<span class="faint">Unknown format.</span>'; };
  const hash = async bytes => {
    const hex = b => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, '0')).join('');
    const rows = [['MD5', A.md5(bytes)]];
    for (const alg of ['SHA-1', 'SHA-256', 'SHA-512']) rows.push([alg, hex(await crypto.subtle.digest(alg, bytes))]);
    w.querySelector('#ho').innerHTML = `<table class="t"><tbody>${rows.map(([a, h]) => `<tr><td style="width:80px">${a}</td><td class="mono" style="font-size:11.5px;word-break:break-all">${h}</td></tr>`).join('')}</tbody></table>`;
  };
  w.querySelector('#id').onclick = ident;
  w.querySelector('#go').onclick = async () => { const f = w.querySelector('#f').files[0]; await hash(f ? new Uint8Array(await f.arrayBuffer()) : new TextEncoder().encode(w.querySelector('#t').value)); };
  ident(); w.querySelector('#go').click();
}

function toolReport(w) {
  const { esc } = C();
  w.innerHTML = `<div class="panel pad"><h3 style="margin-top:0">Report writer</h3><p class="muted" style="margin-top:0">Turns an incident into a Markdown report with the structure of a professional pentest or IR report: summary, timeline, affected assets, IOCs, detection, containment, recommendations. Every fact comes from the event log.</p>
    <div style="display:flex;gap:8px;align-items:center"><select id="i" style="width:auto;margin:0"></select><input id="a" placeholder="Analyst name" style="width:200px;margin:0"><button class="btn small primary" id="go">Generate</button><button class="btn small" id="dl">Download .md</button></div>
    <pre class="mono" id="o" style="margin:12px 0 0;background:#04070c;border:1px solid var(--line);border-radius:10px;padding:14px;font-size:12px;white-space:pre-wrap;color:#cbd5e1;max-height:620px;overflow:auto"></pre></div>`;
  const fill = () => { const sel = w.querySelector('#i'); const cur = sel.value; const incs = (C().S.brain.incidents || []); sel.innerHTML = incs.map(i => `<option value="${i.id}">${i.id} · ${esc(i.title)}</option>`).join('') || '<option value="">No incidents yet</option>'; if (cur) sel.value = cur; };
  const gen = () => { const S = C().S; const i = (S.brain.incidents || []).find(x => x.id === w.querySelector('#i').value); w.querySelector('#o').textContent = i ? A.incidentReport({ incident: i, actions: S.actions, events: S.events, alerts: S.alerts, run: S.run, analyst: w.querySelector('#a').value || (S.me ? S.me.user : 'SOC analyst'), attackName: C().attackName }) : 'No incident selected. Launch an attack in the Attack lab first.'; };
  w.querySelector('#go').onclick = gen;
  w.querySelector('#dl').onclick = () => { gen(); dl(`${w.querySelector('#i').value || 'incident'}-report.md`, w.querySelector('#o').textContent, 'text/markdown'); };
  w._refresh = () => { const n = (C().S.brain.incidents || []).length; if (n !== w._n) { w._n = n; fill(); if (!w.querySelector('#o').textContent) gen(); } };
  fill(); gen();
}

// ------------------------------------------------------- security assistant
function viewAssistant() {
  const { $, esc } = C();
  const v = $('#view');
  const cats = [...new Set(KB.map(e => e.cat))];
  const starters = ['What happened in this run?', 'Who is blocked right now?', 'How does the brain decide?', 'What is rule 9021?', 'How do I spot a phishing e-mail?', 'Is Cisco type 7 password encryption secure?', 'What is the difference between brute force and credential stuffing?', 'What are the phases of incident response?'];
  v.innerHTML = `<div class="grid g31">
    <div class="panel" style="display:flex;flex-direction:column;min-height:640px"><header><h3>Security assistant</h3><span class="hint">answers from Sentinel's knowledge base and the live run; it says so when it does not know</span></header>
      <div id="chat" style="flex:1;overflow-y:auto;padding:16px;display:flex;flex-direction:column;gap:12px;max-height:600px"></div>
      <form id="f" style="display:flex;gap:8px;padding:12px;border-top:1px solid var(--line)"><input id="q" placeholder="Ask a security question, an IP address, a rule number or an incident id…" autocomplete="off" style="flex:1;background:#070c14;border:1px solid var(--line2);border-radius:10px;padding:11px 14px"><button class="btn primary">Ask</button></form></div>
    <div class="grid" style="align-content:start">
      <div class="panel"><header><h3>Try asking</h3></header><div class="pad" style="display:flex;flex-direction:column;gap:6px">${starters.map(s => `<button class="btn small" data-q="${esc(s)}" style="justify-content:flex-start;white-space:normal;text-align:left">${esc(s)}</button>`).join('')}</div></div>
      <div class="panel"><header><h3>Topics</h3><span class="hint">${KB.length} answers</span></header><div class="pad">${cats.map(c => `<details style="margin-bottom:6px"><summary style="cursor:pointer"><b>${esc(c)}</b> <span class="faint">(${KB.filter(e => e.cat === c).length})</span></summary>${KB.filter(e => e.cat === c).map(e => `<div><a href="#" data-q="${esc(e.q[0])}" style="font-size:12.5px">${esc(e.q[0])}</a></div>`).join('')}</details>`).join('')}</div></div>
    </div></div>`;
  const chat = $('#chat');
  const bubble = (who, html) => { const d = document.createElement('div'); d.style.cssText = who === 'me' ? 'align-self:flex-end;max-width:80%;background:rgba(34,211,238,.12);border:1px solid rgba(34,211,238,.35);border-radius:12px 12px 4px 12px;padding:10px 12px' : 'align-self:flex-start;max-width:92%;background:#0b121c;border:1px solid var(--line2);border-radius:12px 12px 12px 4px;padding:12px 14px'; d.innerHTML = html; chat.appendChild(d); chat.scrollTop = chat.scrollHeight; };
  const answer = q => {
    const S = C().S;
    const r = ask(q, { events: S.events, actions: S.actions, brain: S.brain, alerts: S.alerts, run: S.run, catalog, attackName: C().attackName });
    const tag = r.kind === 'live' ? '<span class="pill info">live data</span>' : r.kind === 'kb' ? `<span class="pill mute">${esc(r.cat)}</span>` : '<span class="pill warn">no confident answer</span>';
    bubble('bot', `<div style="display:flex;gap:8px;align-items:center;margin-bottom:6px"><b>${esc(r.title)}</b>${tag}</div><div style="white-space:pre-wrap;line-height:1.55;color:#d3dde8">${esc(r.text)}</div>
      ${r.see ? `<div style="margin-top:8px"><a class="btn small" href="${r.see[0]}">${esc(r.see[1])} →</a></div>` : ''}
      ${r.related && r.related.length ? `<div style="margin-top:10px;display:flex;gap:6px;flex-wrap:wrap">${r.related.map(x => `<button class="btn small" data-q="${esc(x)}" style="white-space:normal;text-align:left">${esc(x)}</button>`).join('')}</div>` : ''}`);
  };
  const send = q => { q = q.trim(); if (!q) return; bubble('me', esc(q)); answer(q); };
  bubble('bot', `<b>Hi, I'm the Sentinel security assistant.</b><div class="muted" style="margin-top:4px">Ask me common security questions (attacks, phishing, Cisco hardening, incident response), or about this run: an IP address, a rule number, an incident id, or "what happened". I answer only from my knowledge base and the live event log, and I tell you when I don't know.</div>`);
  $('#f').onsubmit = e => { e.preventDefault(); const q = $('#q').value; $('#q').value = ''; send(q); };
  v.addEventListener('click', e => { const b = e.target.closest('[data-q]'); if (b) { e.preventDefault(); send(b.dataset.q); } });
  let pending = null; try { pending = sessionStorage.getItem('sentinel.ask'); sessionStorage.removeItem('sentinel.ask'); } catch { /* storage blocked */ }
  if (pending) setTimeout(() => send(pending), 300);
  return { update() {} };
}
