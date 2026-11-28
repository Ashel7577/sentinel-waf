// Packet framing shared by the Worker (pcapng export) and the console
// (protocol analyser hex view). The HTTP bytes are the real request and
// response the sensor saw; Ethernet/IP/TCP framing around them is synthetic
// (the sensor sits at L7 behind Cloudflare), so Wireshark can dissect it.

export const SERVER_V4 = '10.10.0.10';
export const SERVER_V6 = '2001:db8::10';

const enc = new TextEncoder();

function ipv4Bytes(s) {
  const p = s.split('.').map(Number);
  return p.length === 4 && p.every(n => n >= 0 && n < 256) ? p : null;
}

function ipv6Bytes(s) {
  if (!s.includes(':')) return null;
  let [head, tail] = s.split('::');
  const h = head ? head.split(':') : [];
  const t = tail !== undefined && tail ? tail.split(':') : [];
  const fill = tail !== undefined ? 8 - h.length - t.length : 0;
  const groups = [...h, ...Array(fill).fill('0'), ...t];
  if (groups.length !== 8) return null;
  const out = [];
  for (const g of groups) { const v = parseInt(g || '0', 16); out.push(v >> 8, v & 255); }
  return out;
}

function csum(bytes) {
  let s = 0;
  for (let i = 0; i < bytes.length; i += 2) s += (bytes[i] << 8) + (bytes[i + 1] || 0);
  while (s >> 16) s = (s & 0xffff) + (s >> 16);
  return (~s) & 0xffff;
}

function hash32(str) {
  let h = 2166136261;
  for (let i = 0; i < str.length; i++) { h ^= str.charCodeAt(i); h = Math.imul(h, 16777619); }
  return h >>> 0;
}

// One TCP segment inside Ethernet + IPv4/IPv6. dir: 'c2s' | 's2c'.
export function frame({ src, sport, dir, seq, ack, flags, payload }) {
  const data = payload || new Uint8Array(0);
  const v4 = ipv4Bytes(src);
  const cli = v4 || ipv6Bytes(src) || [0, 0, 0, 0];
  const srv = v4 ? ipv4Bytes(SERVER_V4) : ipv6Bytes(SERVER_V6);
  const [a, b] = dir === 'c2s' ? [cli, srv] : [srv, cli];
  const [sp, dp] = dir === 'c2s' ? [sport, 80] : [80, sport];
  const tcp = new Uint8Array(20 + data.length);
  const tv = new DataView(tcp.buffer);
  tv.setUint16(0, sp); tv.setUint16(2, dp); tv.setUint32(4, seq >>> 0); tv.setUint32(8, ack >>> 0);
  tcp[12] = 5 << 4; tcp[13] = flags; tv.setUint16(14, 64240);
  tcp.set(data, 20);
  let ip;
  if (v4) {
    ip = new Uint8Array(20);
    const iv = new DataView(ip.buffer);
    ip[0] = 0x45; iv.setUint16(2, 20 + tcp.length); iv.setUint16(4, seq & 0xffff); ip[6] = 0x40; ip[8] = 64; ip[9] = 6;
    ip.set(a, 12); ip.set(b, 16);
    iv.setUint16(10, csum(ip));
  } else {
    ip = new Uint8Array(40);
    const iv = new DataView(ip.buffer);
    ip[0] = 0x60; iv.setUint16(4, tcp.length); ip[6] = 6; ip[7] = 64;
    ip.set(a, 8); ip.set(b, 24);
  }
  const eth = new Uint8Array(14);
  const cmac = [0x02, 0x5e, 0x10, 0x00, 0x00, 0x01], smac = [0x02, 0x5e, 0x10, 0x00, 0x00, 0x0a];
  eth.set(dir === 'c2s' ? smac : cmac, 0); eth.set(dir === 'c2s' ? cmac : smac, 6);
  eth[12] = v4 ? 0x08 : 0x86; eth[13] = v4 ? 0x00 : 0xdd;
  const out = new Uint8Array(14 + ip.length + tcp.length);
  out.set(eth, 0); out.set(ip, 14); out.set(tcp, 14 + ip.length);
  return out;
}

// Client port and connection id, shared by the capture and the Zeek-style logs.
export function sportOf(ev) { return 1024 + (hash32(ev.src + ':' + ev.seq) % 60000); }
export function uidOf(ev) { return 'C' + hash32('uid' + ev.run + ev.seq).toString(36) + hash32(ev.src + ev.seq).toString(36).slice(0, 6); }

// The packets of one event: handshake, request, response.
export function eventPackets(ev) {
  const sport = sportOf(ev);
  const cs = hash32('c' + ev.seq), ss = hash32('s' + ev.seq);
  const req = enc.encode(ev.raw || `${ev.method} ${ev.path} HTTP/1.1\r\n\r\n`);
  const res = enc.encode(ev.resp || `HTTP/1.1 ${ev.status}\r\n\r\n`);
  const t = ev.ts * 1000;
  const SYN = 0x02, ACK = 0x10, PSH = 0x08;
  return [
    { t, dir: 'c2s', bytes: frame({ src: ev.src, sport, dir: 'c2s', seq: cs, ack: 0, flags: SYN }) },
    { t: t + 1, dir: 's2c', bytes: frame({ src: ev.src, sport, dir: 's2c', seq: ss, ack: cs + 1, flags: SYN | ACK }) },
    { t: t + 2, dir: 'c2s', bytes: frame({ src: ev.src, sport, dir: 'c2s', seq: cs + 1, ack: ss + 1, flags: ACK }) },
    { t: t + 3, dir: 'c2s', http: true, bytes: frame({ src: ev.src, sport, dir: 'c2s', seq: cs + 1, ack: ss + 1, flags: PSH | ACK, payload: req }) },
    { t: t + 400, dir: 's2c', http: true, bytes: frame({ src: ev.src, sport, dir: 's2c', seq: ss + 1, ack: cs + 1 + req.length, flags: PSH | ACK, payload: res }) },
  ];
}

// pcapng file (SHB + one Ethernet IDB + EPBs) for a list of events.
export function pcapng(events) {
  const blocks = [];
  const shb = new DataView(new ArrayBuffer(28));
  shb.setUint32(0, 0x0a0d0d0a, true); shb.setUint32(4, 28, true); shb.setUint32(8, 0x1a2b3c4d, true);
  shb.setUint16(12, 1, true); shb.setUint16(14, 0, true);
  shb.setInt32(16, -1, true); shb.setInt32(20, -1, true); shb.setUint32(24, 28, true);
  blocks.push(new Uint8Array(shb.buffer));
  const idb = new DataView(new ArrayBuffer(20));
  idb.setUint32(0, 1, true); idb.setUint32(4, 20, true); idb.setUint16(8, 1, true); idb.setUint32(12, 0, true); idb.setUint32(16, 20, true);
  blocks.push(new Uint8Array(idb.buffer));
  for (const ev of events) {
    for (const p of eventPackets(ev)) {
      const pad = (4 - (p.bytes.length % 4)) % 4;
      const len = 32 + p.bytes.length + pad;
      const b = new Uint8Array(len);
      const v = new DataView(b.buffer);
      v.setUint32(0, 6, true); v.setUint32(4, len, true); v.setUint32(8, 0, true);
      v.setUint32(12, Math.floor(p.t / 4294967296), true); v.setUint32(16, p.t % 4294967296, true);
      v.setUint32(20, p.bytes.length, true); v.setUint32(24, p.bytes.length, true);
      b.set(p.bytes, 28); v.setUint32(len - 4, len, true);
      blocks.push(b);
    }
  }
  const total = blocks.reduce((n, b) => n + b.length, 0);
  const out = new Uint8Array(total);
  let o = 0;
  for (const b of blocks) { out.set(b, o); o += b.length; }
  return out;
}
