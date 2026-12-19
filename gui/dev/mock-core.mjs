// A stand-in for the Ferry core, for working on the GUI without the real one.
// Serves the whole core API with fake, live-changing data, and the frontend
// itself under /ui/.  Plain Node, no dependencies.
//
//   node gui/dev/mock-core.mjs            then open http://127.0.0.1:9791/
//   PORT=9790 FERRY_SECRET=... node ...   to stand in for the real core
//   MOCK_PRIVILEGED=1                     pretend to run as the root service
//   MOCK_LOG=1                            print every request
import http from 'node:http';
import { createHash, randomUUID } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { dirname, extname, join, normalize, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const PORT = Number(process.env.PORT || 9791);
const SECRET = process.env.FERRY_SECRET || 'dev';
const UI_DIR = join(dirname(fileURLToPath(import.meta.url)), '..', 'ui');
const STARTED = Date.now();

const rand = (a, b) => a + Math.random() * (b - a);
const randInt = (a, b) => Math.floor(rand(a, b + 1));
const pick = (list) => list[randInt(0, list.length - 1)];

// ---------------------------------------------------------------- state ----

const configs = { 'mixed-port': 7890, 'allow-lan': false, mode: 'rule', 'log-level': 'info', tun: { enable: false } };
const runtime = {
  privileged: process.env.MOCK_PRIVILEGED === '1',
  sysProxy: false,
  tun: { enabled: false, running: false },
};

const proxies = {};
const nodeNames = [];
const regions = [['香港', 12, 45], ['日本', 10, 70], ['新加坡', 8, 85], ['美国', 8, 170], ['台湾', 4, 60], ['德国', 3, 230]];
const nodeTypes = ['Shadowsocks', 'Trojan', 'Vmess', 'Vless'];
for (const [region, count, base] of regions) {
  for (let i = 1; i <= count; i++) {
    const name = `${region} ${String(i).padStart(2, '0')}${i % 5 === 0 ? ' · 家宽 IPLC 专线 x2.0' : ''}`;
    const type = nodeTypes[(i + region.length) % nodeTypes.length];
    proxies[name] = { name, type, udp: type !== 'Vmess', history: [], base };
    if (i % 3 === 0) {
      const n = 2 + (i % 3 === 0 && i % 2 === 0 ? 2 : 1);
      proxies[name].server = `${type.toLowerCase()}${i}.node.example`;
      proxies[name].pool = Array.from({ length: n }, (_, k) => `203.0.113.${(i * 7 + k * 31) % 250 + 1}`);
    }
    nodeNames.push(name);
  }
}
proxies.DIRECT = { name: 'DIRECT', type: 'Direct', udp: true, history: [], base: 8 };
proxies.REJECT = { name: 'REJECT', type: 'Reject', udp: true, history: [], base: 0 };
const byRegion = (r) => nodeNames.filter((n) => n.startsWith(r));
const group = (name, type, all, now) => {
  proxies[name] = { name, type, udp: true, history: [], all, now: now ?? all[0] };
};
group('自动选择', 'URLTest', [...nodeNames]);
group('故障转移', 'Fallback', [...byRegion('香港'), ...byRegion('日本')]);
group('负载均衡', 'LoadBalance', byRegion('新加坡'));
group('节点选择', 'Selector', ['自动选择', '故障转移', '负载均衡', 'DIRECT', ...nodeNames], '自动选择');
group('流媒体', 'Selector', ['节点选择', ...byRegion('香港'), ...byRegion('新加坡'), ...byRegion('美国')]);
group('AI 服务', 'Selector', ['节点选择', ...byRegion('美国'), ...byRegion('日本')], byRegion('美国')[0]);
group('广告拦截', 'Selector', ['REJECT', 'DIRECT']);
group('漏网之鱼', 'Selector', ['节点选择', 'DIRECT']);
const groupOrder = ['节点选择', '自动选择', '故障转移', '负载均衡', '流媒体', 'AI 服务', '广告拦截', '漏网之鱼'];
group('GLOBAL', 'Selector', ['DIRECT', 'REJECT', ...groupOrder, ...nodeNames], '节点选择');

function measure(name) {
  const p = proxies[name];
  if (!p) return 0;
  if (p.all) return measure(p.now);
  if (p.type === 'Reject') return 0;
  let delay = Math.random() < 0.08 ? 0 : Math.round(p.base * rand(0.8, 1.9) + rand(0, 25));
  if (p.pool) {
    // One result per address, best first; the node's delay is the best one.
    p.addresses = p.pool
      .map((ip) => ({ ip, delay: Math.random() < 0.3 ? 0 : Math.round(p.base * rand(0.8, 2.4) + rand(0, 25)) }))
      .sort((a, b) => (a.delay || 1e9) - (b.delay || 1e9));
    delay = p.addresses[0].delay;
    p.address = delay ? p.addresses[0].ip : null;
  }
  p.history.push({ time: new Date().toISOString(), delay });
  if (p.history.length > 10) p.history.shift();
  return delay;
}
nodeNames.forEach(measure);
measure('DIRECT');

const rules = [];
{
  const sites = ['google', 'youtube', 'github', 'openai', 'netflix', 'twitter', 'telegram', 'apple', 'microsoft', 'bilibili', 'taobao', 'qq', 'baidu', 'steam', 'spotify'];
  const tlds = ['com', 'net', 'org', 'io', 'cn', 'tv'];
  const targets = ['节点选择', '节点选择', '流媒体', 'AI 服务', 'DIRECT', 'DIRECT', '广告拦截'];
  for (let i = 0; i < 19996; i++) {
    const kind = i % 11;
    if (kind < 7) rules.push({ type: 'DOMAIN-SUFFIX', payload: `${pick(sites)}${i}.${pick(tlds)}`, proxy: pick(targets) });
    else if (kind < 9) rules.push({ type: 'DOMAIN-KEYWORD', payload: `${pick(sites)}-${i}`, proxy: pick(targets) });
    else if (kind < 10) rules.push({ type: 'IP-CIDR', payload: `${randInt(1, 223)}.${randInt(0, 255)}.${randInt(0, 255)}.0/24`, proxy: pick(targets) });
    else rules.push({ type: 'DOMAIN', payload: `cdn${i}.${pick(sites)}.${pick(tlds)}`, proxy: pick(targets) });
  }
  rules.push({ type: 'IP-CIDR', payload: '192.168.0.0/16', proxy: 'DIRECT' });
  rules.push({ type: 'IP-CIDR', payload: '10.0.0.0/8', proxy: 'DIRECT' });
  rules.push({ type: 'GEOIP', payload: 'CN', proxy: 'DIRECT' });
  rules.push({ type: 'MATCH', payload: '', proxy: '漏网之鱼' });
}

let profiles = [
  { id: 'p1', name: '主力订阅', url: 'https://sub.example.com/api/v1/client/subscribe?token=mock', updatedAt: new Date(Date.now() - 3 * 3600e3).toISOString(), nodeCount: nodeNames.length, active: true, updateIntervalHours: 12, usage: { upload: 3.2 * 2 ** 30, download: 61.5 * 2 ** 30, total: 200 * 2 ** 30, expire: Math.floor(Date.now() / 1000) + 41 * 86400 } },
  { id: 'p2', name: '备用线路', url: 'https://backup.example.net/link/mock', updatedAt: new Date(Date.now() - 6 * 86400e3).toISOString(), nodeCount: 18, active: false, usage: { upload: 1.1 * 2 ** 30, download: 46.8 * 2 ** 30, total: 50 * 2 ** 30, expire: Math.floor(Date.now() / 1000) + 5 * 86400 } },
  { id: 'p3', name: '自建节点', url: null, updatedAt: new Date(Date.now() - 40 * 86400e3).toISOString(), nodeCount: 2, active: false },
];

const hosts = ['www.google.com', 'api.github.com', 'i.ytimg.com', 'chat.openai.com', 'www.bilibili.com', 'gateway.icloud.com', 'api.telegram.org', 'cdn.jsdelivr.net', 'www.netflix.com', 'update.code.visualstudio.com', 'mtalk.google.com', 'registry.npmjs.org', 'static.rust-lang.org', 'www.taobao.com'];
const processes = ['Safari', 'Google Chrome', 'Code Helper', 'Telegram', 'cargo', 'git', 'Skydive', ''];
let customRules = [];
const customParts = (line) => line.split(',').map((s) => s.trim());
const customOk = (line) => {
  const p = customParts(line);
  return p.length >= 3 && (['DIRECT', 'REJECT'].includes(p[2]) || groupOrder.includes(p[2]));
};
let connections = [];
const totals = { up: 0, down: 0 };
const traffic = { up: 0, down: 0 };

function resolveChain(name) {
  const chain = [name];
  while (proxies[chain[0]]?.all) chain.unshift(proxies[chain[0]].now);
  return chain; // leaf first, like Clash
}
function newConnection() {
  const host = pick(hosts);
  const udp = Math.random() < 0.15;
  const direct = /bilibili|taobao|icloud/.test(host);
  const viaTun = runtime.tun.running;
  return {
    id: randomUUID(),
    metadata: {
      network: udp ? 'udp' : 'tcp',
      type: viaTun ? 'Tun' : pick(['HTTP', 'Socks5']),
      sourceIP: viaTun ? '198.18.0.1' : '127.0.0.1',
      sourcePort: String(randInt(49152, 65535)),
      destinationIP: direct ? `${randInt(1, 223)}.${randInt(0, 255)}.${randInt(0, 255)}.${randInt(1, 254)}` : '',
      destinationPort: udp ? '443' : pick(['443', '443', '443', '80']),
      host,
      process: pick(processes),
      processPath: '',
      processOrigin: '',
      sniffHost: '',
    },
    upload: 0,
    download: 0,
    start: new Date().toISOString(),
    chains: direct ? ['DIRECT'] : resolveChain(/openai/.test(host) ? 'AI 服务' : /netflix|ytimg/.test(host) ? '流媒体' : '节点选择'),
    rule: direct ? 'GEOIP' : 'DOMAIN-SUFFIX',
    rulePayload: direct ? 'CN' : host.split('.').slice(-2).join('.'),
  };
}
for (let i = 0; i < 14; i++) connections.push(newConnection());

const levels = ['debug', 'info', 'warning', 'error'];
function logLine() {
  const c = newConnection();
  const roll = Math.random();
  if (roll < 0.45) return ['debug', `[DNS] ${c.metadata.host} --> 198.18.${randInt(0, 3)}.${randInt(2, 250)} (fake-ip)`];
  if (roll < 0.9) return ['info', `[${c.metadata.network.toUpperCase()}] ${c.metadata.sourceIP}:${c.metadata.sourcePort} --> ${c.metadata.host}:${c.metadata.destinationPort} match ${c.rule}(${c.rulePayload}) using ${[...c.chains].reverse().join(' / ')}`];
  if (roll < 0.97) return ['warning', `[TCP] dial ${pick(nodeNames)} (match ${c.rule}/${c.rulePayload}) to ${c.metadata.host}:443 error: i/o timeout`];
  return ['error', `[Provider] pull rule-set "reject" failed: connection reset by peer`];
}

// ------------------------------------------------------------ websocket ----

const sockets = { '/traffic': new Set(), '/memory': new Set(), '/connections': new Set(), '/logs': new Set() };

function frame(text) {
  const payload = Buffer.from(text);
  let head;
  if (payload.length < 126) head = Buffer.from([0x81, payload.length]);
  else if (payload.length < 65536) {
    head = Buffer.alloc(4);
    head[0] = 0x81; head[1] = 126; head.writeUInt16BE(payload.length, 2);
  } else {
    head = Buffer.alloc(10);
    head[0] = 0x81; head[1] = 127; head.writeBigUInt64BE(BigInt(payload.length), 2);
  }
  return Buffer.concat([head, payload]);
}
const push = (client, value) => { if (!client.socket.destroyed) client.socket.write(frame(JSON.stringify(value))); };
const snapshot = () => ({ downloadTotal: totals.down, uploadTotal: totals.up, connections });

function upgrade(req, socket) {
  const url = new URL(req.url, 'http://x');
  const set = sockets[url.pathname];
  const key = req.headers['sec-websocket-key'];
  if (!set || !key || url.searchParams.get('token') !== SECRET) {
    socket.end('HTTP/1.1 401 Unauthorized\r\nConnection: close\r\n\r\n');
    return;
  }
  const accept = createHash('sha1').update(key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64');
  socket.write(`HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`);
  const client = { socket, level: Math.max(0, levels.indexOf(url.searchParams.get('level') || 'info')) };
  set.add(client);
  const drop = () => set.delete(client);
  socket.on('close', drop);
  socket.on('error', drop);
  socket.on('data', (buf) => {
    const opcode = buf[0] & 0x0f;
    if (opcode === 0x8) socket.end(Buffer.from([0x88, 0x00])); // close
    else if (opcode === 0x9) socket.write(Buffer.from([0x8a, 0x00])); // ping -> empty pong
  });
  if (url.pathname === '/connections') push(client, snapshot());
}

setInterval(() => {
  // connections come and go, and the live ones move data
  const busy = runtime.sysProxy || runtime.tun.running ? 1 : 0.35;
  for (let i = randInt(0, 3); i > 0; i--) connections.push(newConnection());
  connections = connections.filter(() => Math.random() > 0.07);
  if (connections.length > 60) connections.splice(0, connections.length - 60);
  let up = 0, down = 0;
  for (const c of connections) {
    const burst = Math.random() < 0.2 ? rand(50e3, 900e3) : rand(0, 20e3);
    const d = Math.round(burst * busy), u = Math.round(burst * busy * rand(0.02, 0.2));
    c.download += d; c.upload += u; down += d; up += u;
  }
  traffic.up = up; traffic.down = down; totals.up += up; totals.down += down;
  for (const c of sockets['/traffic']) push(c, traffic);
  for (const c of sockets['/memory']) push(c, { inuse: Math.round(11.5e6 + connections.length * 42e3 + rand(0, 3e5)) });
  for (const c of sockets['/connections']) push(c, snapshot());
}, 1000);

setInterval(() => {
  const [type, payload] = logLine();
  for (const c of sockets['/logs']) if (levels.indexOf(type) >= c.level) push(c, { type, payload });
}, 350);

// ----------------------------------------------------------------- http ----

const CORS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, PUT, PATCH, DELETE, OPTIONS',
  'Access-Control-Allow-Headers': 'Authorization, Content-Type',
  'Access-Control-Max-Age': '600',
};
const MIME = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.mjs': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.svg': 'image/svg+xml', '.png': 'image/png', '.json': 'application/json' };

function send(res, status, body) {
  if (body === undefined) {
    res.writeHead(status, CORS);
    res.end();
    return;
  }
  const text = JSON.stringify(body);
  res.writeHead(status, { ...CORS, 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(text) });
  res.end(text);
}
const fail = (res, status, message) => send(res, status, { message });
const later = (ms) => new Promise((r) => setTimeout(r, ms));

async function readJson(req) {
  let text = '';
  for await (const chunk of req) text += chunk;
  if (!text) return {};
  return JSON.parse(text);
}

async function serveStatic(res, pathname) {
  const rel = normalize(decodeURIComponent(pathname.slice('/ui/'.length)) || 'index.html');
  const file = join(UI_DIR, rel);
  if (!file.startsWith(UI_DIR + sep)) return fail(res, 403, 'Forbidden');
  try {
    const data = await readFile(file);
    res.writeHead(200, { 'Content-Type': MIME[extname(file)] || 'application/octet-stream', 'Cache-Control': 'no-store' });
    res.end(data);
  } catch {
    fail(res, 404, 'Not found');
  }
}

function proxyView(p) {
  const { base, pool, ...view } = p;
  return view;
}
function setTun(enable) {
  if (enable && !runtime.privileged) return '内核没有管理员权限，无法开启 TUN，请先安装服务';
  const strict = !!runtime.tun.strict;
  runtime.tun = enable
    ? { enabled: true, running: true, device: 'utun7', strict, rulesLoaded: strict }
    : { enabled: false, running: false, strict, rulesLoaded: false };
  configs.tun.enable = enable;
  return null;
}
function status() {
  return {
    version: '0.1.0',
    uptime: Math.round((Date.now() - STARTED) / 1000),
    privileged: runtime.privileged,
    sysProxy: runtime.sysProxy,
    tun: runtime.tun,
    mixedPort: configs['mixed-port'],
    profile: profiles.find((p) => p.active)?.id ?? null,
    autoUpdate: runtime.autoUpdate ?? true,
    groups: groupOrder,
  };
}

async function handle(req, res) {
  const url = new URL(req.url, 'http://x');
  const path = url.pathname;
  const method = req.method;

  if (method === 'OPTIONS') return send(res, 204);
  if (method === 'GET' && path === '/') {
    res.writeHead(302, { Location: '/ui/index.html' });
    return res.end();
  }
  if (method === 'GET' && path.startsWith('/ui/')) return serveStatic(res, path);
  if (req.headers.authorization !== `Bearer ${SECRET}`) return fail(res, 401, 'Unauthorized');

  const seg = path.split('/').filter(Boolean).map(decodeURIComponent);
  const route = `${method} /${seg[0] ?? ''}`;

  if (route === 'GET /version') return send(res, 200, { version: '0.1.0', ferry: true });

  if (route === 'GET /configs') return send(res, 200, configs);
  if (route === 'PATCH /configs') {
    const body = await readJson(req);
    if (body.mode !== undefined) {
      if (!['rule', 'global', 'direct'].includes(body.mode)) return fail(res, 400, `未知的模式：${body.mode}`);
      configs.mode = body.mode;
    }
    if (body['mixed-port'] !== undefined) {
      const port = Number(body['mixed-port']);
      if (!Number.isInteger(port) || port < 1 || port > 65535) return fail(res, 400, '端口必须在 1 到 65535 之间');
      configs['mixed-port'] = port;
    }
    if (body['allow-lan'] !== undefined) configs['allow-lan'] = !!body['allow-lan'];
    if (body['log-level'] !== undefined) configs['log-level'] = String(body['log-level']);
    if (body.tun?.enable !== undefined) {
      const error = setTun(!!body.tun.enable);
      if (error) return fail(res, 403, error);
    }
    return send(res, 204);
  }

  if (seg[0] === 'proxies') {
    if (method === 'GET' && seg.length === 1) {
      return send(res, 200, { proxies: Object.fromEntries(Object.values(proxies).map((p) => [p.name, proxyView(p)])) });
    }
    const p = proxies[seg[1]];
    if (!p) return fail(res, 404, `找不到代理：${seg[1]}`);
    if (method === 'GET' && seg.length === 2) return send(res, 200, proxyView(p));
    if (method === 'PUT' && seg.length === 2) {
      const { name } = await readJson(req);
      if (p.type !== 'Selector') return fail(res, 400, `${p.name} 不是手动选择的代理组`);
      if (!p.all.includes(name)) return fail(res, 400, `${p.name} 里没有 ${name}`);
      p.now = name;
      return send(res, 204);
    }
    if (method === 'GET' && seg[2] === 'delay') {
      await later(rand(150, 700));
      const delay = measure(p.name);
      return delay ? send(res, 200, { delay }) : fail(res, 408, '测速超时');
    }
  }

  if (method === 'GET' && seg[0] === 'group' && seg[2] === 'delay') {
    const g = proxies[seg[1]];
    if (!g?.all) return fail(res, 404, `找不到代理组：${seg[1]}`);
    await later(rand(500, 1200));
    const result = {};
    for (const name of g.all) {
      const delay = measure(name);
      if (delay) result[name] = delay;
    }
    if (g.type === 'URLTest') {
      g.now = Object.entries(result).sort((a, b) => a[1] - b[1])[0]?.[0] ?? g.now;
    }
    return send(res, 200, result);
  }

  if (route === 'GET /rules') {
    const own = customRules.filter(customOk).map((line) => {
      const [type, payload, proxy] = customParts(line);
      return { type, payload, proxy, custom: true };
    });
    return send(res, 200, { rules: [...own, ...rules] });
  }

  if (seg[0] === 'connections') {
    if (method === 'GET') return send(res, 200, snapshot());
    if (method === 'DELETE') {
      connections = seg[1] ? connections.filter((c) => c.id !== seg[1]) : [];
      return send(res, 204);
    }
  }

  if (seg[0] === 'ferry') {
    const sub = `${method} /${seg.slice(1).join('/')}`;
    if (sub === 'GET /status') return send(res, 200, status());
    if (sub === 'PUT /sysproxy') {
      runtime.sysProxy = !!(await readJson(req)).enable;
      return send(res, 204);
    }
    if (sub === 'PUT /autoupdate') {
      runtime.autoUpdate = !!(await readJson(req)).enable;
      return send(res, 204);
    }
    if (sub === 'PUT /tun') {
      const body = await readJson(req);
      if (body.strict !== undefined) {
        runtime.tun.strict = !!body.strict;
        runtime.tun.rulesLoaded = runtime.tun.running && runtime.tun.strict;
      }
      const error = body.enable === undefined ? null : setTun(!!body.enable);
      return error ? fail(res, 403, error) : send(res, 204);
    }
    if (sub === 'GET /rules') {
      return send(res, 200, { rules: customRules, skipped: customRules.filter((l) => !customOk(l)).map((l) => `${l}（策略不存在）`) });
    }
    if (sub === 'PUT /rules') {
      customRules = ((await readJson(req)).rules || []).map((l) => l.trim()).filter((l) => l && !l.startsWith('#'));
      return send(res, 200, { skipped: customRules.filter((l) => !customOk(l)).map((l) => `${l}（策略不存在）`) });
    }
    if (sub === 'GET /profiles') return send(res, 200, profiles);
    if (sub === 'POST /profiles') {
      const body = await readJson(req);
      if (!body.url && !body.content) return fail(res, 400, '需要订阅链接或配置内容');
      await later(body.url ? 900 : 100);
      let name = body.name;
      if (!name && body.url) {
        try { name = new URL(body.url).hostname; } catch { return fail(res, 400, '订阅链接不是有效的网址'); }
      }
      const profile = {
        id: randomUUID().slice(0, 8),
        name: name || '未命名',
        url: body.url ?? null,
        updatedAt: new Date().toISOString(),
        nodeCount: body.content ? (body.content.match(/^\s*-\s*\{?\s*name:/gm) || []).length : randInt(8, 80),
        active: false,
      };
      profiles.push(profile);
      return send(res, 200, profile);
    }
    const profile = profiles.find((p) => p.id === seg[2]);
    if (seg[1] === 'profiles' && seg[2]) {
      if (!profile) return fail(res, 404, '找不到这个订阅');
      if (method === 'PUT' && seg[3] === 'activate') {
        await later(300);
        profiles.forEach((p) => { p.active = p === profile; });
        return send(res, 204);
      }
      if (method === 'POST' && seg[3] === 'update') {
        if (!profile.url) return fail(res, 400, '本地配置没有订阅链接，无法更新');
        await later(900);
        profile.updatedAt = new Date().toISOString();
        return send(res, 200, profile);
      }
      if (method === 'DELETE' && seg.length === 3) {
        profiles = profiles.filter((p) => p !== profile);
        return send(res, 204);
      }
    }
  }

  // dev only: flip what the mock pretends to be
  if (route === 'PUT /mock') {
    const body = await readJson(req);
    if (body.privileged !== undefined) runtime.privileged = !!body.privileged;
    return send(res, 204);
  }

  fail(res, 404, `No route for ${method} ${path}`);
}

// MOCK_LOG=1 prints one line per request, with the caller's Origin: a quick
// way to see whether the real app's web view is getting through.
const trace = process.env.MOCK_LOG === '1'
  ? (kind, req) => console.log(`${kind} ${req.method} ${req.url.split('?')[0]} origin=${req.headers.origin ?? '-'}`)
  : () => {};

const server = http.createServer((req, res) => {
  trace('http', req);
  handle(req, res).catch((e) => fail(res, 500, String(e?.message ?? e)));
});
server.on('upgrade', (req, socket) => {
  trace('ws', req);
  upgrade(req, socket);
});
server.listen(PORT, '127.0.0.1', () => {
  console.log(`mock core on http://127.0.0.1:${PORT}/  (secret: ${SECRET})`);
});
