// A stand-in for the Ferry core, for working on the GUI without the real one.
// Serves the whole core API with fake, live-changing data, and the frontend
// itself under /ui/.  Plain Node, no dependencies.
//
//   node gui/dev/mock-core.mjs            then open http://127.0.0.1:9791/
//   PORT=9790 FERRY_SECRET=... node ...   to stand in for the real core
//   MOCK_PRIVILEGED=1                     pretend to run as the root service
//   MOCK_LOG=1                            print every request
//   MOCK_CONFIG=blocked|error|none        start in that configuration state
//   MOCK_IPV6=proxy|direct|suppress-aaaa|block   the profile's IPv6 policy (default suppress-aaaa)
//
// Fail-closed states to look at: the profile has unusable nodes, an empty
// group, an all-dead url-test group, a selector stuck on a failing member,
// one group whose failure policy is `direct`, a selector standing in for a
// saved choice that is gone, and one waiting for the user to choose. Switch the whole configuration
// state while it runs with
//   curl -X PUT -H 'Authorization: Bearer dev' -d '{"config":"blocked"}' http://127.0.0.1:9791/mock
// where config is ok (a profile loaded), none (no profile: pass-through),
// error (the last update failed, the old version runs) or blocked (the first
// load failed: everything refused, system proxy and TUN held back).
//
// System proxy and strict mode, through the same /mock call:
//   {"sysHeld":true}          another program holds Wi-Fi's proxy: enabling
//                             answers 409 until forced
//   {"sysPartial":true}       one service no longer points at Ferry
//   {"strictFail":true}       pf does not act on the rules (not in effect)
//   {"strictStartFail":true}  strict mode cannot be set up: TUN does not start
//
// Per-feature state (`features` in /ferry/status: off, running, effective,
// degraded, failed, recovering), derived from the above like the core does,
// plus:
//   {"tunRetry":true}         TUN cannot start (no network) and is retried
//   {"tunRoutesMissing":true} a TUN route is no longer on the device
//   {"serviceBroken":true}    the service is installed but does not answer
//   {"mixedConflict":true}    the mixed port could not be bound
//   {"features":{"dns":"failed","tun":null}}  force a feature into a state
//                             (canned reason), null to stop forcing it;
//                             {"features":null} stops forcing all
//   {"preset":"good"}         everything as it should be: profile without
//                             failing groups, providers, DNS findings
//   {"conns":1500}            keep about that many live connections (0: the
//                             usual few dozen); also MOCK_CONNS=1500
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
  config: ['ok', 'none', 'error', 'blocked'].includes(process.env.MOCK_CONFIG) ? process.env.MOCK_CONFIG : 'ok',
  held: { sysProxy: false, tun: false },
  // The profile's dns.ipv6-policy.
  ipv6: ['proxy', 'direct', 'suppress-aaaa', 'block'].includes(process.env.MOCK_IPV6) ? process.env.MOCK_IPV6 : 'suppress-aaaa',
  refused: 0,
  // System proxy as the system has it.
  sysHeld: false, // another program holds Wi-Fi
  sysForced: false, // ... and Ferry took it over anyway
  sysPartial: false,
  // Strict mode.
  strict: { enabled: false, apps: [], targets: [] },
  strictFail: false,
  strictStartFail: false,
  strictLeftover: false,
  // Per-feature state.
  sysError: null, // why the last enable failed (a 409, say)
  sysEnabledAt: 0, // read back a few seconds after enabling, like the core's check,
  sysReadAt: 0, // ... or at once when the GUI asks for the real state
  tunStartedAt: 0,
  tunRetry: false,
  tunRoutesMissing: false,
  serviceBroken: false,
  mixedConflict: false,
  good: false, // preset: hide the profile's deliberately broken parts
};
const forced = {}; // feature -> state, through /mock
// The sockets the mock's "socket tables" hold that strict mode could steer.
const steerable = [
  { program: 'zoom.us', proto: 'udp', local: '192.168.1.20:49980' },
  { program: 'zoom.us', proto: 'udp', local: '192.168.1.20:49981' },
  { program: 'zoom.us', proto: 'tcp', local: '192.168.1.20:52214' },
  { program: 'Google Chrome Helper', proto: 'udp', local: '192.168.1.20:61234' },
  { program: 'Telegram', proto: 'udp', local: '192.168.1.20:58000' },
];
const BLOCKED_REASON = '启动时订阅没能载入（下载到的是一个网页，不是 Clash 配置：服务器可能要求登录，或者订阅已过期）';
const LOAD_ERROR = { profile: 'p1', message: '订阅更新失败：下载到的内容不是 Clash 配置（YAML 第 1 行解析失败）', time: new Date(Date.now() - 20 * 60e3).toISOString() };
const blocked = () => runtime.config === 'blocked';

const proxies = {};
const appExits = { claude: null, skydive: null, udpTarget: null };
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
      // Some servers have an IPv6 entry too.
      if (i % 2 === 0) proxies[name].pool.push(`2001:db8::${i.toString(16)}`);
    }
    nodeNames.push(name);
  }
}
// The German servers are down: every test fails.
for (const name of nodeNames.filter((n) => n.startsWith('德国'))) proxies[name].dead = true;
proxies.DIRECT = { name: 'DIRECT', type: 'Direct', udp: true, history: [], base: 8 };
proxies.REJECT = { name: 'REJECT', type: 'Reject', udp: true, history: [], base: 0 };

// What the profile declares but Ferry cannot build: never routed through.
const unavailable = {};
for (let i = 1; i <= 3; i++) {
  unavailable[`香港 Hy2 0${i}`] = 'hysteria2 协议或它的某个选项暂不支持（unsupported proxy type "hysteria2"）';
}
unavailable['日本 Tuic 01'] = 'tuic 协议或它的某个选项暂不支持（unsupported proxy type "tuic"）';
unavailable['链式中转'] = '代理组类型 relay 暂不支持';

const byRegion = (r) => nodeNames.filter((n) => n.startsWith(r));
/** `listed` is the profile's member list; unusable names are kept apart, with the reason. */
const group = (name, type, listed, now, onFailure) => {
  const all = listed.filter((m) => !unavailable[m]);
  const gone = listed.filter((m) => unavailable[m]).map((m) => ({ name: m, reason: unavailable[m] }));
  proxies[name] = {
    name, type, udp: true, history: [], all, unavailable: gone, now: now ?? all[0] ?? '',
    onFailure: onFailure ?? 'reject', onFailureFrom: onFailure ? 'profile' : 'default', rr: 0,
  };
};
group('自动选择', 'URLTest', [...nodeNames]);
group('故障转移', 'Fallback', [...byRegion('香港'), ...byRegion('日本')]);
group('负载均衡', 'LoadBalance', byRegion('新加坡'));
group('节点选择', 'Selector', ['自动选择', '故障转移', '负载均衡', 'DIRECT', ...nodeNames], '自动选择');
group('流媒体', 'Selector', ['节点选择', ...byRegion('香港'), ...byRegion('新加坡'), ...byRegion('美国')]);
group('AI 服务', 'Selector', ['节点选择', ...byRegion('美国'), ...byRegion('日本')], byRegion('美国')[0]);
// Every member unsupported: empty, refuses.
group('Hysteria 专线', 'Selector', Object.keys(unavailable).filter((n) => n.includes('Hy2')));
// Every member dead: refuses by default ...
group('德国自动', 'URLTest', byRegion('德国'));
// ... unless the profile says `on-failure: direct`.
group('欧洲备用', 'Fallback', [...byRegion('德国'), '日本 Tuic 01'], undefined, 'direct');
// Stuck on a member that fails: refuses until another member is chosen.
group('游戏', 'Selector', ['Hysteria 专线', '节点选择', 'DIRECT'], 'Hysteria 专线');
// The saved choice is gone (a provider update removed it): the group stands
// in with its first member, a proxy, and says so ...
group('学术', 'Selector', [...byRegion('日本'), 'DIRECT']);
proxies['学术'].wanted = { name: '日本 IEPL 09', reason: '上次选中的节点已经不是这个组的成员，可能被节点集更新移除或改名，或被筛选条件排除了' };
// ... and where the only thing left to stand in is DIRECT, the group stays
// on the missing name and waits for the user.
group('下载', 'Selector', ['DIRECT', ...byRegion('新加坡')], '新加坡 旧 03');
proxies['下载'].wanted = { name: '新加坡 旧 03', reason: proxies['学术'].wanted.reason };
proxies['下载'].held = true;
proxies['下载'].unavailable.push({ ...proxies['下载'].wanted });
group('广告拦截', 'Selector', ['REJECT', 'DIRECT']);
group('漏网之鱼', 'Selector', ['节点选择', 'DIRECT']);
const groupOrder = ['节点选择', '自动选择', '故障转移', '负载均衡', '流媒体', 'AI 服务', 'Hysteria 专线', '德国自动', '欧洲备用', '游戏', '学术', '下载', '广告拦截', '漏网之鱼'];
group('GLOBAL', 'Selector', ['DIRECT', 'REJECT', ...groupOrder, ...nodeNames], '节点选择');

/**
 * Where a policy name leads, as the core decides it: { node, chain, fallback }
 * or { failure: { kind, at, reason } }. Nothing becomes DIRECT on its own.
 */
function route(name, depth = 0) {
  const p = proxies[name];
  if (!p) {
    return unavailable[name]
      ? { failure: { kind: 'unavailable', at: name, reason: `${name} 不可用：${unavailable[name]}` } }
      : { failure: { kind: 'missing', at: name, reason: `策略 ${name} 不存在` } };
  }
  if (!p.all) return { node: name, chain: [name] };
  if (depth >= 16) return { failure: { kind: 'loop', at: name, reason: `代理组 ${name} 嵌套太深或互相引用` } };
  const chosen = choose(p, depth);
  if (!chosen.failure) return { ...chosen, chain: [...chosen.chain, name] };
  if (p.onFailure === 'direct') return { node: 'DIRECT', chain: ['DIRECT', name], fallback: chosen.failure };
  return chosen;
}
function emptyFailure(g) {
  let reason = `代理组 ${g.name} 没有成员`;
  if (g.all.length) reason = `代理组 ${g.name} 的成员都走不通`;
  else if (g.unavailable.length) {
    const [first] = g.unavailable;
    const more = g.unavailable.length > 1 ? ` 等 ${g.unavailable.length} 个` : '';
    reason = `代理组 ${g.name} 没有可用成员：${first.name}${more}不可用（${first.reason}）`;
  }
  return { failure: { kind: 'empty', at: g.name, reason } };
}
function choose(g, depth) {
  if (g.type === 'Selector') {
    if (!g.all.length) return emptyFailure(g);
    // Left on a name that is not a member: never looked up among the nodes.
    if (g.held) {
      return { failure: { kind: 'needs-choice', at: g.name, reason: `代理组 ${g.name} 停在 ${g.now} 上，但它用不了：${g.wanted?.reason ?? '不是这个代理组的可用成员'}。剩下能用的只有直连，直连需要你自己选` } };
    }
    const inner = route(g.now, depth + 1);
    if (inner.failure) {
      return { failure: { kind: 'member-failed', at: g.name, reason: `代理组 ${g.name} 当前选中的 ${g.now} 走不通（${inner.failure.reason}）` } };
    }
    // Standing in for the member that was asked for: not by a direct connection.
    if (g.wanted && proxies[inner.node].type === 'Direct') {
      return { failure: { kind: 'needs-choice', at: g.name, reason: `代理组 ${g.name} 原本该用 ${g.wanted.name}，但它用不了：${g.wanted.reason}。顶替它的 ${g.now} 现在通向直连，直连需要你自己选` } };
    }
    return inner;
  }
  let order = g.all;
  if (g.type === 'URLTest') order = [g.now, ...g.all.filter((m) => m !== g.now)];
  if (g.type === 'LoadBalance' && g.all.length) {
    const start = g.rr++ % g.all.length;
    order = [...g.all.slice(start), ...g.all.slice(0, start)];
  }
  let dead = 0;
  for (const member of order) {
    const r = route(member, depth + 1);
    if (r.failure) continue;
    const last = proxies[r.node].history.at(-1);
    if (last && last.delay === 0) dead++;
    else return r;
  }
  if (!dead) return emptyFailure(g);
  return { failure: { kind: 'all-dead', at: g.name, reason: `代理组 ${g.name} 的 ${dead} 个可用成员测速全部失败` } };
}
function groupStatus(g) {
  const r = route(g.name);
  // The member that was asked for and is not in use, as the core reports it.
  const wanted = { wanted: g.wanted?.name ?? null, wantedReason: g.wanted?.reason ?? null };
  if (r.failure) return { state: r.failure.kind, reason: r.failure.reason, exit: 'REJECT', exitByPolicy: false, now: g.now, ...wanted };
  if (r.fallback) {
    const state = r.fallback.at === g.name ? r.fallback.kind : 'member-failed';
    return { state, reason: `${r.fallback.reason}；按代理组 ${r.fallback.at} 的失败策略改为直连`, exit: 'DIRECT', exitByPolicy: true, now: g.now, ...wanted };
  }
  const now = r.chain.at(-2) ?? g.now;
  const reason = g.wanted ? `原本该用 ${g.wanted.name}，但它用不了：${g.wanted.reason}。现在由 ${now} 顶替，可以在这里重新选择` : null;
  return { state: 'ok', reason, exit: r.node, exitByPolicy: false, now, ...wanted };
}
/** The target of a rule, when it can never be carried out. */
function targetProblem(target) {
  if (proxies[target]) return null;
  return unavailable[target] ? `${target} 不可用：${unavailable[target]}` : `策略 ${target} 不存在`;
}

function measure(name) {
  const p = proxies[name];
  if (!p) return 0;
  if (p.all) {
    const r = route(name);
    return r.failure ? 0 : measure(r.node);
  }
  if (p.type === 'Reject') return 0;
  let delay = p.dead || Math.random() < 0.08 ? 0 : Math.round(p.base * rand(0.8, 1.9) + rand(0, 25));
  if (p.pool && !p.dead) delay = measureAddresses(p);
  p.history.push({ time: new Date().toISOString(), delay });
  if (p.history.length > 10) p.history.shift();
  return delay;
}
/**
 * Roughly what the core's address book does (ferry-common net/quality.rs):
 * each address keeps a smoothed delay, jitter and a decaying success ratio;
 * the address in use changes only when another is clearly better twice in a
 * row, or at once when it fails.
 */
function measureAddresses(p) {
  const now = new Date().toISOString();
  p.book ??= { chosen: null, choice: 'none', previous: null, challenger: null, addrs: {} };
  const book = p.book;
  p.pool.forEach((ip, k) => {
    const a = (book.addrs[ip] ??= { avg: null, jitter: 0, ok: 0, total: 0, fails: 0, history: [], quality: rand(0.8, 2.4), loss: k === 1 ? 0.35 : 0.05 });
    const d = Math.random() < a.loss ? 0 : Math.round(p.base * a.quality * rand(0.9, 1.2) + rand(0, 15));
    a.ok *= 0.75; a.total = a.total * 0.75 + 1;
    if (d) {
      a.ok += 1; a.fails = 0;
      if (a.avg == null) a.avg = d;
      else { a.jitter += 0.25 * (Math.abs(d - a.avg) - a.jitter); a.avg += 0.4 * (d - a.avg); }
    } else a.fails += 1;
    a.history.push({ time: now, delay: d });
    if (a.history.length > 10) a.history.shift();
  });
  const score = (a) => {
    if (a.avg == null) return null;
    const s = Math.max((a.ok + 0.9) / (a.total + 1), 0.05);
    return (a.avg + a.jitter) / s + (1 - s) * 500;
  };
  const working = (a) => a.avg != null && a.fails === 0;
  const ranked = p.pool.slice().sort((x, y) => {
    const [a, b] = [book.addrs[x], book.addrs[y]];
    if (working(a) !== working(b)) return working(a) ? -1 : 1;
    return (score(a) ?? 1e9) - (score(b) ?? 1e9);
  });
  const best = ranked[0];
  const cur = book.chosen;
  if (!working(book.addrs[best])) {
    // nothing works: keep what there is
  } else if (!cur) {
    Object.assign(book, { chosen: best, choice: 'best', challenger: null });
  } else if (cur === best) {
    if (!['switched', 'failover'].includes(book.choice)) book.choice = 'best';
    book.challenger = null;
  } else if (!working(book.addrs[cur])) {
    Object.assign(book, { chosen: best, choice: 'failover', previous: cur, challenger: null });
  } else {
    const [c, b] = [score(book.addrs[cur]), score(book.addrs[best])];
    if (b <= c * 0.85 && c - b >= 15) {
      const n = book.challenger?.[0] === best ? book.challenger[1] + 1 : 1;
      if (n >= 2) Object.assign(book, { chosen: best, choice: 'switched', previous: cur, challenger: null });
      else Object.assign(book, { choice: 'holding', challenger: [best, n] });
    } else Object.assign(book, { choice: 'kept', challenger: null });
  }
  const order = book.chosen ? [book.chosen, ...ranked.filter((ip) => ip !== book.chosen)] : ranked;
  const round1 = (x) => (x == null ? null : Math.round(x * 10) / 10);
  p.addresses = order.map((ip) => {
    const a = book.addrs[ip];
    const last = a.history.at(-1);
    return {
      ip, family: ip.includes(':') ? 6 : 4, inUse: ip === book.chosen,
      delay: last ? last.delay : null, lastTest: last?.time ?? null,
      avgDelay: round1(a.avg), jitter: a.avg == null ? null : round1(a.jitter),
      successRate: Math.round(((a.ok + 0.9) / (a.total + 1)) * 1000) / 1000, score: round1(score(a)),
      working: working(a), testFailures: a.fails, connectFailures: 0, connectMs: null, stale: false,
      ttl: 240, history: a.history,
    };
  });
  p.address = book.chosen;
  p.addressChoice = book.chosen ? book.choice : 'none';
  const parts = (ip) => {
    const a = book.addrs[ip];
    return a?.avg == null ? '' : `（平均 ${Math.round(a.avg)} ms，抖动 ${Math.round(a.jitter)} ms，成功率 ${Math.round(((a.ok + 0.9) / (a.total + 1)) * 100)}%）`;
  };
  p.addressReason = {
    none: '还没有测速或连接，按 DNS 返回的顺序尝试',
    best: `综合评分最好${parts(book.chosen)}`,
    kept: `${ranked.find((ip) => ip !== book.chosen)} 评分略好，但没有好出 15% 且 15 ms 以上，不切换；当前${parts(book.chosen)}`,
    holding: `${book.challenger?.[0]} 已连续 ${book.challenger?.[1]} 次测速明显更好，再保持 ${2 - (book.challenger?.[1] ?? 0)} 次才切换；当前${parts(book.chosen)}`,
    switched: `连续 2 次测速明显好于 ${book.previous}，已切换过来${parts(book.chosen)}`,
    failover: `${book.previous} 测速或连接失败，已改用这个能用的地址${parts(book.chosen)}`,
  }[p.addressChoice];
  const inUse = p.addresses.find((a) => a.inUse);
  return inUse?.delay || Math.max(0, ...p.addresses.map((a) => a.delay || 0)) || 0;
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
  // Rules whose target cannot be used: in force, and they refuse.
  rules.unshift({ type: 'DOMAIN-SUFFIX', payload: 'steampowered.com', proxy: '游戏' });
  rules.unshift({ type: 'DOMAIN-SUFFIX', payload: 'relay.example', proxy: '链式中转' });
  rules.unshift({ type: 'DOMAIN', payload: 'hk-only.example', proxy: '香港 Hy2 01' });
  rules.push({ type: 'IP-CIDR', payload: '192.168.0.0/16', proxy: 'DIRECT' });
  rules.push({ type: 'IP-CIDR', payload: '10.0.0.0/8', proxy: 'DIRECT' });
  rules.push({ type: 'GEOIP', payload: 'CN', proxy: 'DIRECT' });
  rules.push({ type: 'MATCH', payload: '', proxy: '漏网之鱼' });
}

// ---- proxy providers of the active profile, as /ferry/providers reports them
const ago = (ms) => new Date(Date.now() - ms).toISOString();
const ahead = (ms) => new Date(Date.now() + ms).toISOString();
const providers = [
  {
    name: '机场节点', type: 'http', url: 'https://sub.example.com/nodes?token=mock', interval: 3600, source: 'cache',
    updatedAt: ago(40 * 60e3), nodes: nodeNames.slice(0, 12), usable: 12, unavailable: [], loadError: null,
    lastAttempt: ago(40 * 60e3), lastError: null, updating: false, nextUpdate: ahead(20 * 60e3),
    healthCheck: { url: 'https://www.gstatic.com/generate_204', interval: 300, lazy: true, expectedStatus: '204', lastRun: ago(3 * 60e3) },
  },
  {
    name: '备用节点集', type: 'http', url: 'https://backup.example.net/provider.yaml', interval: 86400, source: 'none',
    updatedAt: null, nodes: [], usable: 0, unavailable: [],
    loadError: '首次下载失败：直连下载失败（服务器返回 404 Not Found），经代理下载也失败（服务器返回 404 Not Found）',
    lastAttempt: ago(5 * 60e3), lastError: '下载失败：直连下载失败（服务器返回 404 Not Found）', updating: false, nextUpdate: ahead(4 * 60e3),
    healthCheck: null,
  },
  {
    name: '自建', type: 'inline', url: null, interval: 0, source: 'inline', updatedAt: null,
    nodes: ['香港 Hy2 01', '日本 Tuic 01'], usable: 0,
    unavailable: [{ name: '香港 Hy2 01', reason: unavailable['香港 Hy2 01'] }, { name: '日本 Tuic 01', reason: unavailable['日本 Tuic 01'] }],
    loadError: null, lastAttempt: null, lastError: null, updating: false, nextUpdate: null, healthCheck: null,
  },
];

let profiles = [
  { id: 'p1', name: '主力订阅', url: 'https://sub.example.com/api/v1/client/subscribe?token=mock', updatedAt: new Date(Date.now() - 3 * 3600e3).toISOString(), nodeCount: nodeNames.length, active: true, updateIntervalHours: 12, usage: { upload: 3.2 * 2 ** 30, download: 61.5 * 2 ** 30, total: 200 * 2 ** 30, expire: Math.floor(Date.now() / 1000) + 41 * 86400 } },
  { id: 'p2', name: '备用线路', url: 'https://backup.example.net/link/mock', updatedAt: new Date(Date.now() - 6 * 86400e3).toISOString(), nodeCount: 18, active: false, usage: { upload: 1.1 * 2 ** 30, download: 46.8 * 2 ** 30, total: 50 * 2 ** 30, expire: Math.floor(Date.now() / 1000) + 5 * 86400 } },
  { id: 'p3', name: '自建节点', url: null, updatedAt: new Date(Date.now() - 40 * 86400e3).toISOString(), nodeCount: 2, active: false },
];

// 备用线路 has an update the automatic update held back, as the core lists it.
profiles[1].held = {
  at: new Date(Date.now() - 5 * 3600e3).toISOString(),
  nodeCount: 21,
  fingerprint: 'mock',
  reasons: [
    { severity: 'warning', category: 'direct', item: '13.10', message: '代理组 自动选择 是自动测速组，成员里有直连（DIRECT）：它可能自己选中直连', location: 'proxy-groups › 自动选择', new: true, risk: true },
    { severity: 'warning', category: 'cycles', item: '13.7', message: '代理组 欧洲备用 和 德国自动 互相引用（可能经过其他代理组），已把 德国自动 从 欧洲备用 的成员里去掉', location: 'proxy-groups › 欧洲备用', new: true, risk: true },
  ],
};

const hosts = ['www.google.com', 'api.github.com', 'i.ytimg.com', 'chat.openai.com', 'www.bilibili.com', 'gateway.icloud.com', 'api.telegram.org', 'cdn.jsdelivr.net', 'www.netflix.com', 'update.code.visualstudio.com', 'mtalk.google.com', 'registry.npmjs.org', 'static.rust-lang.org', 'www.taobao.com'];
const processes = ['Safari', 'Google Chrome', 'Google Chrome Helper', 'Code Helper', 'Telegram', 'zoom.us', 'cargo', 'git', 'Skydive', ''];
let customRules = [];
const customParts = (line) => line.split(',').map((s) => s.trim());
const customOk = (line) => customParts(line).length >= 3;
/** Like the core: lines that cannot be read, then rules whose policy cannot be used. */
const customProblems = () => [
  ...customRules.filter((l) => !customOk(l)).map((l) => `${l}（看不懂这条规则）`),
  ...customRules.filter(customOk).flatMap((l) => {
    const problem = targetProblem(customParts(l)[2]);
    return problem ? [`${l}（${problem}，命中的连接会被拒绝）`] : [];
  }),
];
// The profile's `listeners:` as the core reports them, one of each state.
const LISTENERS_AT = new Date().toISOString();
const listenerSpecs = [
  { name: '办公', type: 'mixed', listen: '', port: 18101, proxy: '节点选择', users: 1, udp: true, warnings: [] },
  { name: '局域网共享', type: 'socks', listen: '0.0.0.0', port: 18102, proxy: null, users: 0, udp: true, warnings: [] },
  { name: '仅 HTTP', type: 'http', listen: '', port: 7890, proxy: 'AI 服务', users: 0, udp: false, warnings: [] },
  { name: '旧节点', type: 'mixed', listen: '', port: 18104, proxy: '香港 03', users: 0, udp: true, warnings: [], problem: '没有名为 香港 03 的节点或代理组' },
  { name: '透明代理', type: 'tproxy', listen: '', port: 18105, proxy: null, users: 0, udp: true, warnings: [], unsupported: '暂不支持 tproxy 类型的监听器，只支持 http、socks、mixed' },
  { name: '专用出口', type: 'http', listen: '', port: 18080, proxy: null, users: 0, udp: false, warnings: [], unsupported: 'proxy 要写成一个节点或策略组的名字，现在是列表；为了不让这个端口的流量按规则走到别处，它没有启动' },
];
const listenerSwitch = {}; // name -> true | false (the user's choice)
let listeners = [];
function computeListeners() {
  const lan = !!configs['allow-lan'];
  listeners = listenerSpecs.map((spec, i) => {
    const byUser = listenerSwitch[spec.name] ?? null;
    const enabled = byUser ?? true;
    const warnings = [...spec.warnings];
    let ip = '127.0.0.1';
    if (spec.listen && spec.listen !== '127.0.0.1') {
      if (lan) ip = spec.listen;
      else warnings.push(`配置要监听 ${spec.listen}，但「允许局域网连接」没有打开，所以只监听本机地址 127.0.0.1`);
      if (lan && !spec.users) warnings.push(`监听在 ${spec.listen} 上且没有设置用户名和密码：局域网里的任何设备都能通过它上网`);
    }
    const base = {
      name: spec.name, type: spec.type, listen: spec.listen, port: spec.port, address: null, proxy: spec.proxy, users: spec.users,
      udp: spec.type !== 'http' && spec.udp, enabled, enabledByUser: byUser, state: 'running', error: null, warnings,
      since: null, instance: null, connections: 0, proxyProblem: null,
    };
    if (spec.unsupported) return { ...base, state: 'unsupported', error: spec.unsupported, warnings: spec.warnings };
    if (!enabled) return { ...base, state: 'disabled', error: '已停用', warnings: spec.warnings };
    if (spec.port === configs['mixed-port']) return { ...base, state: 'conflict', error: `端口 ${spec.port} 是混合端口，已被占用` };
    return {
      ...base, address: `${ip}:${spec.port}`, since: LISTENERS_AT, instance: i + 1, proxyProblem: spec.problem || null,
      connections: connections.filter((c) => c.metadata.inboundName === spec.name).length,
    };
  });
  return listeners;
}
let connections = [];
const totals = { up: 0, down: 0 };
const traffic = { up: 0, down: 0 };

function resolveChain(name) {
  const r = route(name);
  return r.failure ? null : r.chain; // leaf first, like Clash
}
/** Who is behind a connection, with the states the core reports (8.8). */
const PROCESS_PATHS = {
  cargo: '/Users/dev/.cargo/bin/cargo', git: '/usr/bin/git',
  'Google Chrome Helper': '/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Framework.framework/Versions/131.0.6778.86/Helpers/Google Chrome Helper.app/Contents/MacOS/Google Chrome Helper',
  'Code Helper': '/Applications/Visual Studio Code.app/Contents/Frameworks/Code Helper.app/Contents/MacOS/Code Helper',
};
const PIDS = Object.fromEntries(processes.filter(Boolean).map((name, i) => [name, 410 + i * 977]));
function processFields() {
  const name = pick(processes);
  const none = { process: '', processPath: '', processOrigin: '', processOriginPath: '', processCandidates: [], processPid: null };
  if (name) {
    const origin = name === 'Google Chrome Helper' && Math.random() < 0.3 ? { processOrigin: 'Google Chrome', processOriginPath: '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome' } : {};
    return { ...none, process: name, processState: 'ok', processPid: PIDS[name], processPath: PROCESS_PATHS[name] || `/Applications/${name}.app/Contents/MacOS/${name}`, ...origin };
  }
  const roll = Math.random();
  if (roll < 0.45) return { ...none, processState: 'unknown' };
  if (roll < 0.75) return { ...none, processState: 'ambiguous', processCandidates: ['Discord Helper (5112)', 'node (6230)'] };
  if (roll < 0.9) return { ...none, process: 'mDNSResponder', processState: 'denied', processPid: 187 };
  return { ...none, processState: 'skipped' };
}
const randIp = () => `${randInt(1, 223)}.${randInt(0, 255)}.${randInt(0, 255)}.${randInt(1, 254)}`;
const hostPort = (ip, port) => (String(ip).includes(':') ? `[${ip}]:${port}` : `${ip}:${port}`);
/** Where the way out of a connection was dialled, as the core reports it (12.11). */
function entryOf(node, destinationIP, port, udp) {
  if (node === 'DIRECT') return udp ? '' : hostPort(destinationIP || randIp(), port);
  const p = proxies[node];
  if (!p) return '';
  const ip = p.pool ? pick(p.pool) : `198.51.100.${(nodeNames.indexOf(node) * 13) % 250 + 1}`;
  return hostPort(ip, p.type === 'Shadowsocks' ? 8388 : 443);
}
function newConnection() {
  const host = pick(hosts);
  const udp = Math.random() < 0.15;
  const direct = /bilibili|taobao|icloud/.test(host);
  const viaTun = runtime.tun.running;
  const viaListener = !viaTun && Math.random() < 0.15 ? listeners.find((l) => l.state === 'running' && l.proxy && !l.proxyProblem) : null;
  const chains = viaListener ? resolveChain(viaListener.proxy)
    : direct ? ['DIRECT'] : resolveChain(/openai/.test(host) ? 'AI 服务' : /netflix|ytimg/.test(host) ? '流媒体' : '节点选择');
  if (!chains) return null; // refused: never shows up as a connection
  const listenerFields = viaListener ? { inboundName: viaListener.name, specialProxy: viaListener.proxy } : { inboundName: '', specialProxy: '' };
  // Under TUN a few sockets come in by strict mode's pf rule, from the
  // physical interface's address rather than the tunnel's.
  const steered = viaTun && runtime.strict.enabled && Math.random() < 0.3;
  const v6 = viaTun && !steered && Math.random() < 0.12;
  const sniffed = viaTun && Math.random() < 0.2;
  const port = udp ? '443' : pick(['443', '443', '443', '80']);
  const fake = v6 ? `fdfe:dcba:9876::${randInt(2, 4000).toString(16)}` : `198.18.${randInt(0, 3)}.${randInt(2, 250)}`;
  const destinationIP = direct ? randIp() : sniffed ? randIp() : '';
  const fields = processFields();
  const type = viaTun ? 'Tun' : pick(['HTTP', 'Socks5']);
  const phase = Math.random() < 0.03 ? 'connecting' : 'open';
  return {
    id: randomUUID(),
    metadata: {
      network: udp ? 'udp' : 'tcp',
      type,
      ipVersion: viaTun ? (v6 ? 'IPv6' : 'IPv4') : direct ? 'IPv4' : '',
      sourceIP: viaTun ? (steered ? '192.168.1.23' : v6 ? 'fdfe:dcba:9876::1' : '198.18.0.1') : '127.0.0.1',
      sourcePort: String(randInt(49152, 65535)),
      destinationIP,
      destinationPort: port,
      host: sniffed ? '' : host,
      ...fields,
      ...listenerFields,
      sniffHost: sniffed ? host : '',
      takeover: viaTun ? (steered ? 'tun-strict' : 'tun') : viaListener ? 'listener' : 'mixed',
      inboundAddress: viaTun ? '' : viaListener ? viaListener.address : `127.0.0.1:${configs['mixed-port']}`,
      controlSource: udp && type === 'Socks5' ? `127.0.0.1:${randInt(49152, 65535)}` : '',
      originalDestination: viaTun ? hostPort(sniffed ? destinationIP : fake, port) : `${host}:${port}`,
      remoteDestination: phase === 'open' ? entryOf(chains[0], destinationIP, port, udp) : '',
      remoteReused: phase === 'open' && chains[0] !== 'DIRECT' && Math.random() < 0.4,
      phase,
      fallback: chains[0] === 'DIRECT' && chains.length > 1 && chains.includes('欧洲备用') ? '欧洲备用 的成员都测不通' : '',
    },
    upload: 0,
    download: 0,
    start: new Date().toISOString(),
    chains,
    rule: viaListener ? 'Listener' : direct ? 'GEOIP' : 'DOMAIN-SUFFIX',
    rulePayload: viaListener ? viaListener.name : direct ? 'CN' : host.split('.').slice(-2).join('.'),
    association: udp ? randomUUID() : null,
  };
}
computeListeners();
for (let i = 0; i < 14; i++) connections.push(newConnection());
connections = connections.filter(Boolean);

// ---- ended connections (12.15), like GET /ferry/connections/closed --------
// The core keeps 250 closed, 200 failed or refused and 50 rejected.
const ENDED_MAX = { closed: 250, failed: 200, rejected: 50 };
const shelfOf = (outcome) => (['failed', 'refused'].includes(outcome) ? 'failed' : outcome === 'rejected' ? 'rejected' : 'closed');
let ended = [];
function endConnection(c, outcome, reason = '') {
  ended.push({ ...c, end: new Date().toISOString(), outcome, reason });
  for (const shelf of Object.keys(ENDED_MAX)) {
    const on = ended.filter((e) => shelfOf(e.outcome) === shelf);
    if (on.length > ENDED_MAX[shelf]) {
      const drop = new Set(on.slice(0, on.length - ENDED_MAX[shelf]));
      ended = ended.filter((e) => !drop.has(e));
    }
  }
}
/** A connection that never got going: refused, rejected or failed to dial. */
function failedConnection() {
  const c = newConnection();
  if (!c) return;
  const roll = Math.random();
  const meta = { ...c.metadata, remoteDestination: '', remoteReused: false, phase: 'connecting' };
  const to = (host) => ({ ...meta, host, sniffHost: '', originalDestination: meta.type === 'Tun' ? meta.originalDestination : `${host}:${meta.destinationPort}` });
  if (roll < 0.35) {
    endConnection({ ...c, metadata: to('store.steampowered.com'), chains: ['游戏'], rule: 'DOMAIN-SUFFIX', rulePayload: 'steampowered.com' }, 'refused',
      groupStatus(proxies['游戏']).reason || '游戏 当前选中的成员不可用');
  } else if (roll < 0.6) {
    endConnection({ ...c, metadata: to(pick(['ads.example.com', 'tracker.example.net', 'telemetry.example.org'])), chains: ['REJECT', '广告拦截'], rule: 'GEOSITE', rulePayload: 'category-ads-all' }, 'rejected', '规则把它交给了 REJECT');
  } else if (roll < 0.8) {
    endConnection({ ...c, metadata: meta }, 'failed', pick([
      `经 ${c.chains[0]} 连接失败：Connection refused (os error 61)`,
      `经 ${c.chains[0]} 连接超时：10 秒内没有建立`,
      `经 ${c.chains[0]} 连接失败：TLS handshake failed: invalid peer certificate: UnknownIssuer`,
    ]));
  } else if (roll < 0.9) {
    endConnection({ ...c, metadata: { ...meta, host: '', sniffHost: '', destinationIP: '', type: 'Tun', takeover: 'tun', inboundAddress: '', inboundName: '', specialProxy: '', controlSource: '', sourceIP: '198.18.0.1', ipVersion: 'IPv4', originalDestination: '198.18.3.77:443' }, chains: [], rule: '', rulePayload: '' }, 'refused',
      '目标是已过期的假地址（fake-ip），查不到它代表哪个域名；程序重新解析域名后即可连接');
  } else {
    endConnection({ ...c, metadata: to('unlisted.example'), chains: [], rule: '', rulePayload: '' }, 'refused', '没有规则匹配，配置里也没有兜底的 MATCH 规则');
  }
}
for (let i = 0; i < 40; i++) failedConnection();
/** How many live connections the mock keeps around (PUT /mock {"conns": n}). */
let connTarget = Number(process.env.MOCK_CONNS || 0);

const levels = ['debug', 'info', 'warning', 'error'];
function logLine() {
  if (blocked()) {
    runtime.refused++;
    return ['warning', `[TCP] 127.0.0.1:${randInt(49152, 65535)} → ${pick(hosts)}:443 已拒绝：没有可用的配置：${BLOCKED_REASON}`];
  }
  const c = newConnection();
  if (!c) return ['debug', '[TCP] 连接被拒绝'];
  const roll = Math.random();
  if (roll < 0.06) {
    runtime.refused++;
    return ['warning', `[TCP] 127.0.0.1:${randInt(49152, 65535)} → store.steampowered.com:443 已拒绝：${groupStatus(proxies['游戏']).reason}（规则 DOMAIN-SUFFIX(steampowered.com) → 游戏）`];
  }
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
  if (blocked()) connections = [];
  else for (let i = randInt(0, 3); i > 0; i--) connections.push(newConnection());
  connections = connections.filter(Boolean);
  if (connTarget > 0) {
    // A big table: top it up and let a few percent end each second.
    while (connections.length < connTarget) {
      const c = newConnection();
      if (!c) break;
      connections.push(c);
    }
  }
  const churn = connTarget > 0 ? 0.02 : 0.07;
  connections = connections.filter((c) => {
    if (Math.random() > churn) return true;
    const roll = Math.random();
    endConnection(c, roll < 0.1 ? 'error' : roll < 0.15 ? 'closedByRequest' : 'closed', roll < 0.1 ? '传输中断：Connection reset by peer (os error 54)' : roll < 0.15 ? '在界面里手动关闭' : '');
    return false;
  });
  const cap = Math.max(60, connTarget);
  if (connections.length > cap) connections.splice(0, connections.length - cap);
  if (!blocked() && Math.random() < 0.3) failedConnection();
  for (const c of connections) {
    if (c.metadata.phase === 'connecting' && Math.random() < 0.5) {
      c.metadata.phase = 'open';
      c.metadata.remoteDestination = entryOf(c.chains[0], c.metadata.destinationIP, c.metadata.destinationPort, c.metadata.network === 'udp');
    }
  }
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
  const { base, pool, dead, rr, book, held, wanted, ...view } = p;
  if (p.all) {
    Object.assign(view, groupStatus(p));
    const r = route(p.name);
    view.history = r.failure ? [] : proxies[r.node].history;
  }
  return view;
}
function unavailableView(name) {
  return { name, type: 'Unavailable', udp: false, history: [], state: 'unavailable', reason: unavailable[name] };
}
function setTun(enable) {
  if (!enable) runtime.held.tun = false;
  if (enable && blocked()) {
    runtime.held.tun = true;
    return `现在没有可用的配置（${BLOCKED_REASON}），TUN 模式先不开启；配置恢复后会自动开启`;
  }
  if (enable && !runtime.privileged) return '内核没有管理员权限，无法开启 TUN，请先安装服务';
  configs.tun.enable = enable;
  if (enable && runtime.strict.enabled && runtime.strictStartFail) {
    const message = '严格模式没能设置，TUN 没有开启：strict mode could not be applied: the main pf ruleset has no `anchor "com.apple/*"` line, so rules in com.apple/250.Ferry would never be looked at。可以在设置里关闭严格模式后单独开启 TUN';
    runtime.tun = { enabled: true, running: false, error: message };
    runtime.strictStartError = message;
    return message;
  }
  runtime.strictStartError = null;
  if (enable && runtime.tunRetry) {
    const message = 'TUN 启动失败：没有默认路由（网络还没有连上）';
    runtime.tun = { enabled: true, running: false, error: message };
    return message;
  }
  if (enable && !runtime.tun.running) runtime.tunStartedAt = Date.now();
  runtime.tun = enable ? { enabled: true, running: true, device: 'utun7' } : { enabled: false, running: false };
  return null;
}

// ---- strict mode, as the core reports it -----------------------------------

const ruleCount = (t) => ((t.proto === 'both' ? 2 : 1) * Math.max(1, t.networks.length) * Math.max(1, t.ports.length));
function strictTargetProblem(t) {
  if (!['tcp', 'udp', 'both'].includes(t.proto)) return `协议「${t.proto}」只能是 tcp、udp 或 both`;
  for (const n of t.networks) {
    const m = /^(\d{1,3}(?:\.\d{1,3}){3})(?:\/(\d{1,2}))?$/.exec(n);
    if (!m || m[1].split('.').some((x) => Number(x) > 255)) return n.includes(':') ? `「${n}」是 IPv6 地址；严格模式只处理 IPv4` : `「${n}」不是 IPv4 地址或网段（例如 20.0.0.0/8）`;
    if (m[2] !== undefined && Number(m[2]) > 32) return `「${n}」的前缀长度不是 0 到 32 的数`;
  }
  for (const p of t.ports) {
    const m = /^(\d+)(?:-(\d+))?$/.exec(p);
    const [lo, hi] = m ? [Number(m[1]), Number(m[2] ?? m[1])] : [0, 0];
    if (!m || lo < 1 || hi > 65535) return `「${p}」不是 1 到 65535 之间的端口`;
    if (lo > hi) return `端口范围「${p}」前面的数比后面的大`;
  }
  const anyNet = !t.networks.length || t.networks.some((n) => n.endsWith('/0'));
  if (anyNet && !t.ports.length) return '既没有限定网段也没有限定端口，会把所有流量都导入虚拟网卡，不能使用';
  return null;
}
function tidyScope(body) {
  const apps = [];
  for (const raw of body.apps || []) {
    const app = String(raw).trim();
    if (!app || apps.some((a) => a.toLowerCase() === app.toLowerCase())) continue;
    if (app.includes('/') && !app.startsWith('/')) return { error: `「${app}」：完整路径要以 / 开头；只写程序名时不要带 /` };
    apps.push(app);
  }
  const targets = [];
  for (const [i, raw] of (body.targets || []).entries()) {
    const clean = (list) => (list || []).map((x) => String(x).trim()).filter(Boolean);
    const t = { proto: String(raw.proto ?? 'both').trim().toLowerCase() || 'both', networks: clean(raw.networks), ports: clean(raw.ports) };
    const problem = strictTargetProblem(t);
    if (problem) return { error: `第 ${i + 1} 个目标：${problem}` };
    targets.push(t);
  }
  const rules = targets.reduce((sum, t) => sum + ruleCount(t), 0);
  if (rules > 256) return { error: `这些目标合起来要 ${rules} 条防火墙规则，最多 256 条；请合并网段或端口` };
  return { apps, targets };
}
function strictView() {
  const s = runtime.strict;
  const view = {
    enabled: s.enabled, inEffect: false, rules: 0, sockets: [], targets: [], skipped: [], error: null,
    apps: s.apps.length, targetCount: s.targets.length, leftover: runtime.strictLeftover && !runtime.tun.running,
    switchedOff: null, checkedAgo: null,
  };
  if (!s.enabled) return view;
  if (!runtime.tun.running) {
    view.error = runtime.strictStartError || null;
    return view;
  }
  const wanted = s.apps.map((a) => a.toLowerCase());
  view.sockets = steerable.filter((x) => wanted.includes(x.program.toLowerCase()));
  view.targets = s.targets.map((t) => `${t.proto === 'both' ? 'tcp+udp' : t.proto} to ${t.networks.join(',') || 'any'}${t.ports.length ? ` port ${t.ports.join(',')}` : ''}`);
  if (wanted.includes('zoom.us')) view.skipped.push('udp socket 169.254.12.3:50002: 169.254.12.3 is not the address of a physical interface');
  view.rules = view.sockets.length + s.targets.reduce((sum, t) => sum + ruleCount(t), 0);
  view.checkedAgo = (Math.floor((Date.now() - STARTED) / 1000)) % 5;
  if (runtime.strictFail) {
    view.error = 'pf is disabled (someone ran `pfctl -d`); it will be enabled again at the next check';
    view.rules = 0;
  } else {
    view.inEffect = true;
  }
  return view;
}

// ---- system proxy, as the system has it -----------------------------------

const SYS_SERVICES = ['Wi-Fi', 'USB 10/100/1000 LAN', 'Thunderbolt Bridge'];
function sysproxyView() {
  const port = configs['mixed-port'];
  const ours = `HTTP、HTTPS、SOCKS 代理都指向 127.0.0.1:${port}`;
  const services = SYS_SERVICES.map((service) => {
    if (service === 'Thunderbolt Bridge') return { service, state: 'disabled', detail: '', recorded: false };
    const heldHere = service === 'Wi-Fi' && runtime.sysHeld && !runtime.sysForced;
    if (heldHere) return { service, state: 'other', detail: 'HTTP 代理指向 10.0.0.2:3128', recorded: false };
    if (!runtime.sysProxy) return { service, state: 'off', detail: '', recorded: false };
    if (service === 'USB 10/100/1000 LAN' && runtime.sysPartial) {
      return { service, state: 'partial', detail: `HTTP 代理指向 127.0.0.1:${port}；SOCKS 代理被改成了 192.168.1.1:1080`, recorded: true };
    }
    return { service, state: 'ours', detail: ours, recorded: true };
  });
  return {
    record: runtime.sysProxy, holding: runtime.sysProxy, effective: runtime.sysProxy, services, pending: [], error: null,
    on: runtime.sysProxy, port,
  };
}
function setConfig(value) {
  const was = runtime.config;
  runtime.config = value;
  if (value === 'blocked') {
    // The takeover is held back, the wish kept.
    if (was !== 'blocked') {
      const held = { sysProxy: runtime.sysProxy, tun: !!runtime.tun.running };
      runtime.sysProxy = false;
      setTun(false);
      runtime.held = held;
    }
  } else {
    const held = runtime.held;
    runtime.held = { sysProxy: false, tun: false };
    if (held.sysProxy) {
      runtime.sysProxy = true;
      runtime.sysEnabledAt = Date.now();
    }
    if (held.tun) setTun(true);
  }
  profiles.forEach((p) => { p.active = value !== 'none' && p.id === 'p1'; });
}
// ---------------------------------------------------------------- DNS ----

const DNS_FINDINGS = [
  { code: 'enhanced-mode-ignored', message: 'DNS：enhanced-mode 只支持 fake-ip，这项设置不生效（enhanced-mode `redir-host` is not supported; Ferry\'s TUN mode always answers with fake addresses）', detail: 'enhanced-mode `redir-host` is not supported' },
  { code: 'domain-set-pending', message: 'DNS：nameserver-policy 等处用到的规则集还没有载入；载入前可能属于它的域名按 on-policy-unavailable 处理（默认不解析，也不发给别的服务器），载入后自动恢复（rule-set:cn-domains is not loaded yet; until it is, names it may hold are not resolved and not sent to other servers (on-policy-unavailable: reject)）', detail: 'rule-set:cn-domains is not loaded yet; until it is, names it may hold are not resolved and not sent to other servers (on-policy-unavailable: reject)' },
];
const dnsStats = { entries: 312, capacity: 4096, hits: 5821, staleHits: 0, misses: 940, insertions: 1180, negativeInsertions: 41, evictions: 0, expired: 220, coalesced: 63, upstreamQueries: 1003, networkChanges: 2 };
function dnsView() {
  dnsStats.hits += randInt(0, 30);
  dnsStats.misses += randInt(0, 5);
  dnsStats.upstreamQueries = dnsStats.misses + 63;
  const { networkChanges, ...main } = dnsStats;
  return {
    config: {
      nameserver: ['https://dns.alidns.com/dns-query', 'https://doh.pub/dns-query'],
      defaultNameserver: ['223.5.5.5', '119.29.29.29'],
      fallback: [],
      fallbackFilter: { geoip: true, geoipCode: 'CN', ipcidr: [], domain: [], geosite: [] },
      nameserverPolicy: [{ key: 'geosite:geolocation-!cn', servers: ['https://1.1.1.1/dns-query#节点选择'] }],
      proxyServerNameserver: ['223.5.5.5'],
      proxyServerNameserverPolicy: [],
      respectRules: false,
      fakeIpFilterMode: 'blacklist',
      fakeIpFilter: 27,
      preferIpv6: false,
      cache: { size: 4096, minTtl: 10, maxTtl: 3600, negativeTtl: 30 },
    },
    fakeIpRange: '198.18.0.1/16',
    fakeIpRange6: null,
    // The old field keeps the old word for the AAAA-only policy; `ipv6` says what it does.
    ipv6Policy: runtime.ipv6 === 'suppress-aaaa' ? 'disabled' : runtime.ipv6,
    ipv6: {
      mode: runtime.ipv6,
      aaaaSuppressed: runtime.ipv6 === 'suppress-aaaa' || runtime.ipv6 === 'block',
      tun: { proxy: 'capture', direct: 'capture', 'suppress-aaaa': 'untouched', block: 'block' }[runtime.ipv6],
      destinations: { proxy: 'rules', direct: 'direct', 'suppress-aaaa': 'rules', block: 'refused' }[runtime.ipv6],
    },
    findings: DNS_FINDINGS,
    error: null,
    stats: { main, proxyServer: { ...main, entries: 4, hits: 37, misses: 6, upstreamQueries: 6 }, fakeIpv4: 186, fakeIpv6: 0, networkChanges },
  };
}

// ---- per-feature state, as the core reports it (features.rs) ----------------

const fstate = (configured, state, reason = null, detail = null, checkedAgo = null) => ({ configured, state, reason, detail, checkedAgo });
const CANNED = {
  off: null,
  running: '已启动，但还没有从系统读回确认（模拟）',
  effective: null,
  degraded: '读回发现有一部分没有生效（模拟）',
  failed: '没能启动，需要处理（模拟）',
  recovering: '暂时不可用，Ferry 会自动重试（模拟）',
};
const secondsSince = (t) => Math.floor((Date.now() - t) / 1000);
const quoted = (list) => list.map((n) => `「${n}」`).join('、');
function features() {
  const out = {};
  const port = configs['mixed-port'];
  // Configuration.
  if (runtime.config === 'none') out.config = fstate(false, 'off', '还没有选择订阅：所有连接都直连');
  else if (blocked()) out.config = fstate(true, 'failed', `没有可用的配置，所有连接都会被拒绝：${BLOCKED_REASON}`);
  else {
    const problems = [];
    if (runtime.config === 'error') problems.push(`最近一次载入失败，仍在使用之前的配置：${LOAD_ERROR.message}`);
    if (!runtime.good) {
      const refusing = groupOrder.filter((g) => route(g).failure);
      const direct = groupOrder.filter((g) => route(g).fallback);
      if (refusing.length) problems.push(`代理组${quoted(refusing)}现在没有可用的节点，经过的连接会被拒绝`);
      if (direct.length) problems.push(`代理组${quoted(direct)}没有可用的节点，按失败策略改为直连`);
    }
    out.config = fstate(true, problems.length ? 'degraded' : 'effective', problems.join('；') || null, '内核正按这份配置分流');
  }
  // System proxy.
  const sys = runtime;
  if (sys.held.sysProxy && !sys.sysProxy) out.sysProxy = fstate(true, 'recovering', '现在没有可用的配置，接管系统代理只会让所有程序断网；配置恢复后自动开启');
  else if (!sys.sysProxy) out.sysProxy = sys.sysError ? fstate(true, 'failed', sys.sysError) : fstate(false, 'off');
  else if (sys.mixedConflict) out.sysProxy = fstate(true, 'failed', `系统代理指向的本地端口没有在监听，经系统代理的程序都连不上：端口 ${port} 无法监听（被占用）`);
  else if (Date.now() - sys.sysEnabledAt < 5000 && sys.sysReadAt < sys.sysEnabledAt) out.sysProxy = fstate(true, 'running', '已接管，每项设置写入后都读回核对过；还没有重新读取系统的整体状态');
  else {
    const ago = secondsSince(sys.sysEnabledAt) % 30;
    const detail = `读回：${sys.sysPartial ? 1 : 2}/2 个启用的网络服务指向 127.0.0.1:${port}`;
    out.sysProxy = sys.sysPartial
      ? fstate(true, 'degraded', '「USB 10/100/1000 LAN」只有部分代理指向 Ferry', detail, ago)
      : fstate(true, 'effective', null, `${detail}；系统当前使用的代理也是它`, ago);
  }
  // TUN.
  const t = runtime.tun;
  const tunWanted = t.enabled || runtime.held.tun;
  if (!tunWanted) out.tun = fstate(false, 'off', runtime.privileged ? null : '需要管理员权限：先在设置里安装服务');
  else if (!t.running && runtime.held.tun) out.tun = fstate(true, 'recovering', '现在没有可用的配置，接管全部流量只会让所有程序断网；配置恢复后自动开启');
  else if (!t.running && !runtime.privileged) out.tun = fstate(true, 'failed', 'TUN 模式需要管理员权限：请先在设置里安装服务');
  else if (!t.running && runtime.tunRetry && !runtime.strictStartError) out.tun = fstate(true, 'recovering', `${t.error || '虚拟网卡没有运行'}；每 10 秒自动重试`);
  else if (!t.running) out.tun = fstate(true, 'failed', t.error || '虚拟网卡没有运行');
  else if (Date.now() - runtime.tunStartedAt < 5000) out.tun = fstate(true, 'running', 'utun7 已创建；路由和 DNS 还没有从系统读回确认');
  else if (runtime.tunRoutesMissing) out.tun = fstate(true, 'degraded', '路由 128.0.0.0/1 不在 utun7 上了', '读回：1 条接管路由在 utun7 上，「Wi-Fi」的 DNS 指向 Ferry', secondsSince(runtime.tunStartedAt) % 10);
  else out.tun = fstate(true, 'effective', null, '读回：2 条接管路由在 utun7 上，「Wi-Fi」的 DNS 指向 Ferry', secondsSince(runtime.tunStartedAt) % 10);
  // Strict mode.
  const v = strictView();
  const tunState = out.tun.state;
  const leftover = v.leftover ? '；上次的防火墙规则还在，这些流量可能发不出去' : '';
  if (!v.enabled) out.strict = v.leftover ? fstate(false, 'degraded', '上次留下的严格模式防火墙规则还在，但虚拟网卡没有运行，这些流量可能发不出去；关闭 TUN 可以移除') : fstate(false, 'off');
  else if (!out.tun.configured) out.strict = fstate(true, 'off', 'TUN 开启后才会起作用');
  else if (runtime.strictStartError) out.strict = fstate(true, 'failed', runtime.strictStartError);
  else if (tunState === 'recovering') out.strict = fstate(true, 'recovering', `TUN 没有运行，恢复后再生效${leftover}`);
  else if (tunState === 'off' || tunState === 'failed') out.strict = fstate(true, 'failed', `TUN 没有运行${leftover}`);
  else if (!v.inEffect) out.strict = fstate(true, 'recovering', `${v.error || '系统防火墙没有确认这些规则'}；每秒重试`, null, v.checkedAgo);
  else out.strict = fstate(true, 'effective', null, v.rules ? `pf 读回一致：${v.rules} 条规则，${v.sockets.length} 个连接端口` : 'pf 读回一致；现在没有要导入的流量', v.checkedAgo);
  // Listeners.
  if (runtime.mixedConflict) out.listeners = fstate(true, 'failed', `混合端口没有起来：端口 ${port} 无法监听：Address already in use（可能被别的代理软件占用）`);
  else {
    const list = blocked() || runtime.config === 'none' ? [] : computeListeners().filter((l) => (l.enabled || l.state === 'unsupported') && !(runtime.good && l.state !== 'running'));
    const problems = [];
    for (const l of list) {
      if (l.state !== 'running') problems.push(`「${l.name}」没有启动：${l.error || l.state}`);
      else if (l.proxyProblem && !runtime.good) problems.push(`「${l.name}」的代理现在不能用（${l.proxyProblem}），连接会被拒绝`);
    }
    const bound = list.filter((l) => l.state === 'running').length;
    out.listeners = fstate(true, problems.length ? 'degraded' : 'effective', problems.join('；') || null,
      list.length ? `混合端口 ${port} 和 ${bound}/${list.length} 个独立端口已绑定` : `混合端口 ${port} 已绑定`);
  }
  // DNS.
  const findings = runtime.config === 'ok' || runtime.config === 'error' ? DNS_FINDINGS.length : 0;
  out.dns = findings && !runtime.good
    ? fstate(true, 'degraded', `${findings} 项 DNS 设置没有按写的生效`)
    : fstate(true, 'effective', null, '按订阅的 dns 设置工作，已在应答查询');
  // IPv6: only `block` is something to be in force; the rest say what they do.
  const tunUp = runtime.tun.running;
  const tunRead = tunUp && Date.now() - runtime.tunStartedAt >= 5000;
  if (runtime.ipv6 === 'suppress-aaaa') {
    out.ipv6 = fstate(false, 'off', null, 'suppress-aaaa（旧名 disabled）：只是不应答 AAAA 查询。IPv6 没有进入隧道，也没有被阻止：直接写 IPv6 地址、用之前缓存的地址或自带解析器（如 DoH）的程序，仍会绕过 Ferry 直接从网卡出去。要阻止请用 dns.ipv6-policy: block');
  } else if (runtime.ipv6 !== 'block') {
    const how = runtime.ipv6 === 'proxy' ? '按规则分流' : '直接发出';
    out.ipv6 = fstate(false, 'off', null, tunRead ? `读回：IPv6 路由 ::/1、8000::/1 在 utun7 上，IPv6 进入隧道后${how}`
      : `TUN 没有接管 IPv6：只有发到 Ferry 端口的 IPv6 连接经过 Ferry（${how}），其余 IPv6 流量不经过 Ferry`, tunRead ? 3 : null);
  } else if (!tunUp) {
    out.ipv6 = fstate(true, 'degraded', `${runtime.tun.enabled ? 'TUN 现在没有运行' : 'TUN 没有开启'}：不经过 Ferry 端口的 IPv6 流量照常从网卡出去，Ferry 拦不到。打开 TUN 才能阻止`,
      '发到 Ferry 端口的 IPv6 目的地址会被拒绝，AAAA 查询不应答');
  } else if (!tunRead) {
    out.ipv6 = fstate(true, 'running', 'IPv6 路由还没有从系统读回确认', '发到 Ferry 端口的 IPv6 目的地址会被拒绝，AAAA 查询不应答');
  } else {
    out.ipv6 = fstate(true, 'effective', null, '读回：IPv6 路由 ::/1、8000::/1 在 utun7 上；进入隧道的 IPv6 连接立即被拒绝（TCP 复位、UDP 回 ICMPv6 不可达），发到 Ferry 端口的 IPv6 目的地址会被拒绝，AAAA 查询不应答。管不到的：TUN 启动前和停止后的流量、链路本地（fe80::/10）和组播地址、自己绑定网卡的程序（包括部分系统服务和以 root 运行的程序）、其他 VPN 更具体的 IPv6 路由、配置里直接写成 IPv6 地址的节点服务器和 DNS 服务器（Ferry 自己会去连）', 3);
  }
  // Proxy providers.
  const plist = blocked() || runtime.config === 'none' ? [] : providers.filter((p) => !runtime.good || p.usable);
  if (!plist.length) out.providers = fstate(false, 'off');
  else {
    const usable = plist.reduce((sum, p) => sum + p.usable, 0);
    const problems = plist.filter((p) => !p.usable).map((p) => `「${p.name}」没有可用节点（${p.lastError || p.loadError || '节点都不可用'}）`);
    out.providers = fstate(true, problems.length ? 'degraded' : 'effective', problems.join('；') || null, `${plist.length} 个节点集，共 ${usable} 个可用节点`);
  }
  // The privileged service.
  if (runtime.privileged) out.service = fstate(true, 'effective', null, '内核正以管理员权限运行（就是已安装的系统服务）');
  else if (runtime.serviceBroken) out.service = fstate(true, 'failed', '系统服务已安装，但现在应答的内核没有管理员权限：服务可能没有在运行，可以卸载后重新安装');
  else out.service = fstate(false, 'off');

  for (const [key, state] of Object.entries(forced)) {
    const was = out[key];
    out[key] = fstate(state === 'off' ? false : was?.configured ?? true, state, CANNED[state], state === 'effective' ? '（模拟）读回一致' : null, state === 'off' ? null : 3);
  }
  return out;
}

function status() {
  const config = {
    state: runtime.config === 'error' ? 'ok' : runtime.config,
    reason: blocked() ? BLOCKED_REASON : null,
    error: runtime.config === 'error' || blocked() ? { ...LOAD_ERROR, message: blocked() ? BLOCKED_REASON : LOAD_ERROR.message } : null,
    held: runtime.held,
    heldUpdates: profiles.filter((p) => p.held).map((p) => ({ profile: p.id, name: p.name, at: p.held.at, risks: p.held.reasons.length })),
    refused: runtime.refused,
    // What in the running configuration does not take effect as written.
    warnings: runtime.config === 'ok' || runtime.config === 'error' ? DNS_FINDINGS.map((f) => f.message) : [],
  };
  return {
    config,
    features: features(),
    version: '0.1.0',
    uptime: Math.round((Date.now() - STARTED) / 1000),
    privileged: runtime.privileged,
    sysProxy: runtime.sysProxy,
    tun: { ...runtime.tun, strict: strictView() },
    mixedPort: configs['mixed-port'],
    profile: profiles.find((p) => p.active)?.id ?? null,
    autoUpdate: runtime.autoUpdate ?? true,
    groups: blocked() || runtime.config === 'none' ? [] : groupOrder,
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

  if (path === '/ferry/app-exits' && (method === 'GET' || method === 'PUT')) {
    if (route.startsWith('PUT')) {
      const body = await readJson(req);
      if (!['skydive', 'claude'].includes(body.app)) return fail(res, 400, '未知应用');
      appExits[body.app] = body.name || null;
      if (body.app === 'skydive') appExits.udpTarget = body.udpTarget;
    }
    const describe = (app) => {
      const choices = nodeNames.filter((name) => app !== 'skydive' || proxies[name]?.udp);
      return { choices, name: appExits[app], verified: choices.includes(appExits[app]) };
    };
    const activity = { claude: { active: 0 }, skydive: { active: 0 } };
    return send(res, 200, { revision: 'demo', activity, claude: describe('claude'), skydive: describe('skydive'), udpTarget: appExits.udpTarget });
  }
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
      // A blocked core has no outbound at all.
      if (blocked()) return send(res, 200, { proxies: {}, unavailable: {} });
      return send(res, 200, {
        proxies: Object.fromEntries(Object.values(proxies).map((p) => [p.name, proxyView(p)])),
        unavailable: runtime.config === 'none' ? {} : unavailable,
      });
    }
    if (unavailable[seg[1]] && !blocked()) {
      if (method === 'GET' && seg.length === 2) return send(res, 200, unavailableView(seg[1]));
      if (method === 'GET' && seg[2] === 'delay') return fail(res, 503, `${seg[1]} 不可用：${unavailable[seg[1]]}`);
    }
    const p = blocked() ? null : proxies[seg[1]];
    if (!p) return fail(res, 404, `找不到代理：${seg[1]}`);
    if (method === 'GET' && seg.length === 2) return send(res, 200, proxyView(p));
    if (method === 'PUT' && seg.length === 2) {
      const { name } = await readJson(req);
      if (p.type !== 'Selector') return fail(res, 400, `${p.name} 不是手动选择的代理组`);
      if (!p.all.includes(name)) return fail(res, 400, `${p.name} 里没有 ${name}`);
      p.now = name;
      // The user chose: nothing stands in for anything any more.
      if (p.held) p.unavailable = p.unavailable.filter((u) => u.name !== p.wanted?.name);
      delete p.held;
      delete p.wanted;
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
    if (blocked()) return send(res, 200, { rules: [] });
    const own = customRules.filter(customOk).map((line) => {
      const [type, payload, proxy] = customParts(line);
      return { type, payload, proxy, custom: true };
    });
    const marked = [...own, ...rules].map((r) => {
      const problem = targetProblem(r.proxy);
      return problem ? { ...r, refuses: problem } : r;
    });
    return send(res, 200, { rules: marked });
  }

  if (seg[0] === 'connections') {
    if (method === 'GET') return send(res, 200, snapshot());
    if (method === 'DELETE') {
      const reason = seg[1] ? '在界面里手动关闭' : '在界面里关闭全部';
      connections = connections.filter((c) => {
        if (seg[1] && c.id !== seg[1]) return true;
        endConnection(c, 'closedByRequest', reason);
        return false;
      });
      return send(res, 204);
    }
  }
  if (seg[0] === 'ferry' && seg[1] === 'connections' && seg[2] === 'closed') {
    if (method === 'GET') return send(res, 200, { connections: [...ended].reverse() });
    if (method === 'DELETE') {
      ended = [];
      return send(res, 204);
    }
  }

  if (seg[0] === 'ferry') {
    const sub = `${method} /${seg.slice(1).join('/')}`;
    if (sub === 'GET /status') return send(res, 200, status());
    if (sub === 'GET /dns') return send(res, 200, dnsView());
    if (sub === 'POST /dns/flush') {
      dnsStats.entries = 0;
      dnsStats.networkChanges += 1;
      const view = dnsView();
      dnsStats.entries = 3;
      return send(res, 200, view);
    }
    if (sub === 'GET /sysproxy') {
      await later(300); // a few dozen networksetup calls
      if (runtime.sysProxy) runtime.sysReadAt = Date.now(); // kept as evidence, like the core
      return send(res, 200, sysproxyView());
    }
    if (sub === 'PUT /sysproxy') {
      const body = await readJson(req);
      const enable = !!body.enable;
      if (enable && blocked()) {
        runtime.held.sysProxy = true;
        return fail(res, 400, `现在没有可用的配置（${BLOCKED_REASON}），系统代理先不开启；配置恢复后会自动开启`);
      }
      if (enable && runtime.sysHeld && !body.force && !runtime.sysForced) {
        runtime.sysError = '系统代理已被其他程序占用：「Wi-Fi」的HTTP 代理指向 10.0.0.2:3128';
        return fail(res, 409, '系统代理已被其他程序占用：「Wi-Fi」的HTTP 代理指向 10.0.0.2:3128。Ferry 没有改动任何设置；确认要接管的话请选择强制接管，Ferry 退出时会把它们恢复成现在的样子');
      }
      await later(400);
      if (enable && body.force) runtime.sysForced = true;
      if (!enable) {
        runtime.held.sysProxy = false;
        runtime.sysForced = false; // restored: the other program's settings are back
        runtime.sysPartial = false;
      }
      if (enable && !runtime.sysProxy) runtime.sysEnabledAt = Date.now();
      runtime.sysError = null;
      runtime.sysProxy = enable;
      return send(res, 204);
    }
    if (method === 'PUT' && seg[1] === 'groups' && seg[3] === 'failure' && seg.length === 4) {
      const { policy } = await readJson(req);
      if (!['reject', 'direct'].includes(policy)) return fail(res, 400, 'policy 只能是 reject 或 direct');
      const g = blocked() ? null : proxies[seg[2]];
      if (!g?.all) return fail(res, 404, `没有名为 ${seg[2]} 的代理组`);
      g.onFailure = policy;
      g.onFailureFrom = 'user';
      return send(res, 204);
    }
    if (sub === 'GET /listeners') {
      if (blocked() || runtime.config === 'none') return send(res, 200, { listeners: [], warnings: [], allowLan: !!configs['allow-lan'], mixedPort: configs['mixed-port'] });
      return send(res, 200, { listeners: computeListeners(), warnings: [], allowLan: !!configs['allow-lan'], mixedPort: configs['mixed-port'] });
    }
    if (method === 'PUT' && seg[1] === 'listeners' && seg.length === 3) {
      const spec = blocked() || runtime.config === 'none' ? null : listenerSpecs.find((l) => l.name === seg[2]);
      if (!spec) return fail(res, 404, `当前配置里没有名为 ${seg[2]} 的监听器`);
      const { enable } = await readJson(req);
      if (enable === null || enable === undefined) delete listenerSwitch[spec.name];
      else listenerSwitch[spec.name] = !!enable;
      if (enable === false) connections = connections.filter((c) => c.metadata.inboundName !== spec.name);
      await later(150);
      return send(res, 200, { listeners: computeListeners(), warnings: [], allowLan: !!configs['allow-lan'], mixedPort: configs['mixed-port'] });
    }
    if (sub === 'PUT /autoupdate') {
      runtime.autoUpdate = !!(await readJson(req)).enable;
      return send(res, 204);
    }
    if (sub === 'PUT /tun') {
      const body = await readJson(req);
      if (body.strict !== undefined && !!body.strict !== runtime.strict.enabled) {
        if (body.strict && !runtime.privileged) return fail(res, 403, 'TUN 模式需要管理员权限：请先在设置里安装服务');
        runtime.strict.enabled = !!body.strict;
        runtime.strictStartError = null;
        // A running tunnel is restarted so that the change takes effect.
        if (runtime.tun.running || runtime.tun.enabled) {
          const error = setTun(true);
          if (error) return fail(res, 500, error);
        }
      }
      if (body.enable === undefined) return send(res, 204);
      const error = setTun(!!body.enable);
      return error ? fail(res, error.startsWith('严格模式') ? 500 : 403, error) : send(res, 204);
    }
    if (sub === 'GET /tun/strict-scope') return send(res, 200, { apps: runtime.strict.apps, targets: runtime.strict.targets });
    if (sub === 'PUT /tun/strict-scope') {
      const scope = tidyScope(await readJson(req));
      if (scope.error) return fail(res, 400, scope.error);
      runtime.strict.apps = scope.apps;
      runtime.strict.targets = scope.targets;
      return send(res, 200, scope);
    }
    if (sub === 'GET /rules') {
      return send(res, 200, { rules: customRules, skipped: customProblems() });
    }
    if (sub === 'PUT /rules') {
      customRules = ((await readJson(req)).rules || []).map((l) => l.trim()).filter((l) => l && !l.startsWith('#'));
      if (blocked()) return fail(res, 400, `规则已保存，但当前没有可用的配置，它们还没有生效：${BLOCKED_REASON}`);
      return send(res, 200, { skipped: customProblems() });
    }
    if (sub === 'GET /providers') return send(res, 200, { providers: blocked() || runtime.config === 'none' ? [] : providers });
    if (seg[1] === 'providers' && seg[2] && method === 'POST') {
      const provider = providers.find((p) => p.name === decodeURIComponent(seg[2]));
      if (!provider) return fail(res, 404, `没有名为 ${decodeURIComponent(seg[2])} 的节点集`);
      if (seg[3] === 'update') {
        if (provider.type !== 'http') return fail(res, 400, `节点集 ${provider.name} 不是从网上下载的（${provider.type}），不需要更新`);
        await later(800);
        provider.lastAttempt = new Date().toISOString();
        if (!provider.usable) {
          provider.lastError = '更新失败，继续使用原来的节点：直连下载失败（服务器返回 404 Not Found）';
          return fail(res, 400, provider.lastError);
        }
        provider.updatedAt = provider.lastAttempt;
        provider.lastError = null;
        provider.nextUpdate = ahead(provider.interval * 1000);
        return send(res, 200, { message: `已更新，${provider.usable} 个节点可用`, provider });
      }
      if (seg[3] === 'healthcheck') {
        await later(600);
        const delays = {};
        for (const name of provider.nodes) {
          if (proxies[name] && !proxies[name].dead) delays[name] = Math.round(proxies[name].base * rand(0.8, 1.4));
        }
        if (provider.healthCheck) provider.healthCheck.lastRun = new Date().toISOString();
        return send(res, 200, { delays });
      }
    }
    if (sub === 'GET /profiles') return send(res, 200, profiles);
    // Compatibility check (see compatReport at the end of this file).
    if (sub === 'POST /profiles/check') {
      const body = await readJson(req);
      if (body.id) {
        const target = profiles.find((p) => p.id === body.id);
        if (!target) return fail(res, 404, '没有这个订阅');
        if (!body.update) {
          await later(300);
          return send(res, 200, { report: compatReport(target.id === 'p1' ? 'warning' : 'clean'), stage: null });
        }
        if (!target.url) return fail(res, 400, '这个订阅是从本地文件导入的，没有地址可更新');
        await later(900);
        const kind = target.id === 'p1' ? 'update-new' : target.id === 'p2' ? 'update-same' : 'clean';
        const stage = randomUUID();
        compatStaged.set(stage, { kind, target: target.id });
        return send(res, 200, { report: compatReport(kind), stage });
      }
      if (!body.url && !body.content) return fail(res, 400, '需要订阅地址、配置内容或订阅 id');
      await later(body.url ? 900 : 200);
      let kind = 'clean';
      if (body.url) kind = /block/i.test(body.url) ? 'blocking' : /clean/i.test(body.url) ? 'clean' : 'warning';
      else if (!/^\s*(proxies|rules|proxy-groups)\s*:/m.test(body.content)) kind = 'unreadable';
      else if (/hysteria|tuic|wireguard|relay/i.test(body.content)) kind = 'warning';
      const stage = kind === 'blocking' || kind === 'unreadable' ? null : randomUUID();
      if (stage) compatStaged.set(stage, { kind, body });
      return send(res, 200, { report: compatReport(kind), stage });
    }
    if (sub === 'POST /profiles' && (await bodyOf(req)).stage) {
      const body = await bodyOf(req);
      const staged = compatStaged.get(body.stage);
      if (!staged || staged.target) return fail(res, 400, '检查结果已过期（保留 15 分钟），请重新检查');
      if (staged.kind === 'warning' && !body.accept) return fail(res, 409, 'mock: 这份配置有兼容性问题，确认后才能导入');
      compatStaged.delete(body.stage);
      await later(300);
      const source = staged.body;
      let name = body.name || source.name;
      if (!name && source.url) {
        try { name = new URL(source.url).hostname; } catch { name = '未命名'; }
      }
      const profile = {
        id: randomUUID().slice(0, 8),
        name: name || '未命名',
        url: source.url ?? null,
        updatedAt: new Date().toISOString(),
        nodeCount: source.content ? (source.content.match(/^\s*-\s*\{?\s*name:/gm) || []).length : randInt(8, 80),
        active: false,
      };
      profiles.push(profile);
      return send(res, 200, { ...profile, report: compatReport(staged.kind) });
    }
    if (sub === 'POST /profiles') {
      const body = await bodyOf(req);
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
        // Any profile that loads ends a blocked (or no-profile) state.
        if (blocked() || runtime.config === 'none') setConfig('ok');
        profiles.forEach((p) => { p.active = p === profile; });
        return send(res, 204);
      }
      if (method === 'POST' && seg[3] === 'update') {
        if (!profile.url) return fail(res, 400, '本地配置没有订阅链接，无法更新');
        const body = await readJson(req).catch(() => ({}));
        let kind = 'clean';
        if (body?.stage) {
          const staged = compatStaged.get(body.stage);
          if (!staged || staged.target !== profile.id) return fail(res, 400, '检查结果已过期（保留 15 分钟），请重新检查');
          if (staged.kind === 'update-new' && !body.accept) return fail(res, 409, 'mock: 这次更新带来新的兼容性问题，确认后才能更新');
          compatStaged.delete(body.stage);
          kind = staged.kind;
          await later(300);
        } else {
          await later(900);
        }
        profile.updatedAt = new Date().toISOString();
        return send(res, 200, { ...profile, report: compatReport(kind) });
      }
      // An update the automatic update downloaded and did not apply (it
      // brings new risks): its report, apply it, or discard it.
      if (seg[3] === 'held') {
        if (!profile.held) return fail(res, 409, '这个订阅没有等待确认的更新');
        await later(300);
        if (method === 'GET') return send(res, 200, { held: profile.held, stage: 'held-mock', report: compatReport('update-new') });
        const decision = await readJson(req).catch(() => ({}));
        if (method === 'POST' && decision.stage !== 'held-mock') return fail(res, 409, '请重新查看待确认的更新');
        if (method === 'DELETE' && decision.fingerprint !== profile.held.fingerprint) return fail(res, 409, '待确认的更新已经变化');
        if (method === 'POST') {
          delete profile.held;
          profile.updatedAt = new Date().toISOString();
          return send(res, 200, { ...profile, report: compatReport('update-new') });
        }
        if (method === 'DELETE') {
          delete profile.held;
          return send(res, 200, profile);
        }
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
    for (const key of ['sysHeld', 'sysPartial', 'strictFail', 'strictStartFail', 'strictLeftover', 'tunRetry', 'tunRoutesMissing', 'serviceBroken', 'mixedConflict']) {
      if (body[key] !== undefined) runtime[key] = !!body[key];
    }
    if (body.preset !== undefined) runtime.good = body.preset === 'good';
    if (body.conns !== undefined) connTarget = Math.max(0, Number(body.conns) || 0);
    if (body.features === null) for (const key of Object.keys(forced)) delete forced[key];
    for (const [key, state] of Object.entries(body.features || {})) {
      if (state === null) delete forced[key];
      else if (['off', 'running', 'effective', 'degraded', 'failed', 'recovering'].includes(state)) forced[key] = state;
      else return fail(res, 400, `未知的状态：${state}`);
    }
    if (body.config !== undefined) {
      if (!['ok', 'none', 'error', 'blocked'].includes(body.config)) return fail(res, 400, 'config 只能是 ok、none、error 或 blocked');
      setConfig(body.config);
    }
    return send(res, 204);
  }

  fail(res, 404, `No route for ${method} ${path}`);
}

// ---- compatibility report -------------------------------------------------
// What /ferry/profiles/check answers, in the core's shape (compat.rs). The
// kind is chosen from the request: a URL with "block" is refused, one with
// "clean" has nothing to decide, any other URL has warnings; file content
// with hysteria/tuic/relay has warnings. Updating 主力订阅 brings new
// problems (asks first); 备用线路 only old ones (updates at once).
const compatStaged = new Map();
/** The request's JSON body, read once (two handlers look at it). */
async function bodyOf(req) {
  if (!('ferryBody' in req)) req.ferryBody = await readJson(req);
  return req.ferryBody;
}
const COMPAT_CATEGORIES = [
  ['nodes', '13.1', '节点加载'], ['protocols', '13.2', '不支持的协议'], ['fields', '13.3', '不生效的设置项'],
  ['rules', '13.4', '未生效的规则'], ['references', '13.5', '缺失的代理组、节点集'], ['empty-groups', '13.6', '空代理组'],
  ['cycles', '13.7', '循环引用'], ['dns', '13.8', 'DNS 设置'], ['ports', '13.9', '端口冲突'],
  ['direct', '13.10', '可能意外直连'], ['outage', '13.11', '可能导致断网'],
].map(([key, item, title]) => ({ key, item, title }));

function compatReport(kind) {
  const item = (category) => COMPAT_CATEGORIES.find((c) => c.key === category).item;
  const f = (severity, category, message, extra = {}) => ({ severity, category, item: item(category), message, ...extra });
  const names = (prefix, n) => Array.from({ length: n }, (_, i) => `${prefix} ${String(i + 1).padStart(2, '0')}`);
  let findings = [];
  let summary = { nodesDeclared: 86, nodesLoaded: 86, providers: 0, providerNodes: 0, providerNodesLoaded: 0, groups: 9, groupsEmpty: 0, rules: 1240, rulesSkipped: 0, rulesRefusing: 0 };
  if (kind === 'unreadable') {
    summary = { nodesDeclared: 0, nodesLoaded: 0, providers: 0, providerNodes: 0, providerNodesLoaded: 0, groups: 0, groupsEmpty: 0, rules: 0, rulesSkipped: 0, rulesRefusing: 0 };
    findings = [f('blocking', 'fields', '配置无法读取，不会生效：内容不是 Clash 格式的配置（第 1 行：顶层不是键值表）')];
  } else if (kind === 'blocking') {
    summary = { ...summary, nodesDeclared: 24, nodesLoaded: 0, groupsEmpty: 9, rulesRefusing: 1240 };
    findings = [
      f('blocking', 'outage', '这份配置不会启用：配置里的 24 个节点一个都用不了，例如：hysteria2 协议或它的某个选项暂不支持；也没有任何规则能让连接出去，启用它只会让所有连接被拒绝'),
      f('warning', 'protocols', '不支持 hysteria2 协议：24 个节点用不了；它们不会被选用，也不会改成直连', { location: 'proxies', items: names('香港 Hy2', 24) }),
      f('warning', 'empty-groups', '代理组 节点选择 没有可用成员：香港 Hy2 01 等 24 个成员用不了（hysteria2 协议或它的某个选项暂不支持）；发往它的连接会被拒绝（失败策略可以在代理页修改）', { location: 'proxy-groups › 节点选择' }),
      f('info', 'fields', '这些设置由 Ferry 自己的设置决定（设置页），配置里写的不生效', { location: '顶层', items: ['mixed-port', 'mode', 'log-level'] }),
    ];
  } else if (kind === 'warning' || kind === 'update-new' || kind === 'update-same') {
    summary = { nodesDeclared: 86, nodesLoaded: 74, providers: 1, providerNodes: 12, providerNodesLoaded: 10, groups: 11, groupsEmpty: 1, rules: 1240, rulesSkipped: 3, rulesRefusing: 2 };
    findings = [
      f('warning', 'nodes', '1 个节点的写法无法读取，已跳过', { location: 'proxies', items: ['第 37 个节点无法解析，已跳过：invalid port: "abc"'] }),
      f('info', 'nodes', '节点集 自建 用的是之前的内容：下载失败（服务器返回 404 Not Found）', { location: 'proxy-providers › 自建' }),
      f('warning', 'protocols', '不支持 hysteria2 协议：8 个节点用不了；它们不会被选用，也不会改成直连', { location: 'proxies', items: names('香港 Hy2', 8) }),
      f('warning', 'protocols', 'vless 协议或它的某个选项暂不支持（flow `xtls-rprx-vision` is not supported yet）：3 个节点用不了；它们不会被选用，也不会改成直连', { location: 'proxies', items: names('日本 Vision', 3) }),
      f('warning', 'fields', 'hosts 里的静态解析不生效，这些域名会按 DNS 正常解析', { location: 'hosts' }),
      f('info', 'fields', '这些设置由 Ferry 自己的设置决定（设置页），配置里写的不生效', { location: '顶层', items: ['mixed-port', 'allow-lan', 'mode', 'log-level', 'external-controller'] }),
      f('info', 'fields', '节点设置 client-fingerprint 不生效（74 个节点）', { location: 'proxies', items: names('香港', 30), count: 74 }),
      f('info', 'fields', '代理组的测速设置 lazy 不生效，按 Ferry 的默认方式测速', { location: 'proxy-groups', items: ['自动选择', '故障转移'] }),
      f('warning', 'rules', '不支持 IP-ASN 类型的规则：3 条规则不生效，命中它们的连接交给后面的规则', { items: ['rules #212：IP-ASN,13335,节点选择', 'rules #213：IP-ASN,15169,节点选择', 'rules #214：IP-ASN,32934,节点选择'] }),
      f('info', 'rules', '还没有 GeoIP 数据库（会自动下载）：下载完成前 GEOIP 规则匹配不到，这些连接按后面的规则走'),
      f('warning', 'references', '规则指向的 Disney 在配置里没有（不是节点也不是代理组）：2 条规则命中的连接会被拒绝', { items: ['rules #88：DOMAIN-SUFFIX,disneyplus.com,Disney', 'rules #89：DOMAIN-SUFFIX,bamgrid.com,Disney'] }),
      f('warning', 'empty-groups', '代理组 Hysteria 专线 没有可用成员：香港 Hy2 01 等 8 个成员用不了（hysteria2 协议或它的某个选项暂不支持）；发往它的连接会被拒绝（失败策略可以在代理页修改）', { location: 'proxy-groups › Hysteria 专线' }),
      f('info', 'dns', 'DNS：listen 不生效：Ferry 只在 TUN 模式里应答 DNS（listen 0.0.0.0:1053）', { location: 'dns' }),
      f('warning', 'dns', 'DNS：enhanced-mode 只支持 fake-ip，这项设置不生效（redir-host）', { location: 'dns' }),
      f('info', 'ports', '配置写的 mixed-port 7890 不生效，Ferry 的混合端口是设置里的 9790', { location: 'mixed-port' }),
      f('info', 'direct', '代理组 故障转移 的代理成员都不可用时会改走直连（配置把直连列为后备）', { location: 'proxy-groups › 故障转移' }),
      f('info', 'direct', '兜底规则是 MATCH,DIRECT：没有匹配到其他规则的连接都直连', { location: 'rules #1240' }),
    ];
    if (kind === 'update-new') {
      findings.push(f('warning', 'direct', '代理组 自动选择 是自动测速组，成员里有直连（DIRECT）：它可能自己选中直连', { location: 'proxy-groups › 自动选择', new: true }));
      findings.push(f('warning', 'cycles', '代理组 欧洲备用 和 德国自动 互相引用（可能经过其他代理组），已把 德国自动 从 欧洲备用 的成员里去掉', { location: 'proxy-groups › 欧洲备用', new: true }));
    }
  } else {
    findings = [
      f('info', 'fields', '这些设置由 Ferry 自己的设置决定（设置页），配置里写的不生效', { location: '顶层', items: ['mixed-port', 'mode'] }),
      f('info', 'rules', '还没有 GeoIP 数据库（会自动下载）：下载完成前 GEOIP 规则匹配不到，这些连接按后面的规则走'),
    ];
  }
  const order = COMPAT_CATEGORIES.map((c) => c.key);
  const rank = { blocking: 0, warning: 1, info: 2 };
  findings.sort((a, b) => order.indexOf(a.category) - order.indexOf(b.category) || rank[a.severity] - rank[b.severity]);
  const counts = { blocking: 0, warning: 0, info: 0 };
  for (const x of findings) counts[x.severity]++;
  const verdict = counts.blocking ? 'blocking' : counts.warning ? 'warning' : 'ok';
  // New findings an update must not bring unasked: warnings, and anything
  // about direct connections (compat.rs, `Finding::risky`).
  for (const x of findings) if (x.new && (x.severity !== 'info' || x.category === 'direct')) x.risk = true;
  return { verdict, counts, summary, categories: COMPAT_CATEGORIES, newRisks: findings.filter((x) => x.risk).length, findings };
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
if (runtime.config !== 'ok') setConfig(runtime.config);
server.listen(PORT, '127.0.0.1', () => {
  console.log(`mock core on http://127.0.0.1:${PORT}/  (secret: ${SECRET})`);
});
