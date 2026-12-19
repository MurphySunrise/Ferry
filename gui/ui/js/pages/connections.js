import { api } from '../api.js';
import { on, state, use } from '../store.js';
import { attempt, confirmButton, segmented } from '../ui.js';
import { clock, debounce, formatBytes, fullTime, h, icon, relTime } from '../util.js';

// Only the rows in view exist in the DOM, and a row's cells are only written
// when their text changes, so a table of thousands of connections that the
// core sends in full every second stays cheap to keep up to date.
const ROW = 30; // px; the height of .row in styles.css
const OVERSCAN = 6;
const ENDED_POLL_MS = 2000;

const LIVE_COLUMNS = [
  ['process', '程序'], ['host', '目标'], ['network', '网络'], ['rule', '规则'], ['exit', '出口'],
  ['upload', '上传'], ['download', '下载'], ['time', '时长'],
];
const ENDED_COLUMNS = [
  ['process', '程序'], ['host', '目标'], ['network', '网络'], ['rule', '规则'], ['exit', '出口'],
  ['outcome', '结果'], ['traffic', '流量'], ['time', '结束'],
];
const SORTABLE = new Set(['process', 'host', 'upload', 'download', 'traffic', 'time']);

const OUTCOMES = {
  closed: ['已结束', ''],
  closedByRequest: ['已关闭', ''],
  error: ['中断', 'warn'],
  failed: ['连接失败', 'bad'],
  refused: ['已拒绝', 'bad'],
  rejected: ['规则拒绝', ''],
};

/** `ip:port`, with an IPv6 address in brackets. */
const hostPort = (host, port) => `${String(host).includes(':') ? `[${host}]` : host}:${port}`;
const nameOf = (m) => m.host || m.sniffHost || '';
function hostOf(c) {
  const m = c.metadata;
  const host = nameOf(m) || m.destinationIP;
  if (host) return hostPort(host, m.destinationPort);
  return m.originalDestination || `?:${m.destinationPort}`;
}
/** "12 秒前"; past a minute, as the rest of the app says it. */
const ago = (iso) => {
  const seconds = Math.floor((Date.now() - Date.parse(iso)) / 1000);
  return seconds < 60 ? `${Math.max(0, seconds)} 秒前` : relTime(iso);
};
const processOf = (c) => c.metadata.process || '';
const exitOf = (c) => (c.chains && c.chains[0]) || '';
const chainOf = (c) => [...(c.chains || [])].reverse().join(' → ');
const ruleOf = (c) => (c.rulePayload ? `${c.rule} · ${c.rulePayload}` : c.rule || '');
const isDirect = (c) => exitOf(c) === 'DIRECT';

/** How the program behind a connection was (not) found, said plainly. */
function whoOf(c) {
  const m = c.metadata;
  const candidates = m.processCandidates || [];
  switch (m.processState) {
    case 'ambiguous':
      return { text: '未识别·多个程序', tone: 'bad', note: `这些程序共用这个端口，分不清是哪一个，按程序的规则都不会匹配：\n${candidates.join('\n')}` };
    case 'denied':
      return { text: m.process ? `${m.process}（无权限）` : '未识别·无权限', tone: 'bad', note: '这是其他用户的程序，内核没有管理员权限，看不到它的完整信息；按程序路径的规则不会匹配' };
    case 'skipped':
      return { text: '未查询进程', tone: 'unknown', note: '连接太多，又没有按程序分流的规则，没有逐个查询' };
    case 'unknown':
      return { text: '进程未识别', tone: 'unknown', note: '系统的连接表里找不到这个连接的来源（程序可能已经关闭了它，或者连接来自别的设备），按程序的规则不会匹配' };
    default: {
      const name = processOf(c);
      if (!name) return { text: '进程未识别', tone: 'unknown', note: '没有查到是哪个程序' };
      return { text: m.processOrigin ? `${name}（${m.processOrigin}）` : name, tone: '', note: '' };
    }
  }
}

/** The program as the filter groups it: its name, or how it could not be told. */
function appKey(c) {
  const m = c.metadata;
  if (m.processState === 'ok' || (m.processState === 'denied' && m.process)) return m.process || '（未识别）';
  return '（未识别）';
}

/** How the connection reached Ferry. */
function takeoverOf(c) {
  const m = c.metadata;
  const kind = m.type === 'Socks5' ? 'SOCKS5' : m.type;
  switch (m.takeover) {
    case 'listener':
      return { text: `监听器「${m.inboundName}」`, note: `${kind} 监听器${m.specialProxy ? `，全部交给「${m.specialProxy}」，不看规则` : ''}` };
    case 'tun':
      return { text: 'TUN（路由）', note: '系统路由把它送进了虚拟网卡' };
    case 'tun-strict':
      return { text: 'TUN（严格模式）', note: '这个套接字绑在物理网卡的地址上，路由管不到它，是严格模式的防火墙规则把它送进了虚拟网卡' };
    case 'tun-unknown':
      return { text: 'TUN', note: '' };
    case 'mixed':
      return { text: `混合端口（${kind}）`, note: '程序按系统代理设置连过来，还是自己设置了代理，内核分不清' };
    default:
      // An older core: only the inbound type is known.
      if (m.type === 'Tun') return { text: 'TUN', note: '' };
      return m.inboundName ? { text: `监听器「${m.inboundName}」`, note: kind } : { text: `混合端口（${kind}）`, note: '' };
  }
}

// Filter, its "everything" label, and the item field it compares.
const filterDefs = [
  ['app', '全部程序', 'app'],
  ['proto', '全部协议', null],
  ['exit', '全部出口', 'exit'],
  ['rule', '全部规则', 'ruleKey'],
];
const PROTOS = [
  ['tcp', 'TCP', (c) => c.metadata.network === 'tcp'],
  ['udp', 'UDP', (c) => c.metadata.network === 'udp'],
  ['v4', 'IPv4', (c) => c.metadata.ipVersion === 'IPv4'],
  ['v6', 'IPv6', (c) => c.metadata.ipVersion === 'IPv6'],
];

function searchText(c) {
  const m = c.metadata;
  return [
    nameOf(m), m.destinationIP, m.destinationPort, m.originalDestination, m.remoteDestination, m.sourceIP, m.sourcePort,
    ruleOf(c), chainOf(c), whoOf(c).text, m.processPid, m.processPath, (m.processCandidates || []).join(' '), m.processOrigin,
    m.inboundName, m.network, c.reason,
  ].filter((v) => v != null && v !== '').join(' ').toLowerCase();
}

export default {
  id: 'connections',
  title: '连接',
  fill: true,
  mount(root, actions) {
    const release = use('connections');
    let view = 'live';
    let query = '';
    const filters = { app: '', proto: '', exit: '', rule: '' };
    const sorts = { live: { key: 'time', dir: 1 }, ended: { key: 'time', dir: 1 } };
    let ended = [];
    let endedTimer = null;
    let alive = true;
    let list = []; // what the table shows, in order
    let selected = null; // id of the connection in the detail panel
    let lastSeen = null; // the selected connection as last seen, after it is gone from view

    // ---- header: count, search, close all
    const count = h('span', { class: 'muted num' });
    const input = h('input', {
      class: 'input', type: 'search', placeholder: '搜索目标地址、域名、程序…',
      onInput: debounce(() => {
        query = input.value.trim().toLowerCase();
        refresh(true);
      }, 120),
    });
    const closeAll = confirmButton('关闭全部', '确认关闭全部', () => attempt(() => api('DELETE', '/connections')));
    const clearEnded = confirmButton('清空记录', '确认清空', () => attempt(async () => {
      await api('DELETE', '/ferry/connections/closed');
      await loadEnded();
    }));
    actions.append(count, input, closeAll, clearEnded);

    // ---- filter bar
    const switcher = segmented([['live', '活动'], ['ended', '已结束']], (value) => {
      if (value === view) return;
      view = value;
      switcher.set(view);
      buildHead();
      resetRows();
      if (view === 'ended') loadEnded();
      scheduleEnded();
      refresh(true);
    });
    switcher.classList.add('small');
    switcher.set(view);
    const selects = {};
    for (const [key, all] of filterDefs) {
      const select = h('select', {
        class: 'select small', 'aria-label': all,
        onChange: () => {
          filters[key] = select.value;
          select.classList.toggle('active', !!select.value);
          refresh(true);
        },
      }, h('option', { value: '', text: all }));
      select.signature = '';
      selects[key] = select;
    }
    for (const [value, label] of PROTOS) selects.proto.append(h('option', { value, text: label }));
    const reset = h('button', {
      class: 'link small', type: 'button', text: '清除筛选', hidden: true,
      onClick: () => {
        for (const key of Object.keys(filters)) {
          filters[key] = '';
          selects[key].value = '';
          selects[key].classList.remove('active');
        }
        input.value = '';
        query = '';
        refresh(true);
      },
    });
    const endedNote = h('span', { class: 'muted small', hidden: true, text: '最近结束或失败的连接：正常结束的保留 250 条，失败和被拒绝的 200 条，规则拒绝的 50 条' });
    root.append(h('div', { class: 'conn-filters' }, switcher, selects.app, selects.proto, selects.exit, selects.rule, reset, endedNote));

    // ---- table
    const head = h('div', { class: 'thead row' });
    const windowEl = h('div', { class: 'vwindow' });
    const spacer = h('div', { class: 'vspacer' }, windowEl);
    const viewport = h('div', { class: 'tbody vlist' }, spacer);
    const empty = h('div', { class: 'table-empty', hidden: true });
    const table = h('div', { class: 'panel table conn-table' }, head, viewport, empty);

    // ---- detail panel
    const detailTitle = h('div', { class: 'detail-title' });
    const detailClose = h('button', {
      class: 'icon-btn', type: 'button', title: '收起详情', 'aria-label': '收起详情',
      onClick: () => choose(null),
    }, icon('close', 12));
    const detailBody = h('div', { class: 'detail-body selectable' });
    const detailActions = h('div', { class: 'detail-actions' });
    const detail = h('aside', { class: 'panel conn-detail', hidden: true },
      h('div', { class: 'detail-head' }, detailTitle, detailClose), detailBody, detailActions);
    const layout = h('div', { class: 'conn-layout' }, table, detail);
    root.append(layout);
    // With the panel open the table keeps only its key columns.
    const showDetail = (open) => {
      if (detail.hidden === !open) return;
      detail.hidden = !open;
      layout.classList.toggle('with-detail', open);
      draw();
    };

    let headCells = [];
    function buildHead() {
      const columns = view === 'live' ? LIVE_COLUMNS : ENDED_COLUMNS;
      table.classList.toggle('ended', view === 'ended');
      headCells = columns.map(([key, label]) => {
        if (!SORTABLE.has(key)) return h('div', { class: `cell c-${key}`, text: label });
        return h('button', {
          class: `cell c-${key} sort`, type: 'button', text: label, dataset: { key },
          onClick: () => {
            const sort = sorts[view];
            sorts[view] = sort.key === key ? { key, dir: -sort.dir } : { key, dir: key === 'host' || key === 'process' ? 1 : -1 };
            refresh(false);
          },
        });
      });
      head.replaceChildren(...headCells, h('div', { class: 'cell c-x' }));
    }

    // Rows are recycled: slot i shows list[first + i].
    let pool = [];
    function resetRows() {
      pool = [];
      windowEl.replaceChildren();
    }
    function createRow() {
      const columns = view === 'live' ? LIVE_COLUMNS : ENDED_COLUMNS;
      const cells = {};
      for (const [key] of columns) cells[key] = h('div', { class: `cell c-${key}` });
      const who = h('span');
      const pid = h('span', { class: 'muted num pid' });
      cells.process.append(who, pid);
      const row = { cells, who, pid, last: {}, id: null };
      const tail = h('div', { class: 'cell c-x' });
      if (view === 'live') {
        tail.append(h('button', {
          class: 'icon-btn', type: 'button', title: '关闭这个连接', 'aria-label': '关闭这个连接',
          onClick: (event) => {
            event.stopPropagation();
            if (row.id) attempt(() => api('DELETE', `/connections/${encodeURIComponent(row.id)}`));
          },
        }, icon('close', 12)));
      }
      row.el = h('div', { class: 'row', onClick: () => row.id && choose(row.id === selected ? null : row.id) }, Object.values(cells), tail);
      return row;
    }
    function put(row, key, text, title) {
      if (row.last[key] === text && row.last[`${key}:t`] === title) return;
      row.last[key] = text;
      row.last[`${key}:t`] = title;
      row.cells[key].textContent = text;
      row.cells[key].title = title ?? '';
    }
    function fill(row, item, now) {
      const { c, who } = item;
      const m = c.metadata;
      row.id = c.id;
      const whoKey = `${who.text}|${who.tone}|${m.processPid ?? ''}|${who.note}`;
      if (row.last.process !== whoKey) {
        row.last.process = whoKey;
        row.who.textContent = who.text;
        row.who.className = who.tone ? `who-${who.tone}` : '';
        row.pid.textContent = m.processPid ? ` ${m.processPid}` : '';
        row.cells.process.title = [who.note, m.processPath ? `路径：${m.processPath}` : '', m.processPid ? `PID：${m.processPid}` : ''].filter(Boolean).join('\n');
      }
      put(row, 'host', item.host, [item.host, m.originalDestination && m.originalDestination !== item.host ? `程序连的是 ${m.originalDestination}` : '', m.sniffHost ? '域名是从连接的开头读出来的' : ''].filter(Boolean).join('\n'));
      const v6 = m.ipVersion === 'IPv6';
      put(row, 'network', `${(m.network || '').toUpperCase()}${v6 ? ' · v6' : ''}`, `${takeoverOf(c).text}\n来源：${hostPort(m.sourceIP, m.sourcePort)}`);
      put(row, 'rule', item.rule, item.rule);
      const exit = exitOf(c);
      const exitText = m.fallback ? `${exit}（失败策略）` : exit || '—';
      put(row, 'exit', exitText, [chainOf(c), m.remoteDestination ? `入口：${m.remoteDestination}` : ''].filter(Boolean).join('\n'));
      row.cells.exit.classList.toggle('warn', !!m.fallback);
      if (view === 'live') {
        put(row, 'upload', formatBytes(c.upload));
        put(row, 'download', formatBytes(c.download));
        const connecting = m.phase === 'connecting';
        put(row, 'time', connecting ? '连接中' : clock((now - Date.parse(c.start)) / 1000), connecting ? '正在连接出口' : fullTime(c.start));
      } else {
        const [label, tone] = OUTCOMES[c.outcome] || [c.outcome || '', ''];
        put(row, 'outcome', c.reason ? `${label}：${c.reason}` : label, c.reason || label);
        if (row.last.tone !== tone) {
          row.last.tone = tone;
          row.cells.outcome.className = `cell c-outcome ${tone}`;
        }
        put(row, 'traffic', formatBytes((c.upload || 0) + (c.download || 0)), `上传 ${formatBytes(c.upload)}，下载 ${formatBytes(c.download)}`);
        put(row, 'time', ago(c.end), fullTime(c.end));
      }
      row.el.classList.toggle('selected', c.id === selected);
    }

    function draw() {
      const first = Math.max(0, Math.floor(viewport.scrollTop / ROW) - OVERSCAN);
      const last = Math.min(list.length, Math.ceil((viewport.scrollTop + viewport.clientHeight) / ROW) + OVERSCAN);
      windowEl.style.transform = `translateY(${first * ROW}px)`;
      const need = last - first;
      while (pool.length < need) {
        const row = createRow();
        pool.push(row);
        windowEl.append(row.el);
      }
      const now = Date.now();
      for (let i = 0; i < pool.length; i++) {
        const row = pool[i];
        if (i < need) {
          row.el.hidden = false;
          fill(row, list[first + i], now);
        } else if (!row.el.hidden) {
          row.el.hidden = true;
          row.id = null;
        }
      }
    }

    /** Options of a filter: the values in the data, most frequent first. */
    function syncOptions(key, items, label, field) {
      const select = selects[key];
      const counts = new Map();
      for (const item of items) counts.set(item[field], (counts.get(item[field]) || 0) + 1);
      const values = [...counts.entries()].sort((a, b) => b[1] - a[1] || String(a[0]).localeCompare(String(b[0]))).slice(0, 200);
      if (filters[key] && !counts.has(filters[key])) values.push([filters[key], 0]);
      const signature = values.map(([v, n]) => `${v}\u0000${n}`).join('\u0001');
      if (signature === select.signature) return;
      select.signature = signature;
      select.replaceChildren(
        h('option', { value: '', text: label }),
        ...values.map(([value, n]) => h('option', { value, text: `${value}（${n}）` })),
      );
      select.value = filters[key];
    }

    function refresh(toTop) {
      const source = view === 'live' ? state.conns.connections : ended;
      const items = source.map((c) => {
        const rule = ruleOf(c);
        return { c, who: whoOf(c), host: hostOf(c), rule, ruleKey: rule || '（无规则）', app: appKey(c), exit: exitOf(c) || '（无出口）' };
      });
      for (const [key, label, field] of filterDefs) if (field) syncOptions(key, items, label, field);

      const proto = PROTOS.find(([value]) => value === filters.proto);
      let shown = items.filter((item) =>
        (!filters.app || item.app === filters.app)
        && (!proto || proto[2](item.c))
        && (!filters.exit || item.exit === filters.exit)
        && (!filters.rule || item.ruleKey === filters.rule));
      if (query) shown = shown.filter((item) => searchText(item.c).includes(query));

      const sort = sorts[view];
      const value = (item) => {
        const c = item.c;
        switch (sort.key) {
          case 'host': return item.host;
          case 'process': return processOf(c).toLowerCase();
          case 'time': return -Date.parse(view === 'live' ? c.start : c.end);
          case 'traffic': return (c.upload || 0) + (c.download || 0);
          default: return c[sort.key] || 0;
        }
      };
      const keyed = shown.map((item) => [value(item), item]);
      keyed.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0) * sort.dir);
      list = keyed.map(([, item]) => item);

      const filtered = query || Object.values(filters).some(Boolean);
      reset.hidden = !filtered;
      const noun = view === 'live' ? '个连接' : '条记录';
      count.textContent = filtered ? `${list.length} / ${items.length} ${noun}` : `${items.length} ${noun}`;
      closeAll.hidden = view !== 'live';
      clearEnded.hidden = view !== 'ended';
      endedNote.hidden = view !== 'ended';
      for (const cell of headCells) {
        if (cell.dataset.key) cell.dataset.dir = cell.dataset.key === sort.key ? (sort.dir > 0 ? 'asc' : 'desc') : '';
      }
      spacer.style.height = `${list.length * ROW}px`;
      if (toTop) viewport.scrollTop = 0;
      empty.hidden = list.length > 0;
      empty.textContent = filtered
        ? (view === 'live' ? '没有符合筛选条件的连接' : '没有符合筛选条件的记录')
        : (view === 'live' ? '当前没有活动连接' : '还没有结束的连接');
      draw();
      renderDetail();
    }

    // ---- ended connections, fetched while that view is shown
    async function loadEnded() {
      try {
        const data = await api('GET', '/ferry/connections/closed');
        if (!alive) return;
        ended = data?.connections || [];
      } catch {
        if (!alive) return;
        ended = [];
      }
      if (view === 'ended') refresh(false);
      else renderDetail();
    }
    function scheduleEnded() {
      clearTimeout(endedTimer);
      if (!alive || view !== 'ended') return;
      endedTimer = setTimeout(async () => {
        await loadEnded();
        scheduleEnded();
      }, ENDED_POLL_MS);
    }

    // ---- detail panel
    let detailFor = null; // id + the set of fields shown, to rebuild only when that changes
    let detailFields = new Map();
    function choose(id) {
      selected = id;
      lastSeen = null;
      detailFor = null;
      draw();
      renderDetail();
    }

    function findSelected() {
      if (!selected) return null;
      const live = state.conns.connections.find((c) => c.id === selected);
      if (live) return { c: live, ended: false };
      const gone = ended.find((c) => c.id === selected);
      if (gone) return { c: gone, ended: true };
      return null;
    }

    function detailSections(c, isEnded) {
      const m = c.metadata;
      const who = whoOf(c);
      const takeover = takeoverOf(c);
      const direct = isDirect(c);
      const sections = [];
      if (isEnded) {
        const [label, tone] = OUTCOMES[c.outcome] || [c.outcome || '已结束', ''];
        sections.push(['结果', [
          ['outcome', '结果', label, tone],
          c.reason ? ['reason', '原因', c.reason, tone] : null,
          ['end', '结束于', fullTime(c.end)],
        ]]);
      }
      sections.push(['程序', [
        ['who', '名称', who.text, who.tone === 'bad' ? 'warn' : ''],
        m.processPid ? ['pid', 'PID', String(m.processPid)] : null,
        m.processPath ? ['path', '路径', m.processPath, 'mono'] : null,
        m.processOrigin ? ['origin', '创建者或委托方', m.processOriginPath ? `${m.processOrigin}\n${m.processOriginPath}` : m.processOrigin] : null,
        who.note ? ['whoNote', '', who.note, 'note'] : null,
      ]]);
      sections.push(['连接', [
        ['network', '协议', `${(m.network || '').toUpperCase()}${m.ipVersion ? ` · ${m.ipVersion}` : ''}`],
        ['source', '原始来源', hostPort(m.sourceIP, m.sourcePort), 'mono'],
        m.controlSource ? ['control', 'SOCKS5 控制连接', m.controlSource, 'mono'] : null,
        ['original', '原始目标', m.originalDestination || hostOf(c), 'mono'],
        nameOf(m) ? ['domain', m.sniffHost && !m.host ? '嗅探域名' : '域名', nameOf(m)] : null,
        m.sniffHost && !m.host ? ['sniffNote', '', '程序连的是 IP 地址，域名是从连接开头的 TLS 或 HTTP 里读出来的，只用于分流和显示', 'note'] : null,
        m.destinationIP ? ['dstIp', '目标 IP', m.destinationIP, 'mono'] : null,
        c.association ? ['assoc', 'UDP 关联', '同一个 UDP 套接字发往不同目标的数据分行显示，各自记录出口和流量', 'note'] : null,
      ]]);
      sections.push(['接管', [
        ['takeover', '方式', takeover.text],
        takeover.note ? ['takeoverNote', '', takeover.note, 'note'] : null,
        m.inboundAddress ? ['inbound', '入站地址', m.inboundAddress, 'mono'] : null,
      ]]);
      const chain = chainOf(c);
      let entry;
      if (m.remoteDestination) entry = `${m.remoteDestination}${m.remoteReused ? '（复用已有会话）' : ''}`;
      else if (isEnded && ['failed', 'refused', 'rejected'].includes(c.outcome)) entry = '没有连出去';
      else if (!isEnded && m.phase === 'connecting') entry = '正在连接…';
      else if (direct && m.network === 'udp') entry = '直连 UDP 按每个目标地址直接发送';
      else entry = '没有记录';
      sections.push(['分流', [
        ['rule', '命中规则', ruleOf(c) || '没有规则命中'],
        ['chain', '代理链', chain || '—'],
        ['exit', '出口节点', exitOf(c) || '—'],
        m.fallback ? ['fallback', '', `出口是 DIRECT，是因为代理组的失败策略允许直连：${m.fallback}`, 'warn'] : null,
        ['entry', direct ? '实际连接地址' : '服务器入口', entry, m.remoteDestination ? 'mono' : ''],
      ]]);
      const seconds = ((isEnded ? Date.parse(c.end) : Date.now()) - Date.parse(c.start)) / 1000;
      sections.push(['流量', [
        ['up', '上传', formatBytes(c.upload)],
        ['down', '下载', formatBytes(c.download)],
        ['start', '开始于', fullTime(c.start)],
        ['duration', '持续', clock(seconds)],
      ]]);
      return sections.map(([title, rows]) => [title, rows.filter(Boolean)]);
    }

    function renderDetail() {
      if (!selected) {
        showDetail(false);
        return;
      }
      const found = findSelected();
      let c;
      let isEnded;
      if (found) {
        ({ c } = found);
        isEnded = found.ended;
        lastSeen = found;
      } else if (lastSeen) {
        // Gone from the live table and not (yet) in the ended list.
        ({ c } = lastSeen);
        isEnded = lastSeen.ended;
        if (!isEnded && !lastSeen.asked) {
          lastSeen.asked = true;
          loadEnded();
        }
      } else {
        showDetail(false);
        return;
      }
      showDetail(true);
      const gone = !found && !isEnded;
      const sections = detailSections(c, isEnded);
      const shape = `${c.id}|${isEnded}|${gone}|${sections.map(([t, rows]) => `${t}:${rows.map((r) => `${r[0]}/${r[3] || ''}`).join(',')}`).join(';')}`;
      if (shape !== detailFor) {
        detailFor = shape;
        detailFields = new Map();
        detailTitle.textContent = hostOf(c);
        detailTitle.title = hostOf(c);
        const blocks = [];
        if (gone) blocks.push(h('div', { class: 'note-bar', text: '这个连接已经结束' }));
        for (const [title, rows] of sections) {
          const dl = h('dl', { class: 'kv' });
          for (const [key, label, text, tone] of rows) {
            const dd = h('dd', { class: tone || '', text });
            detailFields.set(key, dd);
            if (label) dl.append(h('dt', { text: label }), dd);
            else dl.append(h('dt'), dd);
          }
          blocks.push(h('section', { class: 'detail-section' }, h('h2', { text: title }), dl));
        }
        detailBody.replaceChildren(...blocks);
        detailActions.replaceChildren();
        if (!isEnded && !gone) {
          detailActions.append(h('button', {
            class: 'btn small', type: 'button', text: '关闭这个连接',
            onClick: () => attempt(() => api('DELETE', `/connections/${encodeURIComponent(c.id)}`)),
          }));
        }
        detailActions.hidden = detailActions.childElementCount === 0;
      } else {
        for (const [, rows] of sections) {
          for (const [key, , text] of rows) {
            const dd = detailFields.get(key);
            if (dd && dd.textContent !== text) dd.textContent = text;
          }
        }
      }
    }

    viewport.addEventListener('scroll', draw, { passive: true });
    const resize = new ResizeObserver(draw);
    resize.observe(viewport);
    const onKey = (event) => {
      if (event.key === 'Escape' && selected) choose(null);
    };
    document.addEventListener('keydown', onKey);

    buildHead();
    const off = on('connections', () => {
      if (view === 'live') refresh(false);
      else renderDetail();
    });
    refresh(true);

    return () => {
      alive = false;
      clearTimeout(endedTimer);
      off();
      resize.disconnect();
      document.removeEventListener('keydown', onKey);
      release();
    };
  },
};
