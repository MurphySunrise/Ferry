import { api } from '../api.js';
import { on, state, use } from '../store.js';
import { attempt, confirmButton } from '../ui.js';
import { clock, formatBytes, h, icon } from '../util.js';

const MAX_ROWS = 300;
const COLUMNS = [
  ['process', '进程'], ['host', '远端'], ['network', '网络'], ['rule', '规则'], ['chain', '链路'],
  ['upload', '上传'], ['download', '下载'], ['start', '时长'],
];
const SORTABLE = new Set(['process', 'host', 'upload', 'download', 'start']);

const hostOf = (c) => `${c.metadata.host || c.metadata.destinationIP || '?'}:${c.metadata.destinationPort}`;
const processOf = (c) => c.metadata.process || '';
const chainOf = (c) => [...(c.chains || [])].reverse().join(' → ');
const ruleOf = (c) => (c.rulePayload ? `${c.rule} · ${c.rulePayload}` : c.rule || '');

export default {
  id: 'connections',
  title: '连接',
  fill: true,
  mount(root, actions) {
    const release = use('connections');
    let filter = '';
    let sort = { key: 'start', dir: -1 };
    const rows = new Map();

    const count = h('span', { class: 'muted num' });
    const input = h('input', {
      class: 'input', type: 'search', placeholder: '筛选主机、规则、节点、进程',
      onInput: () => {
        filter = input.value.trim().toLowerCase();
        render();
      },
    });
    const closeAll = confirmButton('关闭全部', '确认关闭全部', () => attempt(() => api('DELETE', '/connections')));
    actions.append(count, input, closeAll);

    const headCells = COLUMNS.map(([key, label]) => {
      if (!SORTABLE.has(key)) return h('div', { class: `cell c-${key}`, text: label });
      return h('button', {
        class: `cell c-${key} sort`, type: 'button', text: label,
        dataset: { key },
        onClick: () => {
          sort = sort.key === key ? { key, dir: -sort.dir } : { key, dir: key === 'host' || key === 'process' ? 1 : -1 };
          render();
        },
      });
    });
    const body = h('div', { class: 'tbody' });
    const more = h('div', { class: 'table-note', hidden: true });
    const empty = h('div', { class: 'table-empty', hidden: true });
    root.append(h('div', { class: 'panel table conn-table' },
      h('div', { class: 'thead row' }, headCells, h('div', { class: 'cell c-x' })),
      body, empty, more,
    ));

    function createRow(c) {
      const port = h('span', { class: 'muted num' });
      const who = h('span');
      const cells = {
        process: h('div', { class: 'cell c-process' }, who, port),
        host: h('div', { class: 'cell c-host' }),
        network: h('div', { class: 'cell c-network muted' }),
        rule: h('div', { class: 'cell c-rule muted' }),
        chain: h('div', { class: 'cell c-chain' }),
        upload: h('div', { class: 'cell c-upload num' }),
        download: h('div', { class: 'cell c-download num' }),
        start: h('div', { class: 'cell c-start num muted' }),
      };
      const close = h('button', {
        class: 'icon-btn', type: 'button', title: '关闭这个连接', 'aria-label': '关闭这个连接',
        onClick: () => attempt(() => api('DELETE', `/connections/${encodeURIComponent(c.id)}`)),
      }, icon('close', 12));
      const el = h('div', { class: 'row' }, Object.values(cells), h('div', { class: 'cell c-x' }, close));
      return { el, cells, who, port, last: {} };
    }

    function setText(row, key, text, title) {
      if (row.last[key] === text) return;
      row.last[key] = text;
      row.cells[key].textContent = text;
      if (title !== undefined) row.cells[key].title = title;
    }

    function render() {
      const all = state.conns.connections;
      let list = all;
      if (filter) {
        list = all.filter((c) => `${hostOf(c)} ${c.metadata.destinationIP} ${ruleOf(c)} ${chainOf(c)} ${c.metadata.process} ${c.metadata.processOrigin || ''} ${c.metadata.sourcePort} ${c.metadata.network}`.toLowerCase().includes(filter));
      }
      const value = (c) => (sort.key === 'host' ? hostOf(c) : sort.key === 'process' ? processOf(c).toLowerCase() : sort.key === 'start' ? -Date.parse(c.start) : c[sort.key]);
      list = [...list].sort((a, b) => {
        const va = value(a), vb = value(b);
        return (va < vb ? -1 : va > vb ? 1 : 0) * sort.dir;
      });
      const shown = list.slice(0, MAX_ROWS);

      count.textContent = filter ? `${list.length} / ${all.length} 个连接` : `${all.length} 个连接`;
      for (const cell of headCells) {
        if (cell.dataset.key) cell.dataset.dir = cell.dataset.key === sort.key ? (sort.dir > 0 ? 'asc' : 'desc') : '';
      }

      const now = Date.now();
      const seen = new Set();
      let previous = null;
      for (const c of shown) {
        let row = rows.get(c.id);
        if (!row) {
          row = createRow(c);
          rows.set(c.id, row);
        }
        const host = hostOf(c);
        const m = c.metadata;
        const whoText = m.processOrigin ? `${processOf(c)}（${m.processOrigin}）` : processOf(c) || '—';
        if (row.last.process !== whoText) {
          row.last.process = whoText;
          row.who.textContent = whoText;
          row.port.textContent = ` :${m.sourcePort}`;
          row.cells.process.title = [
            processOf(c) ? `程序：${processOf(c)}` : '没有查到是哪个程序',
            m.processPath ? `路径：${m.processPath}` : '',
            m.processOrigin ? `创建者或委托方：${m.processOrigin}` : '',
            `本机地址：${m.sourceIP}:${m.sourcePort}`,
          ].filter(Boolean).join('\n');
        }
        const hostTitle = [host, m.host && m.destinationIP ? `地址：${m.destinationIP}` : '', m.sniffHost ? '域名是从连接的开头读出来的' : ''].filter(Boolean).join('\n');
        setText(row, 'host', host, hostTitle);
        setText(row, 'network', `${(m.network || '').toUpperCase()}`, `入站：${m.type}\n来源：${m.sourceIP}:${m.sourcePort}`);
        setText(row, 'rule', ruleOf(c), ruleOf(c));
        setText(row, 'chain', chainOf(c), chainOf(c));
        setText(row, 'upload', formatBytes(c.upload));
        setText(row, 'download', formatBytes(c.download));
        setText(row, 'start', clock((now - Date.parse(c.start)) / 1000));
        const expected = previous ? previous.el.nextSibling : body.firstChild;
        if (row.el !== expected) body.insertBefore(row.el, expected);
        previous = row;
        seen.add(c.id);
      }
      for (const [id, row] of rows) {
        if (!seen.has(id)) {
          row.el.remove();
          rows.delete(id);
        }
      }
      more.hidden = list.length <= MAX_ROWS;
      more.textContent = `只显示前 ${MAX_ROWS} 条，用筛选缩小范围`;
      empty.hidden = shown.length > 0;
      empty.textContent = filter ? '没有符合筛选条件的连接' : '当前没有活动连接';
    }

    const off = on('connections', render);
    render();
    return () => {
      off();
      release();
    };
  },
};
