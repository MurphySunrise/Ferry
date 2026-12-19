import { api } from '../api.js';
import { on, state } from '../store.js';
import { debounce, h } from '../util.js';

const ROW = 30; // px; must match .rule-row in styles.css
const OVERSCAN = 8;

export default {
  id: 'rules',
  title: '规则',
  fill: true,
  mount(root, actions) {
    let all = [];
    let list = [];
    let loadedFor;
    let alive = true;

    const count = h('span', { class: 'muted num' });
    const input = h('input', { class: 'input', type: 'search', placeholder: '筛选类型、内容、目标' });
    actions.append(count, input);

    // Only the rows in view exist in the DOM; `spacer` gives the scrollbar its full length.
    const windowEl = h('div', { class: 'vwindow' });
    const spacer = h('div', { class: 'vspacer' }, windowEl);
    const viewport = h('div', { class: 'tbody vlist' }, spacer);
    const empty = h('div', { class: 'table-empty', hidden: true });
    root.append(h('div', { class: 'panel table rule-table' },
      h('div', { class: 'thead row rule-row' },
        h('div', { class: 'cell c-index', text: '#' }), h('div', { class: 'cell c-type', text: '类型' }),
        h('div', { class: 'cell c-payload', text: '内容' }), h('div', { class: 'cell c-proxy', text: '目标' })),
      viewport, empty,
    ));

    function draw() {
      const first = Math.max(0, Math.floor(viewport.scrollTop / ROW) - OVERSCAN);
      const last = Math.min(list.length, Math.ceil((viewport.scrollTop + viewport.clientHeight) / ROW) + OVERSCAN);
      windowEl.style.transform = `translateY(${first * ROW}px)`;
      const rows = [];
      for (let i = first; i < last; i++) {
        const rule = list[i];
        rows.push(h('div', { class: 'row rule-row' },
          h('div', { class: 'cell c-index num muted', text: String(rule.index) }),
          h('div', { class: 'cell c-type', text: rule.type }),
          h('div', { class: 'cell c-payload', text: rule.payload || '—', title: rule.payload }),
          h('div', { class: 'cell c-proxy', text: rule.proxy, title: rule.proxy }),
        ));
      }
      windowEl.replaceChildren(...rows);
    }

    function applyFilter() {
      const q = input.value.trim().toLowerCase();
      list = q ? all.filter((r) => r.search.includes(q)) : all;
      spacer.style.height = `${list.length * ROW}px`;
      viewport.scrollTop = 0;
      count.textContent = q ? `${list.length} / ${all.length} 条规则` : `${all.length} 条规则`;
      empty.hidden = list.length > 0;
      empty.textContent = all.length ? '没有符合筛选条件的规则' : '当前订阅没有规则';
      draw();
    }

    async function load() {
      loadedFor = state.status?.profile;
      try {
        const data = await api('GET', '/rules');
        all = (data.rules || []).map((r, i) => ({
          index: i + 1, type: r.type, payload: r.payload || '', proxy: r.proxy,
          search: `${r.type} ${r.payload} ${r.proxy}`.toLowerCase(),
        }));
      } catch {
        all = [];
      }
      if (alive) applyFilter();
    }

    viewport.addEventListener('scroll', draw, { passive: true });
    input.addEventListener('input', debounce(applyFilter, 120));
    const resize = new ResizeObserver(draw);
    resize.observe(viewport);
    // A different profile means a different rule list.
    const off = on('status', () => {
      if (state.status && state.status.profile !== loadedFor) load();
    });
    load();

    return () => {
      alive = false;
      off();
      resize.disconnect();
    };
  },
};
