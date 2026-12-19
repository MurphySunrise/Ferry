import { api } from '../api.js';
import { on, state } from '../store.js';
import { attempt, emptyState } from '../ui.js';
import { clear, delayClass, delayText, h, icon, typeName } from '../util.js';

const TEST_URL = 'http://www.gstatic.com/generate_204';
const REFRESH_MS = 5000;

const collapsed = new Set(JSON.parse(localStorage.getItem('ferry.collapsed') || '[]'));
const saveCollapsed = () => localStorage.setItem('ferry.collapsed', JSON.stringify([...collapsed]));

export default {
  id: 'proxies',
  title: '代理',
  mount(root, _actions, { go }) {
    let proxies = null;
    let lastKey = '';
    let alive = true;
    const testing = new Set();

    /** Latency of a node, or of whatever a group currently points at. */
    function latency(name, depth = 0) {
      const p = proxies?.[name];
      if (!p || depth > 8) return undefined;
      if (p.all) return latency(p.now, depth + 1);
      return p.history?.length ? p.history[p.history.length - 1].delay : undefined;
    }

    async function load() {
      try {
        proxies = (await api('GET', '/proxies')).proxies || {};
      } catch {
        return; // the banner already says the core is unreachable
      }
      if (alive) render();
    }

    async function select(group, name) {
      if (group.now === name) return;
      group.now = name; // show it at once; load() confirms
      render(true);
      await attempt(() => api('PUT', `/proxies/${encodeURIComponent(group.name)}`, { name }));
      load();
    }

    async function test(group) {
      if (testing.has(group.name)) return;
      testing.add(group.name);
      render(true);
      await attempt(() => api('GET', `/group/${encodeURIComponent(group.name)}/delay?url=${encodeURIComponent(TEST_URL)}&timeout=5000`));
      testing.delete(group.name);
      await load();
      if (alive) render(true);
    }

    /**
     * A server name can resolve to several addresses. The core tests each one
     * and reports them best first in `addresses`, with the one in use in
     * `address`. Shown only when there is something to choose between.
     */
    function addressSummary(p) {
      const list = p?.addresses;
      if (!list || list.length < 2) return null;
      const working = list.filter((a) => a.delay > 0).length;
      if (!working) return `${list.length} 个地址都不通`;
      return `${p.address ?? list[0].ip} · ${working}/${list.length} 可用`;
    }

    function addressDetail(name, p) {
      const list = p?.addresses;
      if (!list || list.length < 2) return name;
      const rows = list.map((a) => {
        const result = a.delay > 0 ? `${a.delay} ms` : '不通';
        return `${a.ip}  ${result}${a.ip === p.address ? '（使用中）' : ''}`;
      });
      return [name, `服务器 ${p.server} 的各个地址：`, ...rows].join('\n');
    }

    function nodeCard(group, name) {
      const p = proxies[name];
      const ms = testing.has(group.name) ? undefined : latency(name);
      const selectable = group.type === 'Selector';
      const selected = group.now === name;
      const sub = p?.all ? `${typeName(p.type)} · ${p.now ?? ''}` : typeName(p?.type);
      const addresses = addressSummary(p);
      return h(selectable ? 'button' : 'div', {
        class: `node${selected ? ' selected' : ''}${selectable ? ' selectable' : ''}`,
        type: selectable ? 'button' : null,
        title: addressDetail(name, p),
        onClick: selectable ? () => select(group, name) : null,
      },
        h('div', { class: 'node-name', text: name }),
        h('div', { class: 'node-meta' },
          h('span', { class: 'node-type', text: sub }),
          h('span', { class: `delay ${delayClass(ms)} num`, text: testing.has(group.name) ? '…' : delayText(ms) }),
        ),
        addresses ? h('div', { class: 'node-addr num', text: addresses }) : null,
      );
    }

    function section(group) {
      const isOpen = !collapsed.has(group.name);
      const busy = testing.has(group.name);
      const head = h('div', { class: 'group-head' },
        h('button', {
          class: `group-toggle${isOpen ? ' open' : ''}`, type: 'button', 'aria-expanded': String(isOpen),
          onClick: () => {
            if (isOpen) collapsed.add(group.name);
            else collapsed.delete(group.name);
            saveCollapsed();
            render(true);
          },
        }, icon('chevron', 14), h('span', { class: 'group-name', text: group.name })),
        h('span', { class: 'badge', text: typeName(group.type) }),
        h('span', { class: 'group-now', title: group.now || '' }, group.now ? `当前：${group.now}` : ''),
        h('span', { class: 'group-count', text: `${group.all.length} 个节点` }),
        h('button', { class: 'btn small', type: 'button', disabled: busy, text: busy ? '测速中…' : '测速', onClick: () => test(group) }),
      );
      const el = h('section', { class: 'group' }, head);
      if (isOpen) {
        if (group.type !== 'Selector') {
          el.append(h('div', { class: 'group-hint', text: '这个组由内核自动挑选节点，不能手动切换' }));
        }
        el.append(h('div', { class: 'nodes' }, group.all.filter((name) => proxies[name]).map((name) => nodeCard(group, name))));
      }
      return el;
    }

    function render(force = false) {
      if (!proxies) return;
      const mode = state.configs?.mode;
      const order = [...(state.status?.groups || [])];
      if (mode === 'global' && proxies.GLOBAL) order.unshift('GLOBAL');
      const key = JSON.stringify([proxies, order, mode]);
      if (!force && key === lastKey) return;
      lastKey = key;

      const groups = order.map((name) => proxies[name]).filter((g) => g?.all);
      clear(root);
      if (mode === 'direct') {
        root.append(h('div', { class: 'note-bar', text: '当前是直连模式，所有连接都不经过代理；下面的选择在切回规则或全局模式后生效。' }));
      }
      if (!groups.length) {
        root.append(emptyState(
          state.status?.profile ? '当前订阅里没有代理组' : '还没有订阅',
          state.status?.profile ? '' : '导入一个订阅后，这里会列出它的代理组和节点。',
          state.status?.profile ? null : h('button', { class: 'btn primary', type: 'button', text: '去导入订阅', onClick: () => go('profiles') }),
        ));
        return;
      }
      root.append(...groups.map(section));
    }

    const off = on('status', () => render());
    const timer = setInterval(load, REFRESH_MS);
    load();

    return () => {
      alive = false;
      off();
      clearInterval(timer);
    };
  },
};
