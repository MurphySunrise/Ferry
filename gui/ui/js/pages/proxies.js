import { api } from '../api.js';
import { on, state } from '../store.js';
import { attempt, emptyState, segmented, toast } from '../ui.js';
import { clear, delayClass, delayText, h, icon, typeName } from '../util.js';

const TEST_URL = 'http://www.gstatic.com/generate_204';
const REFRESH_MS = 5000;

const collapsed = new Set(JSON.parse(localStorage.getItem('ferry.collapsed') || '[]'));
const saveCollapsed = () => localStorage.setItem('ferry.collapsed', JSON.stringify([...collapsed]));
/** The list of unusable nodes starts folded; this remembers that it was opened. */
const UNAVAILABLE_KEY = 'ferry.unavailableOpen';

/** Why a group cannot carry a connection, in a few words (the core's `state`). */
const STATE_LABELS = {
  empty: '没有可用成员',
  'all-dead': '成员全部失效',
  'member-failed': '当前成员走不通',
  'needs-choice': '等待选择',
  loop: '互相引用',
  missing: '策略不存在',
  unavailable: '不可用',
};
const POLICY_FROM = { default: '默认', profile: '订阅里设定', user: '你的设置' };

/** A group that cannot carry a connection the way it should. */
const failing = (p) => !!p?.state && p.state !== 'ok';
/**
 * A selector that works, but not through the member that was asked for (the
 * saved choice is no longer a member, or the profile's first member is
 * unusable): the core reports that member as `wanted`.
 */
const standingIn = (p) => !!p?.wanted && !failing(p);

export default {
  id: 'proxies',
  title: '代理',
  mount(root, _actions, { go }) {
    let proxies = null;
    let unavailable = {};
    let lastKey = '';
    let alive = true;
    let reloading = state.switchingProfile;
    let request = 0;
    const testing = new Set();
    const settingPolicy = new Set();

    /** Latency of a node, or of the node a group actually sends connections to. */
    function latency(name, depth = 0) {
      const p = proxies?.[name];
      if (!p || depth > 8) return undefined;
      if (p.all) return p.exit && p.exit !== name ? latency(p.exit, depth + 1) : undefined;
      return p.history?.length ? p.history[p.history.length - 1].delay : undefined;
    }

    async function load() {
      const seq = ++request;
      try {
        const data = await api('GET', '/proxies');
        if (!alive || seq !== request) return;
        reloading = state.switchingProfile || !!data.reloading;
        proxies = data.proxies || {};
        unavailable = data.unavailable || {};
      } catch {
        return; // the banner already says the core is unreachable
      }
      if (alive) render();
    }

    async function select(group, name) {
      if (reloading || group.now === name) return;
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

    async function setPolicy(group, policy) {
      if (reloading || group.onFailure === policy || settingPolicy.has(group.name)) return;
      settingPolicy.add(group.name);
      const ok = await attempt(() => api('PUT', `/ferry/groups/${encodeURIComponent(group.name)}/failure`, { policy }));
      settingPolicy.delete(group.name);
      if (ok) {
        toast(policy === 'direct'
          ? `${group.name} 没有可用成员时，连接会不经代理直接发出`
          : `${group.name} 没有可用成员时，连接会被拒绝`, policy === 'direct' ? 'error' : 'ok');
      }
      await load();
      if (alive) render(true);
    }

    /**
     * A server name can resolve to several addresses. The core measures each
     * one (smoothed delay, jitter, success rate, recent tests) and picks the
     * one new connections go to, with some hysteresis: `address` is that one,
     * `addressChoice`/`addressReason` say why, and `addresses` lists them all,
     * the one in use first. Shown only when there is something to choose
     * between.
     */
    const CHOICE_LABELS = {
      best: '评分最好',
      kept: '差距不大，未切换',
      holding: '观察更好的地址',
      switched: '已切换到更好的地址',
      failover: '原地址失败，已换',
      'first-to-answer': '最先连通',
      given: '按测速指定',
      restored: '沿用上次选择',
      none: '按 DNS 顺序',
    };

    function addressSummary(p) {
      const list = p?.addresses;
      if (!list || list.length < 2) return null;
      const working = list.filter((a) => a.working).length;
      const label = CHOICE_LABELS[p.addressChoice] || '';
      if (!p.address) return `${list.length} 个地址 · ${label || '按 DNS 顺序'}`;
      if (!working && list.every((a) => a.delay === 0)) return `${list.length} 个地址都不通`;
      return `${p.address} · ${working}/${list.length} 可用${label ? ` · ${label}` : ''}`;
    }

    const fmtMs = (x) => (x == null ? '—' : `${Math.round(x)} ms`);
    const shortTime = (iso) => {
      if (!iso) return '';
      const d = new Date(iso);
      return `${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}`;
    };

    function addressDetail(name, p) {
      const list = p?.addresses;
      if (!list || list.length < 2) return name;
      const rows = list.map((a) => {
        const head = `${a.ip}${a.inUse ? '（使用中）' : ''}${a.stale ? '（网络已变化，待重测）' : ''}`;
        const facts = [];
        if (a.avgDelay != null) facts.push(`平均 ${fmtMs(a.avgDelay)}`, `抖动 ${fmtMs(a.jitter)}`);
        if (a.successRate != null) facts.push(`成功率 ${Math.round(a.successRate * 100)}%`);
        if (a.connectMs != null) facts.push(`建连 ${fmtMs(a.connectMs)}`);
        if (a.testFailures) facts.push(`连续 ${a.testFailures} 次测速失败`);
        if (a.connectFailures) facts.push(`连续 ${a.connectFailures} 次连接失败`);
        if (!facts.length) facts.push('还没测过');
        facts.push(a.ttl != null ? `DNS 有效期还剩 ${a.ttl} 秒` : 'DNS 已不再返回');
        const recent = (a.history || []).slice(-6)
          .map((r) => `${shortTime(r.time)} ${r.delay > 0 ? `${r.delay}` : '不通'}`)
          .join('，');
        return [`${head}`, `  ${facts.join(' · ')}`, recent ? `  最近测速：${recent}` : null].filter(Boolean).join('\n');
      });
      return [
        name,
        `服务器 ${p.server} 有 ${list.length} 个地址，当前使用 ${p.address || '（未选定）'}`,
        `原因：${p.addressReason || CHOICE_LABELS[p.addressChoice] || ''}`,
        '',
        ...rows,
      ].join('\n');
    }

    /** What a connection sent to group `p` leaves through, as a few words. */
    function exitText(p) {
      if (!p?.exit) return '';
      if (p.exit === 'REJECT' && failing(p)) return '拒绝连接';
      if (p.exitByPolicy) return `${p.exit}（按失败策略）`;
      return p.exit;
    }

    function nodeCard(group, name) {
      const p = proxies[name];
      const busy = testing.has(group.name);
      const selectable = group.type === 'Selector';
      const selected = group.now === name;
      const sub = p?.all ? `${typeName(p.type)} · ${exitText(p)}` : typeName(p?.type);
      const addresses = addressSummary(p);
      // A member that is itself a failing group says so instead of a latency.
      const broken = p?.all && failing(p) && !p.exitByPolicy;
      const ms = busy || broken ? undefined : latency(name);
      return h(selectable ? 'button' : 'div', {
        class: `node${selected ? ' selected' : ''}${selectable ? ' selectable' : ''}${broken ? ' failing' : ''}`,
        type: selectable ? 'button' : null,
        disabled: selectable && reloading,
        title: broken ? `${name}\n${p.reason || STATE_LABELS[p.state] || ''}` : addressDetail(name, p),
        onClick: selectable ? () => select(group, name) : null,
      },
        h('div', { class: 'node-name', text: name }),
        h('div', { class: 'node-meta' },
          h('span', { class: 'node-type', text: sub }),
          broken
            ? h('span', { class: 'delay dead', text: STATE_LABELS[p.state] || '不可用' })
            : h('span', { class: `delay ${delayClass(ms)} num`, text: busy ? '…' : delayText(ms) }),
        ),
        addresses ? h('div', { class: 'node-addr num', text: addresses }) : null,
      );
    }

    /** A member the profile lists that can never be used: shown, not clickable. */
    function unavailableCard(group, { name, reason }) {
      const selected = group.now === name;
      return h('div', { class: `node unavailable${selected ? ' selected' : ''}`, title: `${name}\n${reason}` },
        h('div', { class: 'node-name', text: name }),
        h('div', { class: 'node-meta' },
          h('span', { class: 'node-type', text: reason }),
          h('span', { class: 'delay dead', text: '不可用' }),
        ),
      );
    }

    function stateBadges(group) {
      const badges = [];
      if (failing(group)) badges.push(h('span', { class: 'badge bad', text: STATE_LABELS[group.state] || group.state }));
      if (group.exitByPolicy) badges.push(h('span', { class: 'badge warn', text: '按失败策略直连' }));
      if (standingIn(group)) badges.push(h('span', { class: 'badge warn', text: '正在回退', title: group.reason || '' }));
      return badges;
    }

    function nowText(group) {
      const parts = [];
      if (group.now) {
        const unusable = (group.unavailable || []).some((u) => u.name === group.now);
        const standIn = standingIn(group) ? `（顶替 ${group.wanted}）` : '';
        parts.push(h('span', { text: `当前：${group.now}${unusable ? '（不可用）' : standIn}` }));
      }
      // The exit is worth naming when it is not simply the member shown.
      if (group.exit && (group.exit !== group.now || failing(group))) {
        const refused = group.exit === 'REJECT' && failing(group);
        if (parts.length) parts.push(' · ');
        parts.push(h('span', {
          class: refused ? 'exit bad' : group.exitByPolicy ? 'exit warn' : 'exit',
          text: `实际出口：${exitText(group)}`,
        }));
      }
      return parts;
    }

    function policyRow(group) {
      const control = segmented([['reject', '拒绝连接'], ['direct', '直连']], (value) => setPolicy(group, value));
      control.classList.add('small');
      control.set(group.onFailure || 'reject');
      for (const button of control.querySelectorAll('button')) button.disabled = reloading;
      const from = POLICY_FROM[group.onFailureFrom] || '';
      return h('div', { class: 'group-policy' },
        h('span', { text: '没有可用成员时' }),
        control,
        h('span', { class: 'muted', text: from ? `（${from}）` : '' }),
      );
    }

    function section(group) {
      const isOpen = !collapsed.has(group.name);
      const busy = testing.has(group.name);
      const usable = group.all.length;
      const unusable = (group.unavailable || []).length;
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
        ...stateBadges(group),
        h('span', { class: 'group-now', title: group.reason || group.now || '' }, nowText(group)),
        h('span', { class: 'group-count', text: unusable ? `${usable} 个可用 · ${unusable} 个不可用` : `${usable} 个节点` }),
        h('button', { class: 'btn small', type: 'button', disabled: busy || !usable, text: busy ? '测速中…' : '测速', onClick: () => test(group) }),
      );
      const degraded = group.exitByPolicy || standingIn(group);
      const el = h('section', { class: `group${failing(group) || degraded ? (degraded ? ' degraded' : ' failing') : ''}` }, head);
      // Why it fails is shown folded or not: a failing group must never look healthy.
      if (failing(group) && group.reason) {
        const text = group.exitByPolicy
          ? `${group.reason}`
          : `${group.reason}。发往这个组的连接会被拒绝${group.type === 'Selector' && usable ? '，可以改选一个能用的成员' : ''}。`;
        el.append(h('div', { class: `group-alert${group.exitByPolicy ? ' warn' : ''}`, text }));
      } else if (standingIn(group) && group.reason) {
        // Working, through a member nobody chose: say which, and that it
        // will not be allowed to end on a direct connection.
        el.append(h('div', { class: 'group-alert warn', text: `${group.reason}。顶替期间这个组不会走直连：顶替的成员一旦通向直连，连接会被拒绝，直到你重新选择。` }));
      }
      if (isOpen) {
        if (group.type !== 'Selector' && usable) {
          el.append(h('div', { class: 'group-hint', text: '这个组由内核自动挑选节点，不能手动切换' }));
        }
        el.append(policyRow(group));
        const cards = [
          ...group.all.filter((name) => proxies[name]).map((name) => nodeCard(group, name)),
          ...(group.unavailable || []).map((u) => unavailableCard(group, u)),
        ];
        if (cards.length) el.append(h('div', { class: 'nodes' }, cards));
        else el.append(h('div', { class: 'group-hint', text: '这个组没有成员' }));
      }
      return el;
    }

    /** The profile's nodes and groups that could not be built, with the reasons. */
    function unavailableSection() {
      const names = Object.keys(unavailable);
      if (!names.length) return null;
      const isOpen = localStorage.getItem(UNAVAILABLE_KEY) === '1';
      const el = h('section', { class: 'group' },
        h('div', { class: 'group-head' },
          h('button', {
            class: `group-toggle${isOpen ? ' open' : ''}`, type: 'button', 'aria-expanded': String(isOpen),
            onClick: () => {
              localStorage.setItem(UNAVAILABLE_KEY, isOpen ? '0' : '1');
              render(true);
            },
          }, icon('chevron', 14), h('span', { class: 'group-name', text: '不可用的节点和代理组' })),
          h('span', { class: 'group-now', text: '订阅里写了，但 Ferry 用不了；指向它们的连接会被拒绝，不会改为直连' }),
          h('span', { class: 'group-count', text: `${names.length} 个` }),
        ),
      );
      if (isOpen) {
        el.append(h('div', { class: 'unavail-list' },
          names.map((name) => h('div', { class: 'unavail-row' },
            h('span', { class: 'unavail-name', text: name, title: name }),
            h('span', { class: 'unavail-reason', text: unavailable[name], title: unavailable[name] }),
          ))));
      }
      return el;
    }

    function render(force = false) {
      if (!proxies) return;
      const mode = state.configs?.mode;
      const config = state.status?.config;
      const order = [...(state.status?.groups || [])];
      if (mode === 'global' && proxies.GLOBAL) order.unshift('GLOBAL');
      const key = JSON.stringify([proxies, unavailable, order, reloading, mode, config?.state, config?.reason]);
      if (!force && key === lastKey) return;
      lastKey = key;

      const groups = order.map((name) => proxies[name]).filter((g) => g?.all);
      clear(root);
      if (reloading) root.append(h('div', { class: 'note-bar', text: '配置切换中，更新完成后即可选择节点和失败策略。' }));
      if (config?.state === 'blocked') {
        root.append(emptyState(
          '没有可用的配置，所有连接都会被拒绝',
          `${config.reason || ''}。请在订阅页更新、更换或删除这个订阅。`,
          h('button', { class: 'btn primary', type: 'button', text: '去订阅页', onClick: () => go('profiles') }),
        ));
        return;
      }
      if (mode === 'direct') {
        root.append(h('div', { class: 'note-bar', text: '当前是直连模式，所有连接都不经过代理；下面的选择在切回规则或全局模式后生效。' }));
      }
      const broken = groups.filter((g) => failing(g) && !g.exitByPolicy).length;
      if (broken) {
        root.append(h('div', { class: 'note-bar bad', text: `有 ${broken} 个代理组现在没法转发，发往它们的连接会被拒绝。原因写在各组下面。` }));
      }
      if (!groups.length) {
        root.append(emptyState(
          state.status?.profile ? '当前订阅里没有代理组' : '还没有订阅',
          state.status?.profile ? '' : '导入一个订阅后，这里会列出它的代理组和节点。',
          state.status?.profile ? null : h('button', { class: 'btn primary', type: 'button', text: '去导入订阅', onClick: () => go('profiles') }),
        ));
      } else {
        root.append(...groups.map(section));
      }
      const extra = unavailableSection();
      if (extra) root.append(extra);
    }

    const off = on('status', () => render());
    const offSwitch = on('profile-switch', (busy) => {
      ++request;
      reloading = true;
      render();
      if (!busy) load(); // unlock only after a fresh list, never replay old clicks
    });
    const timer = setInterval(load, REFRESH_MS);
    load();

    return () => {
      alive = false;
      off();
      offSwitch();
      clearInterval(timer);
    };
  },
};
