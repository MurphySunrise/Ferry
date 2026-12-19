import { api } from '../api.js';
import { HISTORY, on, refreshStatus, state, use } from '../store.js';
import { attempt, segmented, toast, toggle } from '../ui.js';
import { formatBytes, formatSpeed, h, spanText, svg } from '../util.js';
import { FEATURES, feature, stateChip, stateNote, stateText, stateTip, tone } from '../features.js';

const MODE_NOTES = {
  rule: '按订阅里的规则决定每个连接直连还是走代理',
  global: '所有连接都走「GLOBAL」组里选中的节点',
  direct: '所有连接都直连，不经过代理',
};

function switchCard(name, onChange) {
  const stateText = h('span');
  const dot = h('span', { class: 'dot' });
  const note = h('div', { class: 'toggle-note' });
  // A second line for what the system really does, when that is known.
  const real = h('div', { class: 'toggle-real', hidden: true });
  const control = toggle({ label: name, large: true, onChange });
  const el = h('div', { class: 'panel toggle-card' },
    h('div', { class: 'toggle-main' },
      h('div', { class: 'toggle-name', text: name }),
      h('div', { class: 'toggle-state' }, dot, stateText),
      note,
      real,
    ),
    control,
  );
  return {
    el,
    control,
    real,
    /**
     * checked: what was asked for (the switch). tone and text: what was
     * observed: 'ok' | 'run' | 'warn' | 'bad' | 'off'.
     */
    set(checked, tone, text, noteContent, tip = '') {
      control.set(checked);
      el.dataset.tone = tone;
      dot.className = `dot ${tone}`;
      stateText.textContent = text;
      stateText.parentElement.title = tip;
      note.replaceChildren(...[noteContent].flat(Infinity).filter(Boolean));
    },
  };
}

function sparkline() {
  const W = 300, H = 72;
  const area = svg('path', { class: 'spark-area' });
  const down = svg('polyline', { class: 'spark-down' });
  const up = svg('polyline', { class: 'spark-up' });
  const el = svg('svg', { viewBox: `0 0 ${W} ${H}`, preserveAspectRatio: 'none', class: 'spark', role: 'img', 'aria-label': '最近一分钟的上传和下载速度' }, area, down, up);
  const peak = h('div', { class: 'spark-peak num' });
  return {
    el: h('div', { class: 'spark-wrap' }, el, peak),
    draw(history) {
      const max = Math.max(16 * 1024, ...history.map((p) => Math.max(p.up, p.down)));
      const x = (i) => ((i / (HISTORY - 1)) * W).toFixed(1);
      const y = (v) => (H - 2 - (v / max) * (H - 6)).toFixed(1);
      const line = (key) => history.map((p, i) => `${x(i)},${y(p[key])}`).join(' ');
      down.setAttribute('points', line('down'));
      up.setAttribute('points', line('up'));
      area.setAttribute('d', `M0,${H} L${history.map((p, i) => `${x(i)},${y(p.down)}`).join(' L')} L${W},${H} Z`);
      peak.textContent = `纵轴上限 ${formatSpeed(max)}`;
    },
  };
}

const SERVICE_STATES = {
  ours: '指向 Ferry',
  partial: '部分指向 Ferry',
  other: '被其他程序占用',
  off: '未设代理',
  disabled: '服务已停用',
  tunnel: '隧道接口，不设代理',
  unknown: '读不出来',
};

/**
 * One line about what the system really does with its proxy settings, from
 * GET /ferry/sysproxy, and the per-service detail for the tooltip.
 */
function describeReal(real) {
  if (!real) return null;
  const tip = real.services.map((s) => `${s.service}：${SERVICE_STATES[s.state] || s.state}${s.detail ? `（${s.detail}）` : ''}`);
  if (real.pending?.length) tip.push(`暂时不在、回来后再恢复：${real.pending.join('、')}`);
  if (real.error) return { tone: 'bad', text: `读不到系统的代理设置：${real.error}`, tip: tip.join('\n') };
  const active = real.services.filter((s) => !['disabled', 'tunnel'].includes(s.state));
  const by = (state) => active.filter((s) => s.state === state);
  const names = (list) => list.map((s) => s.service).join('、');
  const [ours, partial, other] = [by('ours'), by('partial'), by('other')];
  let text;
  let tone = 'muted';
  if (!active.length) {
    text = '系统里没有启用的网络服务';
  } else if (ours.length === active.length) {
    text = `实际：${active.length} 个网络服务都指向 Ferry`;
    tone = 'ok';
  } else if (ours.length || partial.length) {
    text = `实际：${ours.length}/${active.length} 个网络服务完全指向 Ferry`;
    if (partial.length) text += `，${names(partial)} 只有部分指向`;
    if (other.length) text += `，${names(other)} 被其他程序占用`;
    tone = 'warn';
  } else if (other.length) {
    text = `实际：${names(other)} 的代理被其他程序占用`;
    tone = 'warn';
  } else {
    text = '实际：没有网络服务指向 Ferry';
  }
  return { tone, text, tip: tip.join('\n') };
}

/** One cell per feature: its observed state at a glance; a click goes where it is set. */
function featureGrid(go) {
  const cells = new Map();
  const el = h('div', { class: 'panel features', role: 'list', 'aria-label': '各项功能的实际状态' });
  // System proxy and TUN have their own cards above.
  for (const [key, name, target] of FEATURES.filter(([key]) => key !== 'sysProxy' && key !== 'tun')) {
    const chip = h('span');
    const note = h('div', { class: 'feature-note' });
    const props = { class: 'feature', role: 'listitem' };
    const cell = target
      ? h('button', {
        ...props, type: 'button',
        onClick: () => {
          const [page, focus] = target.split(':');
          if (focus) sessionStorage.setItem('ferry.settings.focus', focus);
          go(page);
        },
      })
      : h('div', props);
    cell.append(h('div', { class: 'feature-name', text: name }), chip, note);
    el.append(cell);
    cells.set(key, { cell, chip, note });
  }
  return {
    el,
    render(status) {
      for (const [key, { cell, chip, note }] of cells) {
        const f = feature(status, key);
        // A build without the DNS module reports no DNS at all.
        cell.hidden = key === 'dns' && !!status?.features && !f;
        cell.dataset.tone = tone(f);
        cell.title = stateTip(f);
        chip.replaceChildren(stateChip(f));
        note.textContent = status ? stateNote(f) : '未连接内核';
      }
    },
  };
}

function stat(label) {
  const value = h('div', { class: 'stat-value num', text: '—' });
  return { el: h('div', { class: 'stat' }, h('div', { class: 'stat-label', text: label }), value), value };
}

export default {
  id: 'overview',
  title: '概览',
  mount(root, _actions, { go }) {
    const release = [use('memory'), use('connections')];
    let profileNames = null;
    let profilesFor;

    // Set when turning the system proxy on was refused because another
    // program holds it: the message, until the user forces or dismisses it.
    let conflict = null;
    let real = null;
    let realLoading = false;
    async function setSysProxy(enable, force = false) {
      conflict = null;
      try {
        await api('PUT', '/ferry/sysproxy', force ? { enable, force } : { enable });
      } catch (error) {
        if (error.status === 409) conflict = error.message;
        else toast(error.message, 'error');
      }
      await refreshStatus();
      loadReal();
    }
    const sys = switchCard('系统代理', (enable) => setSysProxy(enable));
    const forceButton = h('button', { class: 'btn small primary', type: 'button', text: '强制接管' });
    forceButton.addEventListener('click', async () => {
      forceButton.disabled = true;
      await setSysProxy(true, true);
      forceButton.disabled = false;
    });
    const dismissButton = h('button', { class: 'btn small quiet', type: 'button', text: '不接管' });
    // The core remembers the refused attempt as wanted-but-failed; not taking
    // over means turning that wish off again.
    dismissButton.addEventListener('click', () => setSysProxy(false));
    const recheck = h('button', { class: 'link', type: 'button', text: '重新检查' });
    recheck.addEventListener('click', () => loadReal());

    /** Reads what the system really does (a few dozen system calls in the core: on demand only). */
    async function loadReal() {
      if (realLoading) return;
      realLoading = true;
      renderReal();
      try {
        real = await api('GET', '/ferry/sysproxy');
      } catch {
        real = null;
      }
      realLoading = false;
      renderReal();
      // The core keeps this reading as evidence for the system proxy's state.
      if (real?.on) refreshStatus();
    }
    function renderReal() {
      const offline = state.connected === false;
      const info = describeReal(real);
      sys.real.hidden = offline || (!info && !realLoading);
      if (sys.real.hidden) return;
      if (realLoading && !info) {
        sys.real.className = 'toggle-real muted';
        sys.real.replaceChildren('正在读取系统的代理设置…');
        sys.real.title = '';
        return;
      }
      sys.real.className = `toggle-real ${info.tone}`;
      sys.real.title = info.tip;
      // Once the core confirms it from the same reading, the summary would only repeat it.
      const confirmed = feature(state.status, 'sysProxy')?.state === 'effective';
      sys.real.replaceChildren(...(confirmed ? [] : [h('span', { class: 'real-text', text: info.text }), ' ']), recheck);
    }
    const tun = switchCard('TUN 模式', async (enable) => {
      await attempt(() => api('PUT', '/ferry/tun', { enable }));
      await refreshStatus();
    });

    const modeNote = h('div', { class: 'mode-note' });
    const mode = segmented([['rule', '规则'], ['global', '全局'], ['direct', '直连']], async (value) => {
      mode.set(value);
      await attempt(() => api('PATCH', '/configs', { mode: value }));
      await refreshStatus();
    });

    const upNow = h('div', { class: 'speed-value num', text: '0 B/s' });
    const downNow = h('div', { class: 'speed-value num', text: '0 B/s' });
    const spark = sparkline();

    const stats = {
      up: stat('上传总量'), down: stat('下载总量'), conns: stat('活动连接'), memory: stat('内核内存'),
      profile: stat('当前订阅'), uptime: stat('运行时间'), port: stat('混合端口'), version: stat('内核版本'),
    };

    // What the running configuration is, when that is not simply "the profile".
    const configNote = h('div', { class: 'note-bar', hidden: true });

    const grid = featureGrid(go);

    root.append(
      configNote,
      h('div', { class: 'grid two' }, sys.el, tun.el),
      grid.el,
      h('div', { class: 'panel mode-row' }, h('div', { class: 'row-label', text: '代理模式' }), mode, modeNote),
      h('div', { class: 'panel traffic' },
        h('div', { class: 'speeds' },
          h('div', { class: 'speed' }, h('div', { class: 'speed-label' }, h('span', { class: 'key down' }), '下载'), downNow),
          h('div', { class: 'speed' }, h('div', { class: 'speed-label' }, h('span', { class: 'key up' }), '上传'), upNow),
        ),
        spark.el,
      ),
      h('div', { class: 'panel stats' }, Object.values(stats).map((s) => s.el)),
    );

    async function loadProfiles(profileId) {
      profilesFor = profileId;
      try {
        const list = await api('GET', '/ferry/profiles');
        profileNames = new Map(list.map((p) => [p.id, p.name]));
      } catch {
        profileNames = null;
      }
      renderStatus();
    }

    function renderStatus() {
      const status = state.status;
      const configs = state.configs;
      const offline = state.connected === false;
      sys.control.lock(offline);
      tun.control.lock(offline);
      if (offline) {
        sys.set(false, 'off', '未连接', '');
        tun.set(false, 'off', '未连接', '');
        grid.render(null);
        return;
      }
      if (!status || !configs) return;
      const port = status.mixedPort;
      const config = status.config || {};
      renderConfigNote(config);

      // The switches show what was asked for; the big text what was observed.
      const t = status.tun || {};
      const fs = feature(status, 'sysProxy');
      const ft = feature(status, 'tun');
      const fstrict = feature(status, 'strict');
      if (fs?.state === 'failed' && conflict) {
        sys.set(true, 'bad', '被其他程序占用', [
          h('div', { class: 'conflict-text', text: conflict }),
          h('div', { class: 'card-actions' }, forceButton, dismissButton),
        ], stateTip(fs));
      } else if (fs) {
        const note = fs.state === 'off' ? '只有手动填了代理地址的程序会经过 Ferry' : stateNote(fs);
        sys.set(fs.configured, tone(fs), stateText(fs), note, stateTip(fs));
      } else {
        sys.set(!!status.sysProxy, 'off', stateText(null), '这个版本的内核没有报告系统代理的实际状态');
      }

      if (ft) {
        let note = stateNote(ft);
        if (ft.state === 'off' && !status.privileged) {
          note = ['需要管理员权限，', h('button', { class: 'link', type: 'button', text: '先在设置里安装服务', onClick: () => go('settings') })];
        } else if (ft.state === 'off') {
          note = '开启后不读系统代理的程序也会被接管';
        }
        // Strict mode's own reason only while TUN runs: otherwise it is TUN's, said just above.
        const tunUp = ['running', 'effective', 'degraded'].includes(ft.state);
        const strictWhy = tunUp && fstrict?.reason ? `（${fstrict.reason}）` : '';
        const strictNote = fstrict && fstrict.configured && ft.configured
          && h('div', { class: `strict-line ${tone(fstrict)}`, title: stateTip(fstrict), text: `严格模式：${stateText(fstrict)}${strictWhy}` });
        tun.set(ft.configured, tone(ft), stateText(ft), [note, strictNote], stateTip(ft));
      } else {
        tun.set(!!t.enabled, 'off', stateText(null), '这个版本的内核没有报告 TUN 的实际状态');
      }
      grid.render(status);

      mode.set(configs.mode);
      modeNote.textContent = MODE_NOTES[configs.mode] || '';

      stats.uptime.value.textContent = spanText(status.uptime);
      stats.port.value.textContent = String(port);
      stats.version.value.textContent = status.version || '—';
      if (status.profile !== profilesFor) loadProfiles(status.profile);
      stats.profile.value.textContent = status.profile ? profileNames?.get(status.profile) ?? '…' : '未选择';
      stats.profile.value.title = stats.profile.value.textContent;
    }
    function renderConfigNote(config) {
      const error = config.error;
      let text = '';
      let tone = '';
      if (config.state === 'none') {
        text = '还没有选择订阅：所有连接都直连，不经过代理。';
      } else if (error && config.state !== 'blocked') {
        const name = error.profile ? profileNames?.get(error.profile) : null;
        text = `${name ? `订阅「${name}」` : '配置'}没能载入，仍在使用之前的配置：${error.message}`;
        tone = 'warn';
      }
      configNote.hidden = !text;
      configNote.className = `note-bar${tone ? ` ${tone}` : ''}`;
      configNote.textContent = text;
    }
    function renderTraffic() {
      upNow.textContent = formatSpeed(state.traffic.up);
      downNow.textContent = formatSpeed(state.traffic.down);
      spark.draw(state.trafficHistory);
    }
    function renderConns() {
      stats.up.value.textContent = formatBytes(state.conns.uploadTotal);
      stats.down.value.textContent = formatBytes(state.conns.downloadTotal);
      stats.conns.value.textContent = String(state.conns.connections.length);
    }
    function renderMemory() {
      stats.memory.value.textContent = state.memory ? formatBytes(state.memory) : '—';
    }

    const off = [on('status', renderStatus), on('traffic', renderTraffic), on('connections', renderConns), on('memory', renderMemory)];
    // What the system really does is read when the card is shown and after
    // each change from here, not on every status poll.
    let wasOffline = state.connected === false;
    off.push(on('status', () => {
      const offline = state.connected === false;
      if (wasOffline && !offline) loadReal();
      wasOffline = offline;
      renderReal();
    }));
    loadReal();
    renderStatus();
    renderTraffic();
    renderConns();
    renderMemory();

    return () => {
      off.forEach((f) => f());
      release.forEach((f) => f());
    };
  },
};
