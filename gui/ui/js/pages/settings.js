import { api, apiBase, invoke, tauri } from '../api.js';
import { on, refreshStatus, state, use } from '../store.js';
import { attempt, busy, confirmButton, toast, toggle } from '../ui.js';
import { formatBytes, h, icon, spanText } from '../util.js';
import { feature, stateLine, troubled } from '../features.js';

const PROTOS = [['both', 'TCP+UDP'], ['udp', 'UDP'], ['tcp', 'TCP']];
const splitList = (text) => text.split(/[,，\s]+/).map((x) => x.trim()).filter(Boolean);

const LOG_LEVELS = [['debug', '调试'], ['info', '信息'], ['warning', '警告'], ['error', '错误'], ['silent', '不记录']];
const DESKTOP_ONLY = '仅在桌面应用中可用';

function row(label, detail, control) {
  return h('div', { class: 'list-row setting' },
    h('div', { class: 'setting-text' }, h('div', { class: 'setting-label', text: label }), detail && h('div', { class: 'setting-detail' }, detail)),
    h('div', { class: 'setting-control' }, control),
  );
}
function group(title, ...rows) {
  return h('section', { class: 'settings-group' }, h('h2', { text: title }), h('div', { class: 'panel list' }, rows));
}
/** A slot for a feature's observed state, refilled on every status. */
function stateSlot() {
  const el = h('div', { class: 'state-slot' });
  el.show = (f) => el.replaceChildren(...(f ? [stateLine(f)] : []));
  return el;
}
function fact(label) {
  const value = h('div', { class: 'fact-value', text: '—' });
  return { el: h('div', { class: 'list-row fact' }, h('div', { class: 'setting-label', text: label }), value), value };
}

export default {
  id: 'settings',
  title: '设置',
  mount(root, _actions, { go }) {
    let alive = true;
    const patch = async (body) => {
      await attempt(() => api('PATCH', '/configs', body));
      await refreshStatus();
      loadListeners(true); // the port and allow-LAN decide where listeners run
    };

    // ---- port and network
    const port = h('input', { class: 'input port num', type: 'number', min: 1, max: 65535, 'aria-label': '混合端口' });
    const savePort = h('button', { class: 'btn small', type: 'submit', text: '保存', disabled: true });
    const portForm = h('form', { class: 'inline-form', noValidate: true }, port, savePort);
    const portChanged = () => port.value !== '' && Number(port.value) !== state.configs?.['mixed-port'];
    port.addEventListener('input', () => {
      savePort.disabled = !portChanged();
    });
    portForm.addEventListener('submit', async (event) => {
      event.preventDefault();
      const value = Number(port.value);
      if (!Number.isInteger(value) || value < 1 || value > 65535) {
        toast('端口必须是 1 到 65535 之间的整数', 'error');
        return;
      }
      await busy(savePort, '保存中…', () => patch({ 'mixed-port': value }));
      savePort.disabled = !portChanged();
    });
    const lan = toggle({ label: '允许局域网连接', onChange: (value) => patch({ 'allow-lan': value }) });
    const logLevel = h('select', { class: 'select', 'aria-label': '日志级别', onChange: () => patch({ 'log-level': logLevel.value }) },
      LOG_LEVELS.map(([value, label]) => h('option', { value, text: label })));

    // ---- subscriptions
    const autoUpdate = toggle({
      label: '自动更新订阅',
      onChange: async (value) => {
        await attempt(() => api('PUT', '/ferry/autoupdate', { enable: value }));
        refreshStatus();
      },
    });

    // Application exits are local decisions, independent of subscription rules.
    const exitList = h('div', { class: 'panel list' });
    const exitNotice = h('div', { class: 'setting-detail listener-intro' });
    const exitsPanel = h('section', { class: 'settings-group' },
      h('h2', { text: '应用出口保护' }), exitList,
      h('div', { class: 'setting-detail listener-intro', text: '只保护进入 Ferry 的连接。节点配置变化时会暂停对应连接。要接管绑定物理网卡的流量，还需开启 TUN 和严格模式。' }), exitNotice);
    let exitVersion = '';
    let exitLast = 0;
    let exitRequest = 0;
    const liveExits = new Map();
    function showActivity(activity) {
      for (const [app, el] of liveExits) {
        const a = activity?.[app];
        if (!a?.active) {
          el.textContent = a ? '当前没有匹配的活动连接' : '当前内核未提供流量记录';
          continue;
        }
        const lines = [a.nodes.join('、'), a.active + ' 条活动连接（TUN ' + a.tun + ' 条）',
          '↑ ' + formatBytes(a.upload) + '  ↓ ' + formatBytes(a.download)];
        if (app === 'skydive') {
          lines.push(a.udp ? 'UDP 双向收发 ' + a.repliedUdp + '/' + a.udp : '尚未观察到 UDP');
          if (a.targetOnly) lines.push(a.targetOnly + ' 条仅按目标匹配，无法确认发送程序');
        }
        el.textContent = lines.join(' · ');
      }
    }
    function showExits(data) {
      if (!alive) return;
      // Live counters must not recreate an open picker or erase edits.
      const { activity, ...config } = data;
      const version = JSON.stringify(config);
      if (version === exitVersion) return showActivity(activity);
      liveExits.clear();
      exitVersion = version;
      const controls = ['claude', 'skydive'].map((app) => {
        const info = data[app];
        const sky = app === 'skydive';
        const label = sky ? 'Skydive' : 'Claude';
        const select = h('select', { class: 'select exit-select', 'aria-label': label + ' 出口' },
          h('option', { value: '', text: '按原规则' }),
          info.choices.map((name) => h('option', { value: name, text: name })));
        if (info.name && !info.choices.includes(info.name)) {
          select.append(h('option', { value: info.name, disabled: true, text: info.name + '（不可用）' }));
        }
        select.value = info.name || '';
        const target = h('input', { class: 'input exit-target', placeholder: '可选，目标 IPv4:端口',
          'aria-label': 'Skydive UDP 目标', value: data.udpTarget || '', spellcheck: false });
        const status = !info.name ? '未指定出口' : info.verified ? '配置已核对 · ' + info.name : '已阻止 · 原出口不可用或配置已改变';
        const save = confirmButton('保存', '确认更改', async (button) => {
          const udpTarget = sky && select.value && target.value.trim() ? target.value.trim() : null;
          if (udpTarget && !/^(?:[0-9]{1,3}\.){3}[0-9]{1,3}:[0-9]{1,5}$/.test(udpTarget)) {
            toast('请输入目标 IPv4 和端口，例如 192.0.2.1:3478', 'error');
            return;
          }
          const body = { app, name: select.value, udpTarget, revision: data.revision };
          await busy(button, '保存中…', () => attempt(async () => {
            const response = await api('PUT', '/ferry/app-exits', body);
            exitRequest++;
            exitVersion = '';
            showExits(response);
            await refreshStatus();
          }, label + ' 出口设置已保存'));
        });
        const description = sky
          ? '选择支持 UDP 的节点。可选目标会匹配所有发往该地址和端口的本机 UDP，不受源端口变化影响。'
          : '识别到的 Claude 进程和已知域名只使用指定节点或备用组，禁止 UDP。无法识别的其他连接按原规则处理。';
        const detail = h('div', { class: 'exit-status' + (info.name && !info.verified ? ' warn' : ''), text: status });
        const live = h('div', { class: 'exit-status' });
        if (info.name && info.verified) liveExits.set(app, live);
        const sync = () => { target.disabled = !select.value; };
        select.addEventListener('change', sync);
        sync();
        return row(label, [description, detail, live], h('div', { class: 'exit-controls' },
          h('div', { class: 'inline-form' }, select, save), sky && target));
      });
      exitList.replaceChildren(...controls);
      showActivity(activity);
    }
    async function loadExits() {
      if (Date.now() - exitLast < 3000) return;
      exitLast = Date.now();
      const id = ++exitRequest;
      try {
        const data = await api('GET', '/ferry/app-exits');
        if (id === exitRequest) showExits(data);
      } catch {
        if (alive && id === exitRequest) {
          liveExits.clear();
          exitVersion = '';
          exitList.replaceChildren(row('无法核对应用出口', '请确认当前内核和界面版本一致。', null));
        }
      }
    }

    // ---- launch at login
    const autostart = toggle({
      label: '开机启动',
      onChange: async (value) => {
        await attempt(() => invoke('autostart_set', { enable: value }));
        loadAutostart();
      },
    });
    async function loadAutostart() {
      if (!tauri) {
        autostart.lock(true, DESKTOP_ONLY);
        return;
      }
      const enabled = await invoke('autostart_get').catch(() => false);
      if (alive) autostart.set(enabled);
    }

    // ---- TUN service
    const serviceState = stateSlot();
    const serviceButton = h('button', { class: 'btn small', type: 'button' });
    const resumeButton = h('button', { class: 'btn small', type: 'button', hidden: true, text: '继续迁移' });
    resumeButton.addEventListener('click', async () => {
      if (serviceBusy) return;
      serviceBusy = true;
      serviceButton.disabled = true;
      await busy(resumeButton, '迁移中…', () => attempt(() => invoke('resume_transfer'), '迁移已完成并核对'));
      serviceBusy = false;
      await loadCore();
      await refreshStatus();
    });
    let installed = false;
    let serviceBusy = false;
    serviceButton.addEventListener('click', async () => {
      if (serviceBusy) return;
      const install = !installed;
      serviceBusy = true;
      resumeButton.disabled = true;
      await busy(serviceButton, install ? '等待授权…' : '正在卸载…', () =>
        attempt(() => invoke(install ? 'install_service' : 'uninstall_service'), install ? '服务已安装' : '服务已卸载'));
      serviceBusy = false;
      await loadCore();
      await refreshStatus();
    });

    const strict = toggle({
      label: '严格模式',
      onChange: async (value) => {
        await attempt(() => api('PUT', '/ferry/tun', { strict: value }));
        await refreshStatus();
      },
    });
    const strictState = stateSlot();

    // ---- strict mode's scope (shown while strict mode is on)
    let scope = { apps: [], targets: [] }; // as saved in the core
    let scopeLoaded = false;
    let targetsDirty = false;
    async function loadScope() {
      try {
        scope = await api('GET', '/ferry/tun/strict-scope');
        scopeLoaded = true;
      } catch {
        return;
      }
      if (!alive) return;
      renderApps();
      if (!targetsDirty) renderTargets(scope.targets);
    }
    async function saveScope(next) {
      try {
        scope = await api('PUT', '/ferry/tun/strict-scope', next);
        return true;
      } catch (error) {
        toast(error.message, 'error');
        return false;
      } finally {
        refreshStatus();
      }
    }

    const appChips = h('div', { class: 'chips' });
    const appInput = h('input', { class: 'input app-input', type: 'text', placeholder: '程序名，如 zoom.us；或完整路径', 'aria-label': '要导入的程序' });
    const appForm = h('form', { class: 'inline-form', noValidate: true }, appInput, h('button', { class: 'btn small', type: 'submit', text: '添加' }));
    async function addApp(name) {
      name = name.trim();
      if (!name) return;
      if (scope.apps.some((a) => a.toLowerCase() === name.toLowerCase())) {
        toast(`「${name}」已经在列表里了`);
        return;
      }
      if (await saveScope({ apps: [...scope.apps, name], targets: scope.targets })) {
        appInput.value = '';
        renderApps();
        renderPicker();
      }
    }
    appForm.addEventListener('submit', (event) => {
      event.preventDefault();
      addApp(appInput.value);
    });
    function renderApps() {
      appChips.replaceChildren(
        ...(scope.apps.length
          ? scope.apps.map((app) => h('span', { class: 'chip' },
            h('span', { class: 'chip-text', text: app, title: app }),
            h('button', {
              class: 'chip-x', type: 'button', 'aria-label': `移除 ${app}`, text: '×',
              onClick: async () => {
                if (await saveScope({ apps: scope.apps.filter((a) => a !== app), targets: scope.targets })) {
                  renderApps();
                  renderPicker();
                }
              },
            })))
          : [h('span', { class: 'muted', text: '还没有选择程序' })]),
      );
    }

    // Program names seen in the current connections, to pick from.
    const pickerButton = h('button', { class: 'btn small', type: 'button', text: '从连接列表选择' });
    const picker = h('div', { class: 'picker', hidden: true });
    let releaseConns = null;
    pickerButton.addEventListener('click', () => {
      picker.hidden = !picker.hidden;
      pickerButton.textContent = picker.hidden ? '从连接列表选择' : '收起';
      if (!picker.hidden && !releaseConns) releaseConns = use('connections');
      if (picker.hidden && releaseConns) {
        releaseConns();
        releaseConns = null;
      }
      renderPicker();
    });
    function renderPicker() {
      if (picker.hidden) return;
      const seen = new Map();
      for (const c of state.conns.connections) {
        for (const name of [c.metadata?.process, c.metadata?.processOrigin]) {
          if (name) seen.set(name, (seen.get(name) || 0) + 1);
        }
      }
      const chosen = new Set(scope.apps.map((a) => a.toLowerCase()));
      const names = [...seen.keys()].filter((n) => !chosen.has(n.toLowerCase())).sort((a, b) => a.localeCompare(b));
      picker.replaceChildren(
        names.length
          ? h('div', { class: 'picker-list' }, names.map((name) => h('button', {
            class: 'pick', type: 'button', title: `添加 ${name}`, onClick: () => addApp(name),
          }, h('span', { class: 'pick-name', text: name }), h('span', { class: 'pick-count num', text: `${seen.get(name)} 个连接` }))))
          : h('div', { class: 'muted', text: state.conns.connections.length ? '当前连接里的程序都已经在列表里了' : '现在没有连接；打开要导入的程序后再来选' }),
      );
    }

    // Targets: one row each, saved together.
    const targetRows = h('div', { class: 'target-rows' });
    const saveTargets = h('button', { class: 'btn small primary', type: 'button', text: '保存目标', disabled: true });
    const addTarget = h('button', { class: 'btn small', type: 'button', text: '添加目标' });
    function targetRow(t = { proto: 'udp', networks: [], ports: [] }) {
      const proto = h('select', { class: 'select', 'aria-label': '协议' }, PROTOS.map(([value, label]) => h('option', { value, text: label })));
      proto.value = t.proto;
      const networks = h('input', { class: 'input', type: 'text', value: t.networks.join(', '), placeholder: '网段，如 20.0.0.0/8（可空）', 'aria-label': '目标网段' });
      const ports = h('input', { class: 'input port-list', type: 'text', value: t.ports.join(', '), placeholder: '端口，如 3478, 50000-60000（可空）', 'aria-label': '目标端口' });
      const remove = h('button', { class: 'btn small quiet', type: 'button', text: '删除' });
      const el = h('div', { class: 'target-row' }, proto, networks, ports, remove);
      el.read = () => ({ proto: proto.value, networks: splitList(networks.value), ports: splitList(ports.value) });
      const dirty = () => {
        targetsDirty = true;
        saveTargets.disabled = false;
      };
      for (const input of [proto, networks, ports]) input.addEventListener('input', dirty);
      remove.addEventListener('click', () => {
        el.remove();
        dirty();
        if (!targetRows.children.length) renderTargets([]);
      });
      return el;
    }
    function renderTargets(targets) {
      targetRows.replaceChildren(...(targets.length ? targets.map(targetRow) : [h('div', { class: 'muted empty-targets', text: '没有列出目标' })]));
      targetsDirty = false;
      saveTargets.disabled = true;
    }
    addTarget.addEventListener('click', () => {
      targetRows.querySelector('.empty-targets')?.remove();
      targetRows.append(targetRow());
      targetsDirty = true;
      saveTargets.disabled = false;
    });
    saveTargets.addEventListener('click', async () => {
      const targets = [...targetRows.querySelectorAll('.target-row')].map((row) => row.read());
      const ok = await busy(saveTargets, '保存中…', () => saveScope({ apps: scope.apps, targets }));
      if (ok) {
        renderTargets(scope.targets);
        toast('目标已保存', 'ok');
      } else {
        saveTargets.disabled = false;
      }
    });

    // What pf really does: never "in effect" from the switch alone.
    const strictStatus = h('div', { class: 'strict-status' });
    const strictPanel = h('div', { class: 'strict-scope', hidden: true },
      h('div', { class: 'scope-block strict-seen' },
        h('div', { class: 'scope-title', text: '系统防火墙里的规则' }),
        strictStatus,
      ),
      h('div', { class: 'scope-block' },
        h('div', { class: 'scope-title', text: '程序' }),
        h('div', { class: 'scope-detail', text: '这些程序绑在物理网卡地址上的连接会被导入，每秒按连接表更新；名称和连接列表里显示的一致，不区分大小写。' }),
        appChips,
        h('div', { class: 'scope-actions' }, appForm, pickerButton),
        picker,
      ),
      h('div', { class: 'scope-block' },
        h('div', { class: 'scope-title', text: '目标' }),
        h('div', { class: 'scope-detail', text: '发往这些网段或端口的流量，不论哪个程序发出，都会被导入；每个目标至少要写网段或端口之一。只填经代理访问的目标：Ferry 自己直连到这里的连接会被丢弃。' }),
        targetRows,
        h('div', { class: 'scope-actions' }, addTarget, saveTargets),
      ),
    );

    function renderStrict(t) {
      const s = t.strict || {};
      strictPanel.hidden = !s.enabled;
      if (s.enabled && !scopeLoaded) loadScope();
      // One line under the switch: what was observed, never the switch.
      const fstrict = feature(state.status, 'strict');
      strictState.show(fstrict && (fstrict.configured || fstrict.state !== 'off') ? fstrict : null);
      if (!s.enabled) return;

      // Whether it is in effect is the line under the switch (from the
      // core's feature state); here only what pf was found to steer.
      const parts = [];
      if (t.running && s.inEffect && !s.rules) {
        parts.push(h('div', { class: 'muted', text: s.apps || s.targetCount ? '所选程序现在没有绑在物理网卡地址上的连接，也没有目标规则，暂时没有要导入的流量。' : '还没有选择程序或目标，什么都不会导入。' }));
      }
      if (s.sockets?.length) {
        parts.push(h('div', { class: 'scope-sub', text: `导入的连接（${s.sockets.length}）` }),
          h('div', { class: 'socket-list' }, s.sockets.map((x) => h('div', { class: 'socket' },
            h('span', { class: 'socket-program', text: x.program || '（程序已退出）' }),
            h('span', { class: 'socket-addr num', text: `${x.proto.toUpperCase()} ${x.local}` })))));
      }
      if (s.targets?.length) {
        parts.push(h('div', { class: 'scope-sub', text: '生效的目标' }), h('div', { class: 'socket-list' }, s.targets.map((x) => h('div', { class: 'socket num', text: x }))));
      }
      if (s.skipped?.length) {
        parts.push(h('div', { class: 'scope-sub', text: `没有导入（${s.skipped.length}）` }), h('div', { class: 'skipped-list' }, s.skipped.map((x) => h('div', { class: 'skipped', text: x }))));
      }
      strictStatus.replaceChildren(...parts);
      strictStatus.closest('.strict-seen').hidden = !parts.length;
    }

    // ---- listeners: the profile's `listeners:`, each with its own switch
    const LISTENER_TYPES = { http: 'HTTP', socks: 'SOCKS5', mixed: 'HTTP+SOCKS5' };
    const LISTENER_STATES = { running: '运行中', disabled: '已停用', conflict: '端口冲突，没有启动', error: '没有启动', unsupported: '配置有问题或不支持，没有启动' };
    const listenerList = h('div', { class: 'listener-list' });
    let listenersAt = 0;
    let listenersShown = '';
    const listenerStates = new Map(); // name -> updates the state line
    async function loadListeners(force = false) {
      if (!force && Date.now() - listenersAt < 2000) return;
      listenersAt = Date.now();
      let data;
      try {
        data = await api('GET', '/ferry/listeners');
      } catch {
        return;
      }
      if (alive) renderListeners(data);
    }
    async function switchListener(name, enable) {
      try {
        renderListeners(await api('PUT', `/ferry/listeners/${encodeURIComponent(name)}`, { enable }));
      } catch (error) {
        toast(error.message, 'error');
      }
    }
    function renderListeners(data) {
      // Rebuilt only when something changed, so a click is not lost to a
      // row that was replaced under the pointer.
      // Connection counts change all the time; they are updated in place.
      const key = JSON.stringify(data, (k, v) => (k === 'connections' ? undefined : v));
      const list = data?.listeners || [];
      if (key === listenersShown) {
        for (const l of list) listenerStates.get(l.name)?.(l);
        return;
      }
      listenersShown = key;
      listenerStates.clear();
      const rows = list.map(listenerRow);
      if (!list.length) {
        rows.push(h('div', { class: 'list-row' }, h('div', { class: 'setting-detail', text: '当前配置没有独立监听端口。在配置文件里写 listeners:（类型 http、socks 或 mixed，各自指定地址、端口、代理和用户名密码）即可添加。' })));
      }
      if (data?.warnings?.length) rows.push(h('div', { class: 'list-row' }, h('div', { class: 'setting-detail', text: data.warnings.join('；') })));
      listenerList.replaceChildren(...rows);
    }
    function listenerRow(l) {
      const unsupported = l.state === 'unsupported';
      const sw = toggle({ label: `启用监听器 ${l.name}`, onChange: (value) => switchListener(l.name, value) });
      sw.set(l.enabled && !unsupported);
      sw.lock(unsupported, unsupported ? '配置文件里这个监听器的写法有问题或不支持，改好配置后才能启用' : '');
      const where = l.address || `${l.listen || '127.0.0.1'}:${l.port}`;
      const how = unsupported ? '' : [
        l.proxy ? `全部交给「${l.proxy}」，不经过规则` : '按规则分流',
        l.users ? `需要用户名和密码（${l.users} 个用户）` : '不需要认证',
        l.type === 'http' ? '' : l.udp ? '含 UDP' : '不含 UDP',
      ].filter(Boolean).join(' · ');
      const tone = l.state === 'running' ? (l.proxyProblem ? 'bad' : 'ok') : l.state === 'disabled' ? '' : 'bad';
      const stateLine = h('span');
      const describe = (x) => {
        let text = LISTENER_STATES[x.state] || x.state;
        if (x.state === 'running' && x.connections) text += `，${x.connections} 个连接`;
        if (x.error && x.state !== 'disabled') text += `：${x.error}`;
        stateLine.textContent = text;
      };
      describe(l);
      listenerStates.set(l.name, describe);
      const lines = [h('div', { class: `service-state ${tone}` }, h('span', { class: `dot ${tone === 'ok' ? 'on' : tone}` }), stateLine)];
      if (l.proxyProblem && l.state === 'running') {
        lines.push(h('div', { class: 'status-line bad', text: `「${l.proxy}」现在不能用（${l.proxyProblem}）：这个端口的连接都会被拒绝，不会改为直连` }));
      }
      for (const warning of l.warnings || []) lines.push(h('div', { class: 'listener-warn', text: warning }));
      if (l.enabledByUser != null) {
        lines.push(h('div', { class: 'listener-reset' },
          l.enabledByUser ? '已手动启用，' : '已手动停用，',
          h('button', { class: 'link', type: 'button', text: '恢复为按配置文件', onClick: () => switchListener(l.name, null) })));
      }
      return h('div', { class: 'list-row setting listener' },
        h('div', { class: 'setting-text' },
          h('div', { class: 'setting-label' }, h('span', { text: l.name }), h('span', { class: 'badge', text: LISTENER_TYPES[l.type] || l.type }), h('span', { class: 'muted num', text: where })),
          how && h('div', { class: 'setting-detail', text: how }),
          lines),
        h('div', { class: 'setting-control' }, sw));
    }

    // ---- DNS: read-only, collapsed by default (advanced)
    // Four different things, kept apart: answering AAAA, letting IPv6 out
    // directly, taking it into the tunnel, stopping it from leaving. The
    // policy that only suppresses AAAA (old name `disabled`) is never
    // called "disabled" here.
    const IPV6 = {
      proxy: '代理：TUN 接管 IPv6，按规则分流（AAAA 应答 fake-ip 或为空）',
      direct: '直连：TUN 接管 IPv6 后直接发出（AAAA 应答真实地址）',
      'suppress-aaaa': '仅不应答 AAAA：IPv6 不进入隧道，也不阻止（旧名 disabled）',
      block: '阻止：不应答 AAAA，TUN 接管 IPv6 后立即拒绝，不连接 IPv6 地址',
    };
    // An older core only sends ipv6Policy, with the old word.
    const ipv6Mode = (d) => d.ipv6?.mode || (d.ipv6Policy === 'disabled' ? 'suppress-aaaa' : d.ipv6Policy);
    const ipv6Text = (d) => IPV6[ipv6Mode(d)] || ipv6Mode(d) || '—';
    const dnsFacts = {
      servers: fact('上游服务器'), policy: fact('分域名服务器'), proxyServer: fact('代理服务器域名解析'), rules: fact('查询按规则发出'),
      ipv6: fact('IPv6 策略'), range: fact('fake-ip 网段'), cache: fact('缓存'), hits: fact('命中 / 未命中'),
      upstream: fact('发往上游的查询'), proxyCache: fact('代理服务器解析缓存'), fakes: fact('已分配的 fake-ip'), changes: fact('网络切换（清空缓存）次数'),
    };
    const dnsFindings = h('div', { class: 'dns-findings' });
    const flushButton = h('button', { class: 'btn small', type: 'button', text: '清空 DNS 缓存' });
    const dnsBox = h('details', { class: 'dns-advanced' },
      h('summary', { text: '缓存与统计' }),
      h('div', { class: 'panel list' }, Object.values(dnsFacts).map((f) => f.el), h('div', { class: 'list-row' }, dnsFindings)),
      h('div', { class: 'dns-actions' },
        h('span', { class: 'setting-detail', text: '清空后重新向上游查询；已分配的 fake-ip 保留，正在使用的连接不受影响。网络切换时也会自动清空。' }),
        flushButton));
    let dnsAt = 0;
    const count = (n) => (n == null ? '—' : Number(n).toLocaleString());
    const ipv6Value = h('span', { class: 'fact-value', text: '—' });
    function renderDns(d) {
      if (!alive || !d) return;
      ipv6Value.textContent = ipv6Text(d);
      ipv6Value.title = ipv6Value.textContent;
      const c = d.config || {};
      const m = d.stats?.main || {};
      dnsFacts.servers.value.textContent = (c.nameserver || []).join('，') || '—';
      dnsFacts.servers.value.title = dnsFacts.servers.value.textContent;
      dnsFacts.policy.value.textContent = c.nameserverPolicy?.length ? `${c.nameserverPolicy.length} 条` : '没有';
      dnsFacts.proxyServer.value.textContent = c.proxyServerNameserver?.length ? c.proxyServerNameserver.join('，') : '和上游服务器相同';
      dnsFacts.rules.value.textContent = c.respectRules ? '是（respect-rules）' : '否，直接发出';
      dnsFacts.ipv6.value.textContent = ipv6Text(d);
      dnsFacts.ipv6.value.title = dnsFacts.ipv6.value.textContent;
      dnsFacts.range.value.textContent = [d.fakeIpRange, d.fakeIpRange6].filter(Boolean).join('，') || '—';
      dnsFacts.cache.value.textContent = `${count(m.entries)} / ${count(m.capacity)} 条`;
      dnsFacts.hits.value.textContent = `${count(m.hits)} / ${count(m.misses)}`;
      dnsFacts.upstream.value.textContent = `${count(m.upstreamQueries)}（合并重复 ${count(m.coalesced)}）`;
      const p = d.stats?.proxyServer;
      dnsFacts.proxyCache.value.textContent = p ? `${count(p.entries)} 条，命中 ${count(p.hits)}` : '—';
      dnsFacts.fakes.value.textContent = `IPv4 ${count(d.stats?.fakeIpv4)}，IPv6 ${count(d.stats?.fakeIpv6)}`;
      dnsFacts.changes.value.textContent = count(d.stats?.networkChanges);
      const lines = (d.findings || []).map((f) => h('div', { class: 'listener-warn', text: f.message, title: f.detail }));
      if (d.error) lines.unshift(h('div', { class: 'status-line bad', text: d.error }));
      dnsFindings.replaceChildren(...(lines.length ? lines : [h('div', { class: 'setting-detail', text: 'DNS 设置全部生效。' })]));
    }
    async function loadDns(force = false) {
      // Only while someone looks: the advanced area open, the counters every few seconds.
      if (!advanced.open || (!force && Date.now() - dnsAt < (dnsBox.open ? 2000 : 15000))) return;
      dnsAt = Date.now();
      try {
        renderDns(await api('GET', '/ferry/dns'));
      } catch (error) {
        dnsFindings.replaceChildren(h('div', { class: 'setting-detail', text: `读取失败：${error.message}` }));
      }
    }
    dnsBox.addEventListener('toggle', () => loadDns(true));
    flushButton.addEventListener('click', async () => {
      await busy(flushButton, '清空中…', async () => {
        try {
          renderDns(await api('POST', '/ferry/dns/flush'));
          toast('DNS 缓存已清空');
        } catch (error) {
          toast(error.message, 'error');
        }
      });
    });

    // ---- about
    const facts = { version: fact('内核版本'), runner: fact('运行方式'), uptime: fact('运行时间'), api: fact('控制接口'), dir: fact('数据目录') };
    facts.dir.value.classList.add('selectable');
    facts.api.value.classList.add('selectable');
    let coreInfo = null;
    async function loadCore() {
      coreInfo = tauri ? await invoke('core_state').catch(() => null) : null;
      if (alive) render();
    }

    // ---- what only some people need: folded away (14.2, 14.3)
    const forceTakeover = confirmButton('强制接管', '再点一次确认接管', async (button) => {
      await busy(button, '接管中…', () => attempt(() => api('PUT', '/ferry/sysproxy', { enable: true, force: true }), '已强制接管系统代理'));
      refreshStatus();
    });
    forceTakeover.classList.replace('quiet', 'small');
    const sysProxyState = stateSlot();
    const mixedState = stateSlot();
    const listenersState = stateSlot();
    const dnsState = stateSlot();
    const ipv6State = stateSlot();
    const providersState = stateSlot();
    const advancedNote = h('span', { class: 'summary-note' });
    const advanced = h('details', { class: 'advanced-settings' },
      h('summary', {}, icon('chevron', 14), h('span', { text: '高级设置' }), advancedNote));
    advanced.open = localStorage.getItem('ferry.settings.advanced') === 'open';
    advanced.addEventListener('toggle', () => {
      localStorage.setItem('ferry.settings.advanced', advanced.open ? 'open' : 'closed');
      loadDns(true);
    });

    const sections = {
      service: group('管理员服务',
        row('管理员服务', ['TUN 模式要创建虚拟网卡并修改路由，需要以管理员权限运行内核。安装或卸载时 macOS 会要求输入密码。服务使用独立的数据目录：安装时会带上现有订阅，卸载后恢复为安装前的订阅。', serviceState], [resumeButton, serviceButton])),
      strict: group('TUN 严格模式',
        row('严格模式', ['开启后，TUN 运行时用系统防火墙把下面所选程序绑在物理网卡上、本会绕过虚拟网卡的连接，以及列出的目标，导入虚拟网卡按规则分流；其他流量不受影响。关闭 TUN、正常退出 Ferry 或重启电脑都会移除这些规则。', strictState], strict),
        strictPanel),
      listeners: h('section', { class: 'settings-group' },
        h('h2', { text: '独立监听端口' }),
        h('div', { class: 'setting-detail listener-intro' }, '配置文件 listeners 里的端口，每个有自己的地址、代理和认证。没写地址时只在本机监听；写了局域网地址也要打开「允许局域网连接」才会对外。开关的选择会保存，不随订阅更新改变。', listenersState),
        h('div', { class: 'panel list' }, listenerList)),
      dns: h('section', { class: 'settings-group' },
        h('h2', { text: 'DNS 与 IPv6' }),
        h('div', { class: 'setting-detail listener-intro' }, 'DNS 和 IPv6 策略按当前订阅的 dns 部分工作，这里只显示，不能修改。', dnsState),
        h('div', { class: 'panel list' },
          h('div', { class: 'list-row fact' }, h('div', { class: 'setting-label', text: 'IPv6 策略' }), ipv6Value)),
        h('div', { class: 'setting-detail listener-intro' },
          '「仅不应答 AAAA」不等于禁用 IPv6：直接写 IPv6 地址、用旧缓存或自带解析器（如 DoH）的程序仍会绕过 Ferry 从网卡直接出去。要阻止 IPv6 外泄，在订阅的 dns 部分写 ipv6-policy: block，并打开 TUN。即使这样也管不到：TUN 启动前和停止后的流量、链路本地和组播地址、自己绑定网卡的程序（包括部分系统服务和 root 进程）、其他 VPN 的 IPv6 路由、配置里直接写成 IPv6 地址的节点服务器和 DNS 服务器。Ferry 不会修改系统自身的 IPv6 开关。',
          ipv6State),
        dnsBox),
    };

    advanced.append(h('div', { class: 'advanced-body' },
      sections.strict,
      group('系统代理',
        row('被其他程序占用时', ['别的代理软件占着系统代理时，Ferry 默认不改动它。强制接管会先记下它的设置，Ferry 关闭系统代理或退出时原样恢复；开了认证的代理不会被接管。', sysProxyState], forceTakeover),
        row('代理组失败时', '代理组里没有可用节点时，默认拒绝连接，不会自动改为直连；可以在「代理」页给单个代理组改成直连。',
          h('button', { class: 'btn small', type: 'button', text: '去代理页', onClick: () => go('proxies') }))),
      sections.listeners,
      sections.dns,
      group('日志', row('日志级别', '内核记录日志的详细程度', logLevel)),
    ));

    root.append(
      group('端口与网络',
        row('混合端口', ['HTTP 和 SOCKS5 共用这一个本地端口', mixedState], portForm),
        row('允许局域网连接', '打开后，同一网络里的其他设备可以把这台电脑当作代理', lan),
      ),
      exitsPanel,
      group('订阅', row('自动更新订阅', ['按订阅服务器建议的间隔重新下载；服务器没有说明时每天一次', providersState], autoUpdate)),
      group('启动', row('开机启动', '登录系统后自动在菜单栏运行，不弹出窗口', autostart)),
      sections.service,
      advanced,
      group('关于', Object.values(facts).map((f) => f.el)),
    );

    // Arrived from the overview's state grid: open where that feature is set.
    const focus = sessionStorage.getItem('ferry.settings.focus');
    sessionStorage.removeItem('ferry.settings.focus');
    if (focus && sections[focus]) {
      if (focus !== 'service') advanced.open = true;
      requestAnimationFrame(() => {
        sections[focus].scrollIntoView({ block: 'start' });
        sections[focus].classList.add('focus');
        setTimeout(() => sections[focus].classList.remove('focus'), 1600);
      });
    }

    function render() {
      const status = state.status;
      const configs = state.configs;
      if (configs) {
        // Leave the field alone while it is being edited.
        if (document.activeElement !== port && !portChanged()) port.value = configs['mixed-port'];
        lan.set(!!configs['allow-lan']);
        if (document.activeElement !== logLevel) logLevel.value = configs['log-level'];
      }
      if (status) autoUpdate.set(status.autoUpdate !== false);
      const privileged = !!status?.privileged;
      exitNotice.hidden = privileged || !status;
      exitNotice.textContent = privileged || !status ? '' :
        '普通权限下，macOS 可能无法识别其他应用的 UDP 连接。仅凭进程名无法保证接管。未命中域名或指定目标的未知连接仍按常规规则处理。';
      // Installed is what is on disk (the core looks for the launchd file);
      // privileged is whether this core really runs as root. They differ
      // when the service is installed but not the one answering.
      installed = coreInfo?.servicePresent ?? feature(status, 'service')?.configured ?? privileged;
      renderStates(status);
      if (!serviceBusy) {
        serviceButton.textContent = installed ? '卸载服务' : '安装服务';
        serviceButton.disabled = !tauri;
        resumeButton.hidden = !coreInfo?.transferPending;
        resumeButton.disabled = !tauri;
        serviceButton.title = tauri ? '' : DESKTOP_ONLY;
      }
      const t = status?.tun || {};
      strict.set(!!t.strict?.enabled);
      strict.lock(!privileged, privileged ? '' : '需要先安装服务');
      renderStrict(t);
      facts.version.value.textContent = status?.version || '—';
      facts.uptime.value.textContent = status ? spanText(status.uptime) : '—';
      facts.api.value.textContent = apiBase() || '—';
      facts.runner.value.textContent = !status ? '未连接' : privileged ? '系统服务（管理员权限）' : coreInfo?.spawned ? '由 Ferry 应用启动（普通权限）' : '独立运行（普通权限）';
      facts.dir.value.textContent = coreInfo?.dataDir || '~/Library/Application Support/Ferry';
    }

    /** Each switch's observed state next to it (14.4); the reason when it is not effective. */
    function renderStates(status) {
      const f = (key) => feature(status, key);
      serviceState.show(f('service') || (status ? null : { configured: false, state: 'off', reason: '未连接内核' }));
      const fsys = f('sysProxy');
      sysProxyState.show(fsys && fsys.state !== 'off' ? fsys : null);
      const fl = f('listeners');
      // The mixed port is what fails the listeners as a whole; the rest is in the advanced area.
      mixedState.show(fl && fl.state === 'failed' ? fl : null);
      listenersState.show(fl);
      dnsState.show(f('dns'));
      ipv6State.show(f('ipv6'));
      const fp = f('providers');
      providersState.show(fp && fp.configured ? fp : null);
      const attention = ['strict', 'listeners', 'dns', 'ipv6'].filter((key) => troubled(f(key)));
      advancedNote.textContent = attention.length ? `${attention.length} 项需要注意` : '严格模式、监听端口、DNS、日志等';
      advancedNote.className = `summary-note${attention.length ? ' warn' : ''}`;
    }

    const offs = [on('status', render), on('status', loadExits), on('status', () => loadListeners()), on('status', () => loadDns()), on('connections', renderPicker)];
    render();
    loadListeners(true);
    renderApps();
    loadAutostart();
    loadExits();
    loadCore();

    return () => {
      alive = false;
      offs.forEach((f) => f());
      if (releaseConns) releaseConns();
    };
  },
};
