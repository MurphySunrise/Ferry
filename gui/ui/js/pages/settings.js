import { api, apiBase, invoke, tauri } from '../api.js';
import { on, refreshStatus, state } from '../store.js';
import { attempt, busy, toast, toggle } from '../ui.js';
import { h, spanText } from '../util.js';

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
function fact(label) {
  const value = h('div', { class: 'fact-value', text: '—' });
  return { el: h('div', { class: 'list-row fact' }, h('div', { class: 'setting-label', text: label }), value), value };
}

export default {
  id: 'settings',
  title: '设置',
  mount(root) {
    let alive = true;
    const patch = async (body) => {
      await attempt(() => api('PATCH', '/configs', body));
      await refreshStatus();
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
    const serviceState = h('span');
    const serviceDot = h('span', { class: 'dot' });
    const serviceButton = h('button', { class: 'btn small', type: 'button' });
    let installed = false;
    let serviceBusy = false;
    serviceButton.addEventListener('click', async () => {
      const install = !installed;
      serviceBusy = true;
      const ok = await busy(serviceButton, install ? '等待授权…' : '正在卸载…', () =>
        attempt(() => invoke(install ? 'install_service' : 'uninstall_service'), install ? '服务已安装' : '服务已卸载'));
      serviceBusy = false;
      await refreshStatus();
      if (ok) loadCore();
    });

    const strict = toggle({
      label: '严格模式',
      onChange: async (value) => {
        await attempt(() => api('PUT', '/ferry/tun', { strict: value }));
        refreshStatus();
      },
    });
    const strictState = h('div', { class: 'service-state' });

    // ---- about
    const facts = { version: fact('内核版本'), runner: fact('运行方式'), uptime: fact('运行时间'), api: fact('控制接口'), dir: fact('数据目录') };
    facts.dir.value.classList.add('selectable');
    facts.api.value.classList.add('selectable');
    let coreInfo = null;
    async function loadCore() {
      coreInfo = tauri ? await invoke('core_state').catch(() => null) : null;
      if (alive) render();
    }

    root.append(
      group('端口与网络',
        row('混合端口', 'HTTP 和 SOCKS5 共用这一个本地端口', portForm),
        row('允许局域网连接', '打开后，同一网络里的其他设备可以把这台电脑当作代理', lan),
        row('日志级别', '内核记录日志的详细程度', logLevel),
      ),
      group('订阅', row('自动更新订阅', '按订阅服务器建议的间隔重新下载；服务器没有说明时每天一次', autoUpdate)),
      group('启动', row('开机启动', '登录系统后自动在菜单栏运行，不弹出窗口', autostart)),
      group('TUN 服务',
        row('管理员服务', ['TUN 模式要创建虚拟网卡并修改路由，需要以管理员权限运行内核。安装或卸载时 macOS 会要求输入密码。服务使用独立的数据目录：安装时会带上现有订阅，卸载后恢复为安装前的订阅。', h('div', { class: 'service-state' }, serviceDot, serviceState)], serviceButton),
        row('严格模式', ['有些程序把端口绑在物理网卡的地址上（实时音视频常这样做），发出的数据会绕过虚拟网卡直接出去。开启后，TUN 运行时用系统防火墙把这类流量也导入虚拟网卡，再按规则分流。关闭 TUN、正常退出 Ferry 或重启电脑都会移除这些防火墙规则。', strictState], strict),
      ),
      group('关于', Object.values(facts).map((f) => f.el)),
    );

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
      installed = !!status?.privileged;
      serviceDot.className = `dot ${installed ? 'on' : ''}`;
      serviceState.textContent = !status ? '未连接内核' : installed ? '已安装，内核正以管理员权限运行' : '未安装';
      if (!serviceBusy) {
        serviceButton.textContent = installed ? '卸载服务' : '安装服务';
        serviceButton.disabled = !tauri;
        serviceButton.title = tauri ? '' : DESKTOP_ONLY;
      }
      const t = status?.tun || {};
      strict.set(!!t.strict);
      strict.lock(!installed, installed ? '' : '需要先安装服务');
      strictState.textContent = t.strictError
        ? t.strictError
        : t.rulesLoaded
          ? (t.running ? '正在生效' : '防火墙规则还在，但虚拟网卡没有运行，这类流量可能发不出去；关闭 TUN 可以移除规则')
          : t.strict ? '下次开启 TUN 时生效' : '';
      strictState.style.color = t.strictError ? 'var(--bad)' : '';
      facts.version.value.textContent = status?.version || '—';
      facts.uptime.value.textContent = status ? spanText(status.uptime) : '—';
      facts.api.value.textContent = apiBase() || '—';
      facts.runner.value.textContent = !status ? '未连接' : installed ? '系统服务（管理员权限）' : coreInfo?.spawned ? '由 Ferry 应用启动（普通权限）' : '独立运行（普通权限）';
      facts.dir.value.textContent = coreInfo?.dataDir || '~/Library/Application Support/Ferry';
    }

    const off = on('status', render);
    render();
    loadAutostart();
    loadCore();

    return () => {
      alive = false;
      off();
    };
  },
};
