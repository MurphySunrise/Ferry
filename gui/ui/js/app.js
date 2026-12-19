// The shell: sidebar, routing between pages, connection banner.

import { invoke, loadConn, tauri } from './api.js';
import { on, refreshStatus, setActive, start, state, use } from './store.js';
import { toast } from './ui.js';
import { clear, formatSpeed, h, icon } from './util.js';

import overview from './pages/overview.js';
import proxies from './pages/proxies.js';
import connections from './pages/connections.js';
import rules from './pages/rules.js';
import profiles from './pages/profiles.js';
import logs from './pages/logs.js';
import settings from './pages/settings.js';

const pages = [overview, proxies, connections, rules, profiles, logs, settings];

const nav = document.getElementById('nav');
const pageEl = document.getElementById('page');
const titleEl = document.getElementById('title');
const actionsEl = document.getElementById('actions');
const bannerEl = document.getElementById('banner');
const footEl = document.getElementById('foot');

// ---- navigation ------------------------------------------------------------

const navButtons = new Map();
for (const page of pages) {
  const button = h('button', { type: 'button', class: 'nav-item', onClick: () => go(page.id) }, icon(page.id), h('span', { text: page.title }));
  navButtons.set(page.id, button);
  nav.append(button);
}

let unmount = null;
export function go(id) {
  if (location.hash === `#/${id}`) return;
  location.hash = `#/${id}`;
}
function route() {
  const id = location.hash.replace(/^#\//, '');
  const page = pages.find((p) => p.id === id) || pages[0];
  if (unmount) unmount();
  clear(pageEl);
  clear(actionsEl);
  pageEl.scrollTop = 0;
  pageEl.className = page.fill ? 'fill' : '';
  titleEl.textContent = page.title;
  for (const [pid, button] of navButtons) button.setAttribute('aria-current', pid === page.id ? 'page' : 'false');
  unmount = page.mount(pageEl, actionsEl, { go }) || null;
}
window.addEventListener('hashchange', route);

// ---- sidebar footer --------------------------------------------------------

const dot = h('span', { class: 'dot' });
const linkText = h('span', { text: '正在连接…' });
const upText = h('span', { class: 'num', text: '0 B/s' });
const downText = h('span', { class: 'num', text: '0 B/s' });
footEl.append(
  h('div', { class: 'foot-speed' }, h('span', { class: 'arrow', text: '↑' }), upText),
  h('div', { class: 'foot-speed' }, h('span', { class: 'arrow', text: '↓' }), downText),
  h('div', { class: 'foot-link' }, dot, linkText),
);
on('traffic', () => {
  upText.textContent = formatSpeed(state.traffic.up);
  downText.textContent = formatSpeed(state.traffic.down);
});

// ---- connection banner -----------------------------------------------------

const bannerText = h('span');
const retryButton = h('button', {
  class: 'btn small', type: 'button', text: '重试',
  onClick: async () => {
    await invoke('retry_core').catch(() => {});
    refreshStatus();
  },
});
const profilesButton = h('button', { class: 'btn small', type: 'button', text: '去订阅页', hidden: true, onClick: () => go('profiles') });
bannerEl.append(bannerText);
if (tauri) bannerEl.append(retryButton);
bannerEl.append(profilesButton);

async function renderLink() {
  const ok = state.connected;
  dot.className = `dot ${ok ? 'on' : ok === false ? 'bad' : ''}`;
  linkText.textContent = ok ? '内核运行中' : ok === false ? '内核未连接' : '正在连接…';
  // A core that runs without a valid configuration refuses every connection.
  // That is never to look like an ordinary running state, on any page.
  const config = ok ? state.status?.config : null;
  const blocked = config?.state === 'blocked';
  if (blocked) {
    dot.className = 'dot bad';
    linkText.textContent = '内核在拒绝所有连接';
  }
  bannerEl.hidden = ok !== false && !blocked;
  bannerEl.classList.toggle('bad', blocked);
  retryButton.hidden = blocked;
  profilesButton.hidden = !blocked;
  if (blocked) {
    const held = [config.held?.sysProxy && '系统代理', config.held?.tun && 'TUN'].filter(Boolean);
    bannerText.textContent = `没有可用的配置，所有连接都会被拒绝：${config.reason || '原因未知'}${held.length ? `。${held.join('和')}已暂缓开启，配置恢复后自动开启` : ''}`;
    return;
  }
  if (ok === false) {
    let detail = '';
    if (tauri) {
      const core = await invoke('core_state').catch(() => null);
      if (core?.error) detail = `：${core.error}`;
    }
    bannerText.textContent = `未连接到内核，正在重试${detail}`;
  }
}
on('status', renderLink);

// ---- lifecycle -------------------------------------------------------------

// Streams the whole app wants for as long as the window is visible.
use('traffic');
use('logs');

document.addEventListener('visibilitychange', () => setActive(!document.hidden));
if (tauri) {
  tauri.event.listen('ferry://visible', (event) => setActive(!!event.payload));
  tauri.event.listen('ferry://changed', () => refreshStatus());
  tauri.event.listen('ferry://notice', (event) => toast(String(event.payload), 'error'));
  // Started at login with the window hidden: do not stream into the void.
  tauri.window
    ?.getCurrentWindow?.()
    .isVisible()
    .then((visible) => setActive(visible))
    .catch(() => {});
}

// The first page fetches as soon as it mounts, so the core's address and
// secret have to be known before it does.
await loadConn().catch(() => {});
route();
start();
// Something may have happened while there was no window to say it in.
if (tauri) {
  invoke('take_notice')
    .then((message) => message && toast(String(message), 'error'))
    .catch(() => {});
}
