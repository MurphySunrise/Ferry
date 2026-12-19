// Small DOM and formatting helpers shared by every page.

/** Creates an element. Props: class, text, on<Event>, dataset, or any DOM property / attribute. */
export function h(tag, props, ...children) {
  const el = document.createElement(tag);
  if (props) {
    for (const [key, value] of Object.entries(props)) {
      if (value == null || value === false) continue;
      if (key === 'class') el.className = value;
      else if (key === 'text') el.textContent = value;
      else if (key === 'dataset') Object.assign(el.dataset, value);
      else if (key.startsWith('on')) el.addEventListener(key.slice(2).toLowerCase(), value);
      else if (key in el) el[key] = value;
      else el.setAttribute(key, value === true ? '' : value);
    }
  }
  add(el, children);
  return el;
}

export function add(el, children) {
  for (const child of children.flat(Infinity)) {
    if (child == null || child === false) continue;
    el.append(child.nodeType ? child : document.createTextNode(String(child)));
  }
  return el;
}

export function clear(el) {
  el.replaceChildren();
  return el;
}

const SVG_NS = 'http://www.w3.org/2000/svg';
export function svg(tag, attrs, ...children) {
  const el = document.createElementNS(SVG_NS, tag);
  for (const [key, value] of Object.entries(attrs || {})) el.setAttribute(key, value);
  for (const child of children) el.append(child);
  return el;
}

const ICONS = {
  overview: '<path d="M2.5 9.5a5.5 5.5 0 1 1 11 0"/><path d="M8 9.5l2.6-3.2"/><path d="M2.5 12.5h11"/>',
  proxies: '<circle cx="8" cy="3.6" r="1.6"/><circle cx="3.6" cy="12" r="1.6"/><circle cx="12.4" cy="12" r="1.6"/><path d="M7.2 5 4.4 10.6M8.8 5l2.8 5.6M5.2 12h5.6"/>',
  connections: '<path d="M2.5 5.5h10M10 3l2.5 2.5L10 8M13.5 10.5h-10M6 8l-2.5 2.5L6 13"/>',
  rules: '<path d="M2.5 4h11M4.5 8h7M6.5 12h3"/>',
  profiles: '<path d="M4 2.5h5l3 3v8H4z"/><path d="M9 2.5v3h3M6 9h4M6 11.3h4"/>',
  logs: '<rect x="2" y="3" width="12" height="10" rx="1.5"/><path d="M4.6 6.6 6.4 8 4.6 9.4M8 10h3"/>',
  settings: '<path d="M2.5 5h5.9M11.6 5h1.9M2.5 11h1.9M7.6 11h5.9"/><circle cx="10" cy="5" r="1.6"/><circle cx="6" cy="11" r="1.6"/>',
  close: '<path d="M4.5 4.5l7 7M11.5 4.5l-7 7"/>',
  chevron: '<path d="M6 4l4 4-4 4"/>',
  check: '<path d="M3.5 8.5l3 3 6-7"/>',
};
export function icon(name, size = 16) {
  const el = svg('svg', {
    viewBox: '0 0 16 16', width: size, height: size, fill: 'none', stroke: 'currentColor',
    'stroke-width': '1.4', 'stroke-linecap': 'round', 'stroke-linejoin': 'round', class: 'icon', 'aria-hidden': 'true',
  });
  el.innerHTML = ICONS[name] || '';
  return el;
}

export function formatBytes(n) {
  n = Number(n) || 0;
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let i = 0;
  while (n >= 1024 && i < units.length - 1) {
    n /= 1024;
    i++;
  }
  const digits = i === 0 ? 0 : n < 10 ? 2 : n < 100 ? 1 : 0;
  return `${n.toFixed(digits)} ${units[i]}`;
}
export const formatSpeed = (n) => `${formatBytes(n)}/s`;

/** 75 -> "1:15", 3723 -> "1:02:03" */
export function clock(seconds) {
  seconds = Math.max(0, Math.floor(seconds));
  const hrs = Math.floor(seconds / 3600);
  const min = Math.floor((seconds % 3600) / 60);
  const sec = String(seconds % 60).padStart(2, '0');
  return hrs ? `${hrs}:${String(min).padStart(2, '0')}:${sec}` : `${min}:${sec}`;
}

/** 200000 -> "2 天 7 小时" */
export function spanText(seconds) {
  seconds = Math.max(0, Math.floor(seconds));
  const d = Math.floor(seconds / 86400);
  const hrs = Math.floor((seconds % 86400) / 3600);
  const min = Math.floor((seconds % 3600) / 60);
  if (d) return `${d} 天 ${hrs} 小时`;
  if (hrs) return `${hrs} 小时 ${min} 分`;
  if (min) return `${min} 分钟`;
  return `${seconds} 秒`;
}

export function relTime(iso) {
  const then = new Date(iso);
  if (Number.isNaN(then.getTime())) return '—';
  const seconds = (Date.now() - then.getTime()) / 1000;
  if (seconds < 60) return '刚刚';
  if (seconds < 3600) return `${Math.floor(seconds / 60)} 分钟前`;
  if (seconds < 86400) return `${Math.floor(seconds / 3600)} 小时前`;
  if (seconds < 30 * 86400) return `${Math.floor(seconds / 86400)} 天前`;
  return then.toLocaleDateString('zh-CN');
}
export function fullTime(iso) {
  const then = new Date(iso);
  return Number.isNaN(then.getTime()) ? '' : then.toLocaleString('zh-CN', { hour12: false });
}

export function debounce(fn, ms = 150) {
  let timer;
  return (...args) => {
    clearTimeout(timer);
    timer = setTimeout(() => fn(...args), ms);
  };
}

const TYPE_NAMES = {
  Direct: '直连', Reject: '拒绝', Shadowsocks: 'SS', Trojan: 'Trojan', Vmess: 'VMess', Vless: 'VLESS',
  Http: 'HTTP', Socks5: 'SOCKS5', Selector: '手动选择', URLTest: '自动测速', Fallback: '故障转移', LoadBalance: '负载均衡',
};
export const typeName = (type) => TYPE_NAMES[type] || type || '';

/** Class for a latency in milliseconds; 0 means the test failed. */
export function delayClass(ms) {
  if (ms == null) return 'none';
  if (ms <= 0) return 'dead';
  if (ms < 250) return 'ok';
  if (ms < 600) return 'mid';
  return 'slow';
}
export function delayText(ms) {
  if (ms == null) return '—';
  if (ms <= 0) return '超时';
  return `${ms} ms`;
}
