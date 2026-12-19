// What each feature is really doing, as the core reports it under `features`
// in GET /ferry/status: `configured` (what was asked for) and `state` (what
// was observed). A switch shows the first; everything that says whether a
// feature works shows the second. Neither is ever derived from the other.

import { h } from './util.js';

export const STATE_TEXT = {
  off: '未开启',
  running: '正在运行',
  effective: '实际生效',
  degraded: '部分失效',
  failed: '启动失败',
  recovering: '等待恢复',
};

/** What each state means, for the legend and tooltips. */
export const STATE_MEANING = {
  off: '没有开启',
  running: '已经启动，但还没有（或无法）从系统读回确认',
  effective: '已从系统读回确认，正在按设置工作',
  degraded: '在运行，但读回发现有一部分没有生效',
  failed: '没能启动，需要处理',
  recovering: '暂时没有生效，Ferry 会自动重试或在条件满足后开启',
};

const TONE = { off: 'off', running: 'run', effective: 'ok', degraded: 'warn', failed: 'bad', recovering: 'warn' };

/** The features in the order the overview lists them: [key, name, page to go to]. */
export const FEATURES = [
  ['config', '配置', 'profiles'],
  ['sysProxy', '系统代理', null],
  ['tun', 'TUN 模式', null],
  ['strict', '严格模式', 'settings:strict'],
  ['listeners', '端口监听', 'settings:listeners'],
  ['dns', 'DNS', 'settings:dns'],
  ['providers', '节点集', 'profiles'],
  ['service', '管理员服务', 'settings:service'],
];

/** The core's report for one feature, or null when it sends none (an older core). */
export const feature = (status, key) => status?.features?.[key] ?? null;

export const tone = (f) => (f ? TONE[f.state] || 'off' : 'off');

/** Short state text. "已配置" when asked for but not running for a reason that is no failure. */
export function stateText(f) {
  if (!f) return '状态未知';
  if (f.state === 'off' && f.configured) return '已配置，未运行';
  return STATE_TEXT[f.state] || f.state;
}

/** The line under a state: why it is not effective, else what was read back. */
export function stateNote(f) {
  if (!f) return '内核没有报告实际状态';
  return f.reason || f.detail || '';
}

/** Everything known about it, for a tooltip. */
export function stateTip(f) {
  if (!f) return '这个版本的内核没有报告实际状态';
  const lines = [`${stateText(f)}：${STATE_MEANING[f.state] || ''}`];
  lines.push(f.configured ? '开关：已开启（已配置）' : '开关：未开启');
  if (f.reason) lines.push(`原因：${f.reason}`);
  if (f.detail) lines.push(f.detail);
  if (f.checkedAgo != null) lines.push(`${f.checkedAgo} 秒前从系统读回`);
  return lines.join('\n');
}

/** "● 实际生效" */
export function stateChip(f) {
  const t = tone(f);
  return h('span', { class: `fstate ${t}`, title: stateTip(f) }, h('span', { class: `dot ${t}` }), h('span', { text: stateText(f) }));
}

/** A chip and the reason or read-back, for under a switch in the settings. */
export function stateLine(f) {
  const note = stateNote(f);
  const t = tone(f);
  return h('div', { class: `fstate-line ${t}`, title: stateTip(f) },
    stateChip(f),
    note && h('span', { class: 'fstate-note', text: note }),
    f?.checkedAgo != null && f.state !== 'off' && h('span', { class: 'fstate-age', text: `${f.checkedAgo} 秒前读回` }));
}

/** Whether a feature needs the user's attention. */
export const troubled = (f) => !!f && ['degraded', 'failed', 'recovering'].includes(f.state);
