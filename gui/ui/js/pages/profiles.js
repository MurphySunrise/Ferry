import { api } from '../api.js';
import { on, refreshStatus, state } from '../store.js';
import { attempt, busy, confirmButton, emptyState, toast } from '../ui.js';
import { clear, formatBytes, fullTime, h, icon, relTime } from '../util.js';

/** Subscription links carry a token; show only where they point. */
function sourceOf(profile) {
  if (!profile.url) return '本地文件';
  try {
    return new URL(profile.url).hostname;
  } catch {
    return '订阅链接';
  }
}

/**
 * Traffic quota and expiry, as the subscription server last reported them.
 * Returns null when the server said nothing.
 */
function usageOf(profile) {
  const u = profile.usage;
  if (!u) return null;
  const used = (u.upload || 0) + (u.download || 0);
  const parts = [];
  let ratio = null;
  if (u.total > 0) {
    ratio = Math.min(1, used / u.total);
    parts.push(`已用 ${formatBytes(used)} / ${formatBytes(u.total)}`);
  } else if (used > 0) {
    parts.push(`已用 ${formatBytes(used)}`);
  }
  let expired = false;
  let soon = false;
  if (u.expire) {
    const days = Math.ceil((u.expire * 1000 - Date.now()) / 86400e3);
    const date = new Date(u.expire * 1000).toLocaleDateString('zh-CN');
    expired = days <= 0;
    soon = !expired && days <= 7;
    parts.push(expired ? `已于 ${date} 到期` : `${date} 到期（还有 ${days} 天）`);
  }
  if (!parts.length) return null;
  const level = expired || ratio >= 0.95 ? 'bad' : soon || ratio >= 0.8 ? 'warn' : '';
  return { text: parts.join(' · '), ratio, level };
}

function usageRow(profile) {
  const usage = usageOf(profile);
  if (!usage) return null;
  return h('div', { class: `profile-usage ${usage.level}` },
    usage.ratio == null ? null : h('span', { class: 'usage-bar', role: 'img', 'aria-label': `已用 ${Math.round(usage.ratio * 100)}%` },
      h('span', { class: 'usage-fill', style: `width: ${(usage.ratio * 100).toFixed(1)}%` })),
    h('span', { class: 'num', text: usage.text }),
  );
}

const SOURCES = {
  download: '刚下载',
  cache: '来自缓存',
  inline: '写在订阅里',
  file: '本地文件',
  none: '没有内容',
};

/** One proxy provider of the profile in use: where its nodes came from,
 * how many work, when it updates, and what went wrong. */
function providerRow(provider, reload) {
  const bad = provider.unavailable.length;
  const meta = [
    h('span', { text: provider.type === 'http' ? sourceOf(provider) : provider.type === 'file' ? '本地文件' : '写在订阅里' }),
    h('span', { class: 'num', text: `${provider.usable} 个节点可用${bad ? `，${bad} 个用不了` : ''}` }),
    // Where an http provider's nodes came from this time (inline and file say it already).
    provider.type === 'http' ? h('span', { text: SOURCES[provider.source] || provider.source }) : null,
    provider.updatedAt ? h('span', { text: `更新于 ${relTime(provider.updatedAt)}`, title: fullTime(provider.updatedAt) }) : null,
    provider.nextUpdate ? h('span', { text: `下次更新 ${fullTime(provider.nextUpdate)}` }) : null,
    provider.healthCheck
      ? h('span', { text: `测速每 ${Math.round(provider.healthCheck.interval / 60)} 分钟${provider.healthCheck.expectedStatus ? `，要求状态码 ${provider.healthCheck.expectedStatus}` : ''}${provider.healthCheck.lazy ? '（仅在使用时）' : ''}` })
      : null,
  ];
  const notes = [];
  // No nodes at all is the serious case: the groups using it have fewer
  // members, or none, and refuse what they cannot carry.
  if (provider.loadError) {
    notes.push(h('div', { class: `profile-usage ${provider.nodes.length ? 'warn' : 'bad'}` },
      h('span', { text: provider.nodes.length ? `用的是之前的内容：${provider.loadError}` : `没有节点：${provider.loadError}` })));
  }
  if (provider.lastError && provider.lastError !== provider.loadError) {
    notes.push(h('div', { class: 'profile-usage warn', title: provider.lastAttempt ? fullTime(provider.lastAttempt) : '' },
      h('span', { text: `${provider.lastAttempt ? relTime(provider.lastAttempt) : ''}${provider.lastError}` })));
  }
  if (bad) {
    notes.push(h('details', { class: 'provider-bad' },
      h('summary', { text: `${bad} 个节点用不了（不会被选用，也不会改成直连）` }),
      ...provider.unavailable.map((n) => h('div', { class: 'provider-bad-row' }, h('span', { class: 'name', text: n.name }), h('span', { text: n.reason }))),
    ));
  }
  const name = encodeURIComponent(provider.name);
  const update = h('button', {
    class: 'btn small quiet', type: 'button', text: '更新',
    onClick: async () => {
      await busy(update, '更新中…', () => attempt(async () => {
        const r = await api('POST', `/ferry/providers/${name}/update`);
        toast(`${provider.name}：${r.message}`, 'ok');
      }));
      reload();
    },
  });
  const test = h('button', {
    class: 'btn small quiet', type: 'button', text: '测速',
    onClick: async () => {
      const ok = await busy(test, '测速中…', () => attempt(async () => {
        const r = await api('POST', `/ferry/providers/${name}/healthcheck`);
        toast(`${provider.name}：${Object.keys(r.delays).length} / ${provider.usable} 个节点有响应`);
        return r;
      }));
      if (ok) reload();
    },
  });
  return h('div', { class: 'list-row profile' },
    h('div', { class: 'profile-main' },
      h('div', { class: 'profile-name' }, h('span', { text: provider.name }),
        provider.usable ? null : h('span', { class: 'badge bad', text: '无可用节点' }),
        provider.updating ? h('span', { class: 'badge warn', text: '更新中' }) : null),
      h('div', { class: 'profile-meta' }, ...meta),
      ...notes,
    ),
    h('div', { class: 'row-actions' },
      provider.type === 'http' ? update : h('span', { class: 'btn small slot', text: '更新' }),
      provider.usable ? test : h('span', { class: 'btn small slot', text: '测速' })),
  );
}

// ---- compatibility report ---------------------------------------------------
//
// The core checks a profile before it is used (POST /ferry/profiles/check)
// and answers with a report: blocking findings (it cannot be used),
// warnings (the user decides) and information. Shown on import and update;
// a profile with warnings is imported only after "仍然导入".

const SEVERITY = {
  blocking: { tone: 'bad', label: '严重' },
  warning: { tone: 'warn', label: '警告' },
  info: { tone: '', label: '提示' },
};

/** Calls the API; on failure shows the message and resolves to null. */
async function call(method, path, body) {
  try {
    return await api(method, path, body);
  } catch (error) {
    toast(error?.message || String(error), 'error');
    return null;
  }
}

// What an update must not bring without the user's word: the core marks
// these findings (`risk`) and counts them (`newRisks`). It is the same check
// for an update here, the automatic update and the plain update call. A core
// from before that marked nothing; then it is the new warnings.
const isRisk = (f) => f.risk ?? (f.new && f.severity !== 'info');
const newProblems = (report) => report.newRisks ?? report.findings.filter(isRisk).length;
/** How the new risks read in one sentence. */
function risksText(report) {
  const direct = report.findings.filter((f) => isRisk(f) && f.category === 'direct').length;
  return direct
    ? `带来 ${newProblems(report)} 处新的风险（标“新”的），其中 ${direct} 处可能让连接改为直连`
    : `带来 ${newProblems(report)} 处新的兼容性问题（标“新”的），用不了的部分会被拒绝，不会改成直连`;
}

/** The numbers at the top: nodes, providers, groups, rules. */
function statsLine(summary) {
  const s = summary || {};
  const parts = [];
  if (s.nodesDeclared) parts.push(`节点 ${s.nodesLoaded} / ${s.nodesDeclared} 可用`);
  if (s.providers) parts.push(`节点集 ${s.providers} 个，节点 ${s.providerNodesLoaded} / ${s.providerNodes} 可用`);
  if (s.groups) parts.push(`代理组 ${s.groups} 个${s.groupsEmpty ? `（${s.groupsEmpty} 个没有可用成员）` : ''}`);
  if (s.rules || s.rulesSkipped) {
    const notes = [s.rulesSkipped ? `${s.rulesSkipped} 条未生效` : '', s.rulesRefusing ? `${s.rulesRefusing} 条会拒绝连接` : ''].filter(Boolean);
    parts.push(`规则 ${s.rules} 条${notes.length ? `（${notes.join('，')}）` : ''}`);
  }
  return parts;
}

function verdictText(report, mode) {
  const c = report.counts;
  if (report.verdict === 'blocking') {
    const keep = mode === 'update' ? '仍在使用原来的版本。' : mode === 'view' ? '' : '没有保存。';
    return { tone: 'bad', text: `有 ${c.blocking} 个严重问题，这份配置不能启用。${keep}` };
  }
  if (mode === 'held') {
    const why = newProblems(report) ? risksText(report) : '现在已经没有新的风险';
    return { tone: 'warn', text: `这份更新是下载后暂存的，没有应用，现在用的还是原来的版本。它${why}。确认后才会生效。` };
  }
  if (mode === 'update' && newProblems(report)) {
    return { tone: 'warn', text: `这次更新${risksText(report)}。确认后再更新。` };
  }
  if (report.verdict === 'warning') {
    const ask = mode === 'import' ? '确认后再导入。' : '';
    return { tone: 'warn', text: `有 ${c.warning} 处兼容性问题：这些部分不会照写的生效（用不了的会被拒绝，不会改成直连）。${ask}` };
  }
  return { tone: '', text: c.info ? `没有需要处理的问题，另有 ${c.info} 条提示。` : '没有发现兼容性问题。' };
}

function findingRow(f) {
  const sev = SEVERITY[f.severity] || SEVERITY.info;
  const total = f.count || f.items?.length || 0;
  const items = f.items?.length
    ? h('details', { class: 'compat-items' },
      h('summary', { text: `涉及 ${total} 项${f.count ? `（列出前 ${f.items.length} 项）` : ''}` }),
      h('div', { class: 'compat-item-list' }, f.items.map((item) => h('div', { class: 'compat-item', text: item }))))
    : null;
  return h('div', { class: `compat-finding ${f.severity}` },
    h('span', { class: `dot ${sev.tone || 'none'}`, title: sev.label }),
    h('div', { class: 'compat-body' },
      h('div', { class: 'compat-msg' }, h('span', { text: f.message }), f.new ? h('span', { class: 'badge warn', text: '新' }) : null),
      f.location ? h('div', { class: 'compat-loc', text: f.location }) : null,
      items,
    ),
  );
}

/**
 * The report as a panel. mode: 'import' | 'update' | 'held' | 'view'.
 * actions: { apply(button) } for import / update / held; { discard(button) }
 * for a held update; close() always.
 */
function reportPanel(report, { title, subtitle, mode, apply, discard, close }) {
  const verdict = verdictText(report, mode);
  const counts = report.counts;
  const chips = [
    counts.blocking ? h('span', { class: 'badge bad', text: `严重 ${counts.blocking}` }) : null,
    counts.warning ? h('span', { class: 'badge warn', text: `警告 ${counts.warning}` }) : null,
    counts.info ? h('span', { class: 'badge', text: `提示 ${counts.info}` }) : null,
  ];
  const titles = Object.fromEntries((report.categories || []).map((c) => [c.key, c]));
  // A few problems are shown at once; more are folded into their items,
  // whose headers carry the counts.
  const fewProblems = counts.warning + counts.blocking <= 4;
  const order = (report.categories || []).map((c) => c.key);
  const groups = order
    .map((key) => [key, report.findings.filter((f) => f.category === key)])
    .filter(([, list]) => list.length)
    .map(([key, list]) => {
      const n = (sev) => list.filter((f) => f.severity === sev).length;
      const serious = n('blocking') + n('warning');
      const details = h('details', { class: 'compat-group' },
        h('summary', {},
          icon('chevron', 12),
          h('span', { class: 'compat-item-no', text: titles[key]?.item || '' }),
          h('span', { class: 'compat-group-title', text: titles[key]?.title || key }),
          n('blocking') ? h('span', { class: 'badge bad', text: `严重 ${n('blocking')}` }) : null,
          n('warning') ? h('span', { class: 'badge warn', text: `警告 ${n('warning')}` }) : null,
          n('info') ? h('span', { class: 'badge', text: `提示 ${n('info')}` }) : null,
          list.some(isRisk) ? h('span', { class: 'badge warn', text: '新' }) : null,
        ),
        h('div', { class: 'compat-findings' }, list.map(findingRow)),
      );
      // What needs a look is open; pure information stays folded.
      const fresh = list.some(isRisk);
      details.open = n('blocking') > 0 || fresh || (serious > 0 && fewProblems);
      return details;
    });

  const actions = [];
  if (apply && report.verdict !== 'blocking') {
    const label = mode === 'held' ? '应用这次更新' : mode === 'update' ? '仍然更新' : '仍然导入';
    const go = h('button', { class: 'btn primary', type: 'button', text: label, onClick: () => apply(go) });
    actions.push(go);
  }
  if (discard) {
    const drop = h('button', { class: 'btn', type: 'button', text: '放弃这次更新', onClick: () => discard(drop) });
    actions.push(drop);
  }
  actions.push(h('button', { class: 'btn', type: 'button', text: apply && report.verdict !== 'blocking' ? '取消' : '关闭', onClick: close }));

  const stats = statsLine(report.summary);
  return h('section', { class: 'panel compat', 'aria-label': '兼容性检查' },
    h('div', { class: 'compat-head' },
      h('div', { class: 'compat-title' }, h('span', { text: title }), subtitle ? h('span', { class: 'muted', text: subtitle }) : null),
      h('div', { class: 'compat-chips' }, chips),
      h('button', { class: 'icon-btn', type: 'button', 'aria-label': '关闭', title: '关闭', onClick: close }, icon('close', 14)),
    ),
    h('div', { class: `note-bar ${verdict.tone}`, text: verdict.text }),
    stats.length ? h('div', { class: 'compat-stats' }, stats.map((t) => h('span', { class: 'num', text: t }))) : null,
    groups.length ? h('div', { class: 'compat-groups' }, groups) : null,
    h('div', { class: 'compat-actions' }, actions),
  );
}

export default {
  id: 'profiles',
  title: '订阅',
  mount(root) {
    let alive = true;

    const urlInput = h('input', { class: 'input grow', type: 'url', placeholder: '订阅链接（https://…）', autocomplete: 'off' });
    const nameInput = h('input', { class: 'input name', type: 'text', placeholder: '名称（可不填）' });
    const importButton = h('button', { class: 'btn primary', type: 'submit', text: '导入' });
    const fileInput = h('input', { type: 'file', accept: '.yaml,.yml,.txt', hidden: true });
    const fileButton = h('button', { class: 'btn', type: 'button', text: '导入本地文件…', onClick: () => fileInput.click() });

    const form = h('form', { class: 'panel import', noValidate: true }, urlInput, nameInput, importButton, h('span', { class: 'divider' }), fileButton, fileInput);
    form.addEventListener('submit', async (event) => {
      event.preventDefault();
      const url = urlInput.value.trim();
      if (!url) {
        urlInput.focus();
        return;
      }
      if (!/^https?:\/\//i.test(url)) {
        toast('订阅链接要以 http:// 或 https:// 开头', 'error');
        urlInput.focus();
        return;
      }
      const body = { url };
      if (nameInput.value.trim()) body.name = nameInput.value.trim();
      let host = url;
      try {
        host = new URL(url).hostname;
      } catch { /* shown as typed */ }
      await checkThenImport(importButton, body, body.name || host, () => {
        urlInput.value = '';
        nameInput.value = '';
      });
    });
    fileInput.addEventListener('change', async () => {
      const file = fileInput.files[0];
      fileInput.value = '';
      if (!file) return;
      const content = await file.text();
      const name = file.name.replace(/\.(ya?ml|txt)$/i, '');
      await checkThenImport(fileButton, { name, content }, name);
    });

    // The compatibility report of what is being imported or updated.
    const reportBox = h('div', { class: 'compat-box', hidden: true });
    function closeReport() {
      clear(reportBox);
      reportBox.hidden = true;
    }
    function showReport(panel) {
      clear(reportBox);
      reportBox.append(panel);
      reportBox.hidden = false;
      reportBox.scrollIntoView({ block: 'nearest' });
    }

    /** Checks first; a clean profile is imported at once, anything else
     * is shown and imported only when the user says so. */
    async function checkThenImport(button, body, label, onDone) {
      closeReport();
      const checked = await busy(button, '检查中…', () => call('POST', '/ferry/profiles/check', body));
      if (!checked) return false;
      const { report, stage } = checked;
      const store = async (accept, btn) => {
        const done = await busy(btn, '导入中…', () => call('POST', '/ferry/profiles', { stage, accept, name: body.name }));
        if (!done) return false;
        closeReport();
        onDone?.();
        toast(`已导入 ${done.name}`, 'ok');
        await refreshStatus();
        load();
        return true;
      };
      if (report.verdict === 'ok' && stage) return store(false, button);
      showReport(reportPanel(report, {
        title: `导入「${label}」`,
        subtitle: '兼容性检查',
        mode: 'import',
        apply: stage ? (btn) => store(true, btn) : null,
        close: closeReport,
      }));
      return false;
    }

    /** An update: checked against the subscription as it is now. Problems
     * the stored version already had need no new answer. */
    async function checkThenUpdate(profile, button) {
      closeReport();
      const checked = await busy(button, '检查中…', () => call('POST', '/ferry/profiles/check', { id: profile.id, update: true }));
      if (!checked) return;
      const { report, stage } = checked;
      const apply = async (accept, btn) => {
        const done = await busy(btn, '更新中…', () => call('POST', `/ferry/profiles/${encodeURIComponent(profile.id)}/update`, { stage, accept }));
        if (!done) return;
        closeReport();
        const left = done.report?.counts?.warning || 0;
        toast(left ? `${profile.name} 已更新，仍有 ${left} 处兼容性问题（点“检查”查看）` : `${profile.name} 已更新`, 'ok');
        await refreshStatus();
        load();
      };
      if (report.verdict !== 'blocking' && !newProblems(report) && stage) {
        await apply(false, button);
        return;
      }
      showReport(reportPanel(report, {
        title: `更新「${profile.name}」`,
        subtitle: '兼容性检查',
        mode: 'update',
        apply: stage ? (btn) => apply(true, btn) : null,
        close: closeReport,
      }));
    }

    // An update that was downloaded without anyone watching (the automatic
    // update) and brings new risks is not applied: the core keeps it with
    // the profile (`held`) until the user applies or discards it here.
    const heldPath = (profile) => `/ferry/profiles/${encodeURIComponent(profile.id)}/held`;
    async function applyHeld(profile, button, stage) {
      const done = await busy(button, '更新中…', () => call('POST', heldPath(profile), { stage }));
      if (!done) return;
      closeReport();
      toast(`${profile.name} 已更新`, 'ok');
      await refreshStatus();
      load();
    }
    async function discardHeld(profile, button) {
      const done = await busy(button, '放弃中…', () => call('DELETE', heldPath(profile), { fingerprint: profile.held.fingerprint }));
      if (!done) return;
      closeReport();
      toast(`已放弃 ${profile.name} 的这次更新，仍在使用原来的版本`);
      await refreshStatus();
      load();
    }
    /** The held update's whole report, with the two answers. */
    async function showHeld(profile, button) {
      closeReport();
      const held = await busy(button, '检查中…', () => call('GET', heldPath(profile)));
      if (!held) {
        load();
        return;
      }
      showReport(reportPanel(held.report, {
        title: `「${profile.name}」等待确认的更新`,
        subtitle: `${relTime(held.held.at)}下载`,
        mode: 'held',
        apply: held.report.verdict === 'blocking' ? null : (btn) => applyHeld(profile, btn, held.stage),
        discard: (btn) => discardHeld({ ...profile, held: held.held }, btn),
        close: closeReport,
      }));
    }
    /** The line under a profile that has a held update: why, and what to do. */
    function heldRow(profile) {
      const held = profile.held;
      if (!held) return null;
      const reasons = held.reasons || [];
      const direct = reasons.filter((r) => r.category === 'direct').length;
      const view = h('button', { class: 'btn small', type: 'button', text: '查看并确认', onClick: () => showHeld(profile, view) });
      const drop = h('button', { class: 'btn small quiet', type: 'button', text: '放弃', onClick: () => discardHeld(profile, drop) });
      return h('div', { class: 'profile-held' },
        h('div', { class: 'profile-held-head', title: fullTime(held.at) },
          h('span', { text: `${relTime(held.at)}下载的更新没有应用，等待确认：它带来 ${reasons.length} 处新的风险${direct ? `，其中 ${direct} 处可能让连接改为直连` : ''}。仍在使用原来的版本。` })),
        reasons.slice(0, 3).map((r) => h('div', { class: 'profile-note', text: r.location ? `${r.message}（${r.location}）` : r.message })),
        reasons.length > 3 ? h('div', { class: 'profile-note', text: `另有 ${reasons.length - 3} 处，点“查看并确认”` }) : null,
        h('div', { class: 'profile-held-actions' }, view, drop),
      );
    }

    /** The stored profile's report, to look at. */
    async function showStored(profile, button) {
      const checked = await busy(button, '检查中…', () => call('POST', '/ferry/profiles/check', { id: profile.id }));
      if (!checked) return;
      showReport(reportPanel(checked.report, { title: profile.name, subtitle: '兼容性检查', mode: 'view', close: closeReport }));
    }

    const listEl = h('div', { class: 'panel list' });
    // The active profile's proxy providers; hidden when it has none.
    const providersTitle = h('h2', { class: 'section-title', text: '节点集（当前订阅的 proxy-providers）' });
    const providersEl = h('div', { class: 'panel list' });
    const providersBox = h('section', { class: 'providers', hidden: true }, providersTitle, providersEl);
    root.append(form, reportBox, listEl, providersBox);

    function row(profile) {
      const activate = h('button', {
        class: 'btn small', type: 'button', text: '启用',
        onClick: async () => {
          const ok = await busy(activate, '切换中…', () => attempt(() => api('PUT', `/ferry/profiles/${encodeURIComponent(profile.id)}/activate`)));
          if (ok) {
            await refreshStatus();
            load();
          }
        },
      });
      const update = h('button', {
        class: 'btn small quiet', type: 'button', text: '更新',
        onClick: () => checkThenUpdate(profile, update),
      });
      const check = h('button', {
        class: 'btn small quiet', type: 'button', text: '检查', title: '查看这份配置的兼容性检查结果',
        onClick: () => showStored(profile, check),
      });
      const remove = confirmButton('删除', '确认删除', async () => {
        const ok = await attempt(() => api('DELETE', `/ferry/profiles/${encodeURIComponent(profile.id)}`));
        if (ok) {
          await refreshStatus();
          load();
        }
      });
      remove.classList.add('small');
      const config = state.status?.config;
      const blocked = profile.active && config?.state === 'blocked';
      const failed = config?.error?.profile === profile.id ? config.error : null;
      let badge = null;
      if (blocked) badge = h('span', { class: 'badge bad', text: '未能载入，正在拒绝所有连接' });
      else if (profile.active) badge = h('span', { class: 'badge on', text: '使用中' });
      // A failed update leaves the version before it running; a failed
      // activation leaves the profile before it running.
      let failure = null;
      if (failed) {
        const after = blocked ? '' : profile.active ? '；仍在使用更新前的版本' : '；仍在使用原来的订阅';
        failure = h('div', { class: 'profile-usage bad', title: fullTime(failed.time) },
          h('span', { text: `${relTime(failed.time)}载入失败：${failed.message}${after}` }));
      }
      // What in the running configuration does not take effect as written
      // (the DNS section, for now). Folded: it is detail, not an error.
      const warnings = profile.active && !blocked ? config?.warnings || [] : [];
      const notes = warnings.length
        ? h('details', { class: 'profile-usage warn profile-notes' },
          h('summary', { text: `有 ${warnings.length} 处设置没有照写的生效` }),
          warnings.map((w) => h('div', { class: 'profile-note', text: w })))
        : null;
      return h('div', { class: `list-row profile${profile.active ? ' active' : ''}` },
        h('div', { class: 'profile-main' },
          h('div', { class: 'profile-name' }, h('span', { text: profile.name }), badge),
          h('div', { class: 'profile-meta' },
            h('span', { text: sourceOf(profile) }),
            h('span', { class: 'num', text: `${profile.nodeCount} 个节点` }),
            h('span', { text: `更新于 ${relTime(profile.updatedAt)}`, title: fullTime(profile.updatedAt) }),
            profile.url && profile.updateIntervalHours
              ? h('span', { class: 'num', text: `每 ${profile.updateIntervalHours} 小时更新` })
              : null,
          ),
          usageRow(profile),
          failure,
          heldRow(profile),
          notes,
        ),
        // Absent buttons leave an invisible stand-in so the columns line up across rows.
        h('div', { class: 'row-actions' },
          profile.active ? h('span', { class: 'btn small slot', text: '启用' }) : activate,
          profile.url ? update : h('span', { class: 'btn small slot', text: '更新' }),
          check,
          remove),
      );
    }

    let list = null;
    function render() {
      if (!alive || !list) return;
      clear(listEl);
      if (!list.length) {
        listEl.append(emptyState('还没有订阅', '在上面粘贴订阅链接，或者导入一个 Clash 格式的 YAML 文件。'));
        return;
      }
      listEl.append(...list.map(row));
    }

    let providerList = [];
    function renderProviders() {
      if (!alive) return;
      clear(providersEl);
      providersBox.hidden = !providerList.length;
      providersEl.append(...providerList.map((p) => providerRow(p, load)));
    }

    async function load() {
      try {
        list = await api('GET', '/ferry/profiles');
      } catch {
        return;
      }
      render();
      try {
        providerList = (await api('GET', '/ferry/providers'))?.providers || [];
      } catch {
        providerList = [];
      }
      renderProviders();
    }
    load();

    // A load that failed (or stopped failing) changes what the rows say.
    let configKey = '';
    const off = on('status', () => {
      const config = state.status?.config;
      const key = JSON.stringify([config?.state, config?.error, config?.warnings, config?.heldUpdates, state.status?.profile]);
      if (key === configKey) return;
      configKey = key;
      load();
    });

    return () => {
      alive = false;
      off();
    };
  },
};
