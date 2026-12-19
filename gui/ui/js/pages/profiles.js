import { api } from '../api.js';
import { on, refreshStatus, state } from '../store.js';
import { attempt, busy, confirmButton, emptyState, toast } from '../ui.js';
import { clear, formatBytes, fullTime, h, relTime } from '../util.js';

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
      const ok = await busy(importButton, '导入中…', () => attempt(() => api('POST', '/ferry/profiles', body), '订阅已导入'));
      if (ok) {
        urlInput.value = '';
        nameInput.value = '';
        load();
      }
    });
    fileInput.addEventListener('change', async () => {
      const file = fileInput.files[0];
      fileInput.value = '';
      if (!file) return;
      const content = await file.text();
      const name = file.name.replace(/\.(ya?ml|txt)$/i, '');
      const ok = await busy(fileButton, '导入中…', () => attempt(() => api('POST', '/ferry/profiles', { name, content }), `已导入 ${name}`));
      if (ok) load();
    });

    const listEl = h('div', { class: 'panel list' });
    // The active profile's proxy providers; hidden when it has none.
    const providersTitle = h('h2', { class: 'section-title', text: '节点集（当前订阅的 proxy-providers）' });
    const providersEl = h('div', { class: 'panel list' });
    const providersBox = h('section', { class: 'providers', hidden: true }, providersTitle, providersEl);
    root.append(form, listEl, providersBox);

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
        onClick: async () => {
          const ok = await busy(update, '更新中…', () => attempt(() => api('POST', `/ferry/profiles/${encodeURIComponent(profile.id)}/update`), `${profile.name} 已更新`));
          if (ok) {
            await refreshStatus();
            load();
          }
        },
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
          notes,
        ),
        // Absent buttons leave an invisible stand-in so the columns line up across rows.
        h('div', { class: 'row-actions' },
          profile.active ? h('span', { class: 'btn small slot', text: '启用' }) : activate,
          profile.url ? update : h('span', { class: 'btn small slot', text: '更新' }),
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
      const key = JSON.stringify([config?.state, config?.error, config?.warnings, state.status?.profile]);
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
