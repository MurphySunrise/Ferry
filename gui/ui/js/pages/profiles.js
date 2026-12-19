import { api } from '../api.js';
import { refreshStatus } from '../store.js';
import { attempt, busy, confirmButton, emptyState, toast } from '../ui.js';
import { clear, fullTime, h, relTime } from '../util.js';

/** Subscription links carry a token; show only where they point. */
function sourceOf(profile) {
  if (!profile.url) return '本地文件';
  try {
    return new URL(profile.url).hostname;
  } catch {
    return '订阅链接';
  }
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
    root.append(form, listEl);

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
      return h('div', { class: `list-row profile${profile.active ? ' active' : ''}` },
        h('div', { class: 'profile-main' },
          h('div', { class: 'profile-name' }, h('span', { text: profile.name }), profile.active && h('span', { class: 'badge on', text: '使用中' })),
          h('div', { class: 'profile-meta' },
            h('span', { text: sourceOf(profile) }),
            h('span', { class: 'num', text: `${profile.nodeCount} 个节点` }),
            h('span', { text: `更新于 ${relTime(profile.updatedAt)}`, title: fullTime(profile.updatedAt) }),
          ),
        ),
        // Absent buttons leave an invisible stand-in so the columns line up across rows.
        h('div', { class: 'row-actions' },
          profile.active ? h('span', { class: 'btn small slot', text: '启用' }) : activate,
          profile.url ? update : h('span', { class: 'btn small slot', text: '更新' }),
          remove),
      );
    }

    async function load() {
      let list;
      try {
        list = await api('GET', '/ferry/profiles');
      } catch {
        return;
      }
      if (!alive) return;
      clear(listEl);
      if (!list.length) {
        listEl.append(emptyState('还没有订阅', '在上面粘贴订阅链接，或者导入一个 Clash 格式的 YAML 文件。'));
        return;
      }
      listEl.append(...list.map(row));
    }
    load();

    return () => {
      alive = false;
    };
  },
};
