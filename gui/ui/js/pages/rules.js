import { api } from '../api.js';
import { on, state } from '../store.js';
import { busy, toast } from '../ui.js';
import { debounce, h } from '../util.js';

const ROW = 30; // px; must match .rule-row in styles.css
const OVERSCAN = 8;

export default {
  id: 'rules',
  title: '规则',
  fill: true,
  mount(root, actions) {
    let all = [];
    let list = [];
    let loadedFor;
    let alive = true;

    const count = h('span', { class: 'muted num' });
    const input = h('input', { class: 'input', type: 'search', placeholder: '筛选类型、内容、目标' });
    const editButton = h('button', { class: 'btn', type: 'button', text: '自定义规则' });
    actions.append(count, input, editButton);

    // ---- the user's own rules
    const HINT = '每行一条，排在订阅规则之前，订阅更新不会覆盖。目标写当前订阅里的策略组或节点名，也可以是 DIRECT、REJECT。\n按程序分流写 PROCESS-NAME,程序名,目标；程序名可以在连接页的“进程”一栏看到。';
    const text = h('textarea', {
      spellcheck: false,
      placeholder: 'PROCESS-NAME,Skydive,节点选择\nDOMAIN-SUFFIX,example.com,DIRECT',
      'aria-label': '自定义规则',
    });
    const note = h('div', { class: 'note', text: HINT });
    const save = h('button', { class: 'btn primary', type: 'button', text: '保存' });
    const cancel = h('button', { class: 'btn', type: 'button', text: '收起' });
    const editor = h('div', { class: 'panel custom-rules', hidden: true }, text, h('div', { class: 'foot' }, note, cancel, save));
    root.append(editor);

    function showSkipped(skipped) {
      note.classList.toggle('bad', skipped.length > 0);
      note.textContent = skipped.length
        ? `已保存，但有 ${skipped.length} 条不会照写的那样生效（看不懂的不会匹配；目标用不了的，命中的连接会被拒绝，不会改为直连）：\n${skipped.join('\n')}`
        : HINT;
    }
    async function openEditor() {
      try {
        const data = await api('GET', '/ferry/rules');
        if (!alive) return;
        text.value = (data.rules || []).join('\n');
        showSkipped(data.skipped || []);
      } catch (e) {
        toast(e.message || '读取自定义规则失败', 'error');
        return;
      }
      editor.hidden = false;
      text.focus();
    }
    editButton.addEventListener('click', () => {
      if (editor.hidden) openEditor();
      else editor.hidden = true;
    });
    cancel.addEventListener('click', () => {
      editor.hidden = true;
    });
    save.addEventListener('click', () => busy(save, '正在保存…', async () => {
      try {
        const data = await api('PUT', '/ferry/rules', { rules: text.value.split('\n') });
        const skipped = data?.skipped || [];
        showSkipped(skipped);
        toast(skipped.length ? `已保存，${skipped.length} 条有问题` : '自定义规则已保存', skipped.length ? 'error' : 'info');
        await load();
      } catch (e) {
        toast(e.message || '保存失败', 'error');
      }
    }));

    // Only the rows in view exist in the DOM; `spacer` gives the scrollbar its full length.
    const windowEl = h('div', { class: 'vwindow' });
    const spacer = h('div', { class: 'vspacer' }, windowEl);
    const viewport = h('div', { class: 'tbody vlist' }, spacer);
    const empty = h('div', { class: 'table-empty', hidden: true });
    root.append(h('div', { class: 'panel table rule-table' },
      h('div', { class: 'thead row rule-row' },
        h('div', { class: 'cell c-index', text: '#' }), h('div', { class: 'cell c-type', text: '类型' }),
        h('div', { class: 'cell c-payload', text: '内容' }), h('div', { class: 'cell c-proxy', text: '目标' })),
      viewport, empty,
    ));

    function draw() {
      const first = Math.max(0, Math.floor(viewport.scrollTop / ROW) - OVERSCAN);
      const last = Math.min(list.length, Math.ceil((viewport.scrollTop + viewport.clientHeight) / ROW) + OVERSCAN);
      windowEl.style.transform = `translateY(${first * ROW}px)`;
      const rows = [];
      for (let i = first; i < last; i++) {
        const rule = list[i];
        rows.push(h('div', { class: 'row rule-row' },
          h('div', { class: 'cell c-index num muted', text: String(rule.index) }),
          h('div', { class: 'cell c-type' }, rule.type, rule.custom ? h('span', { class: 'badge on', text: '自定义' }) : null),
          h('div', { class: 'cell c-payload', text: rule.payload || '—', title: rule.payload }),
          rule.refuses
            ? h('div', { class: 'cell c-proxy refuses', text: `${rule.proxy}（拒绝）`, title: `${rule.refuses}：命中这条规则的连接会被拒绝` })
            : h('div', { class: 'cell c-proxy', text: rule.proxy, title: rule.proxy }),
        ));
      }
      windowEl.replaceChildren(...rows);
    }

    function applyFilter() {
      const q = input.value.trim().toLowerCase();
      list = q ? all.filter((r) => r.search.includes(q)) : all;
      spacer.style.height = `${list.length * ROW}px`;
      viewport.scrollTop = 0;
      count.textContent = q ? `${list.length} / ${all.length} 条规则` : `${all.length} 条规则`;
      empty.hidden = list.length > 0;
      empty.textContent = all.length ? '没有符合筛选条件的规则' : '当前订阅没有规则';
      draw();
    }

    async function load() {
      loadedFor = state.status?.profile;
      try {
        const data = await api('GET', '/rules');
        all = (data.rules || []).map((r, i) => ({
          index: i + 1, type: r.type, payload: r.payload || '', proxy: r.proxy, custom: !!r.custom, refuses: r.refuses || '',
          search: `${r.type} ${r.payload} ${r.proxy}${r.custom ? ' 自定义' : ''}${r.refuses ? ' 拒绝 不可用' : ''}`.toLowerCase(),
        }));
      } catch {
        all = [];
      }
      if (alive) applyFilter();
    }

    viewport.addEventListener('scroll', draw, { passive: true });
    input.addEventListener('input', debounce(applyFilter, 120));
    const resize = new ResizeObserver(draw);
    resize.observe(viewport);
    // A different profile means a different rule list.
    const off = on('status', () => {
      if (state.status && state.status.profile !== loadedFor) load();
    });
    load();

    return () => {
      alive = false;
      off();
      resize.disconnect();
    };
  },
};
