import { clearLogs, on, setLogLevel, state } from '../store.js';
import { debounce, h } from '../util.js';

const LEVELS = [['debug', '调试'], ['info', '信息'], ['warning', '警告'], ['error', '错误']];
const LEVEL_NAMES = Object.fromEntries(LEVELS);
const MAX_DOM = 1000; // rows kept on screen; the store keeps more

const timeOf = (ms) => new Date(ms).toLocaleTimeString('zh-CN', { hour12: false });

export default {
  id: 'logs',
  title: '日志',
  fill: true,
  mount(root, actions) {
    let paused = false;
    let missed = 0;
    let filter = '';

    const level = h('select', { class: 'select', 'aria-label': '最低级别', onChange: () => setLogLevel(level.value) },
      LEVELS.map(([value, label]) => h('option', { value, text: `${label}及以上` })));
    level.value = state.logLevel;
    const input = h('input', { class: 'input', type: 'search', placeholder: '筛选日志内容' });
    const pause = h('button', {
      class: 'btn', type: 'button', text: '暂停',
      onClick: () => {
        paused = !paused;
        if (!paused) {
          missed = 0;
          redraw();
        }
        renderPause();
      },
    });
    const clearButton = h('button', { class: 'btn quiet', type: 'button', text: '清空', onClick: () => clearLogs() });
    actions.append(level, input, pause, clearButton);

    const body = h('div', { class: 'logs' });
    const empty = h('div', { class: 'table-empty' });
    root.append(h('div', { class: 'panel table log-table' }, body, empty));

    function renderPause() {
      pause.textContent = paused ? (missed ? `继续（${missed} 条新日志）` : '继续') : '暂停';
      pause.classList.toggle('primary', paused);
    }
    const matches = (entry) => !filter || entry.payload.toLowerCase().includes(filter);
    const line = (entry) => h('div', { class: `log ${entry.type}` },
      h('span', { class: 'log-time num', text: timeOf(entry.time) }),
      h('span', { class: 'log-level', text: LEVEL_NAMES[entry.type] || entry.type }),
      h('span', { class: 'log-text', text: entry.payload }),
    );
    function renderEmpty() {
      empty.hidden = body.childElementCount > 0;
      empty.textContent = state.logs.length ? '没有符合筛选条件的日志' : '还没有日志';
    }
    function redraw() {
      body.replaceChildren(...state.logs.filter(matches).slice(-MAX_DOM).map(line));
      body.scrollTop = body.scrollHeight;
      renderEmpty();
    }
    function append(entry) {
      if (paused) {
        missed++;
        renderPause();
        return;
      }
      if (!matches(entry)) return;
      // Follow the tail only if the reader is already at the bottom.
      const atBottom = body.scrollHeight - body.scrollTop - body.clientHeight < 40;
      body.append(line(entry));
      while (body.childElementCount > MAX_DOM) body.firstElementChild.remove();
      if (atBottom) body.scrollTop = body.scrollHeight;
      renderEmpty();
    }

    input.addEventListener('input', debounce(() => {
      filter = input.value.trim().toLowerCase();
      redraw();
    }, 120));
    const off = [on('log', append), on('logs-cleared', () => {
      missed = 0;
      renderPause();
      redraw();
    })];
    redraw();

    return () => off.forEach((f) => f());
  },
};
