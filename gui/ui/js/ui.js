// Reusable controls: switch, segmented control, toast, two-step delete button.

import { h } from './util.js';

export function toast(message, kind = 'info') {
  const el = h('div', { class: `toast ${kind}`, text: message });
  document.getElementById('toasts').append(el);
  setTimeout(() => {
    el.classList.add('leaving');
    setTimeout(() => el.remove(), 220);
  }, kind === 'error' ? 5000 : 2600);
}

/** Runs an async action, reporting failure as a toast. Resolves to true on success. */
export async function attempt(action, successMessage) {
  try {
    await action();
    if (successMessage) toast(successMessage, 'ok');
    return true;
  } catch (error) {
    toast(error?.message || String(error), 'error');
    return false;
  }
}

/**
 * A switch. onChange(next) may return a promise; the switch is disabled until
 * it settles. The checked state is only ever set through .set(), so the switch
 * always shows what the core reports rather than what was clicked.
 */
export function toggle({ label, large = false, onChange }) {
  const el = h('button', { class: `switch${large ? ' large' : ''}`, type: 'button', role: 'switch', 'aria-label': label });
  el.setAttribute('aria-checked', 'false');
  let pending = false;
  let locked = false;
  const sync = () => {
    el.disabled = pending || locked;
  };
  el.addEventListener('click', async () => {
    if (pending) return;
    pending = true;
    sync();
    try {
      await onChange(el.getAttribute('aria-checked') !== 'true');
    } finally {
      pending = false;
      sync();
    }
  });
  el.set = (checked) => el.setAttribute('aria-checked', checked ? 'true' : 'false');
  el.lock = (value, title = '') => {
    locked = value;
    el.title = title;
    sync();
  };
  return el;
}

/** A segmented control. options: [[value, label], ...] */
export function segmented(options, onChange) {
  const el = h('div', { class: 'seg', role: 'radiogroup' });
  const buttons = options.map(([value, label]) => {
    const button = h('button', { type: 'button', role: 'radio', text: label, onClick: () => onChange(value) });
    button.setAttribute('aria-checked', 'false');
    el.append(button);
    return [value, button];
  });
  el.set = (value) => {
    for (const [v, button] of buttons) button.setAttribute('aria-checked', v === value ? 'true' : 'false');
  };
  return el;
}

/** Disables a button and swaps its label while an async action runs. */
export async function busy(button, label, action) {
  const original = button.textContent;
  button.disabled = true;
  button.textContent = label;
  try {
    return await action();
  } finally {
    button.disabled = false;
    button.textContent = original;
  }
}

/** A button that asks once more before acting: first click arms it. */
export function confirmButton(label, confirmLabel, onConfirm) {
  let armed = false;
  let timer;
  const el = h('button', { class: 'btn quiet', type: 'button', text: label });
  const disarm = () => {
    armed = false;
    el.textContent = label;
    el.classList.remove('danger');
  };
  el.addEventListener('click', async () => {
    if (!armed) {
      armed = true;
      el.textContent = confirmLabel;
      el.classList.add('danger');
      timer = setTimeout(disarm, 3000);
      return;
    }
    clearTimeout(timer);
    disarm();
    await onConfirm(el);
  });
  return el;
}

export function emptyState(title, detail, action) {
  return h('div', { class: 'empty' }, h('div', { class: 'empty-title', text: title }), detail && h('div', { class: 'empty-detail', text: detail }), action);
}
