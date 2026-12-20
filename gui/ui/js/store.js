// What the app currently knows about the core, kept fresh by polling and by
// WebSocket streams. Pages read `state` and subscribe with on(topic, fn).

import { api, loadConn, stream } from './api.js';

export const HISTORY = 60; // seconds of traffic kept for the sparkline
const LOG_CAP = 2000;
const POLL_MS = 3000;

export const state = {
  switchingProfile: false,
  connected: null, // null until the first answer, then true / false
  status: null, // GET /ferry/status
  configs: null, // GET /configs
  traffic: { up: 0, down: 0 },
  trafficHistory: Array.from({ length: HISTORY }, () => ({ up: 0, down: 0 })),
  memory: 0,
  conns: { uploadTotal: 0, downloadTotal: 0, connections: [] },
  logs: [],
  logLevel: localStorage.getItem('ferry.logLevel') || 'info',
};

const listeners = new Map();
export function on(topic, fn) {
  if (!listeners.has(topic)) listeners.set(topic, new Set());
  listeners.get(topic).add(fn);
  return () => listeners.get(topic).delete(fn);
}
function emit(topic, payload) {
  for (const fn of listeners.get(topic) || []) fn(payload);
}

export async function activateProfile(id) {
  if (state.switchingProfile) throw new Error('正在切换订阅，请稍候');
  state.switchingProfile = true;
  emit('profile-switch', true);
  try {
    await api('PUT', '/ferry/profiles/' + encodeURIComponent(id) + '/activate');
  } finally {
    state.switchingProfile = false;
    emit('profile-switch', false);
  }
}

// ---- status polling -------------------------------------------------------

let pollTimer = null;
let active = true;

/** Reads status and configs from the core and announces 'status'. */
export async function refreshStatus() {
  try {
    const [status, configs] = await Promise.all([api('GET', '/ferry/status'), api('GET', '/configs')]);
    state.status = status;
    state.configs = configs;
    state.connected = true;
  } catch (error) {
    state.connected = false;
    // Nothing is flowing through a core we cannot reach; do not leave old numbers up.
    state.traffic = { up: 0, down: 0 };
    state.memory = 0;
    state.conns = { uploadTotal: 0, downloadTotal: 0, connections: [] };
    emit('traffic');
    emit('memory');
    emit('connections');
    // The core may have restarted with a new secret; ask again before retrying.
    if (error.status === 0 || error.status === 401) await loadConn().catch(() => {});
  }
  emit('status');
}

function schedulePoll() {
  clearTimeout(pollTimer);
  if (!active) return;
  pollTimer = setTimeout(async () => {
    await refreshStatus();
    schedulePoll();
  }, POLL_MS);
}

// ---- streams ---------------------------------------------------------------

let logSeq = 0;
const streams = {
  traffic: {
    path: '/traffic',
    handle(msg) {
      state.traffic = { up: msg.up || 0, down: msg.down || 0 };
      state.trafficHistory.push(state.traffic);
      if (state.trafficHistory.length > HISTORY) state.trafficHistory.shift();
      emit('traffic');
    },
  },
  memory: {
    path: '/memory',
    handle(msg) {
      state.memory = msg.inuse || 0;
      emit('memory');
    },
  },
  connections: {
    path: '/connections',
    handle(msg) {
      state.conns = {
        uploadTotal: msg.uploadTotal || 0,
        downloadTotal: msg.downloadTotal || 0,
        connections: msg.connections || [],
      };
      emit('connections');
    },
  },
  logs: {
    path: '/logs',
    params: () => ({ level: state.logLevel }),
    handle(msg) {
      const entry = { id: ++logSeq, time: Date.now(), type: msg.type || 'info', payload: String(msg.payload ?? '') };
      state.logs.push(entry);
      if (state.logs.length > LOG_CAP) state.logs.splice(0, state.logs.length - LOG_CAP);
      emit('log', entry);
    },
  },
};
const wanted = { traffic: 0, memory: 0, connections: 0, logs: 0 };
const open = {};

function syncStreams() {
  for (const [name, def] of Object.entries(streams)) {
    const want = active && state.connected && wanted[name] > 0;
    if (want && !open[name]) open[name] = stream(def.path, def.handle, def.params ? def.params() : {});
    if (!want && open[name]) {
      open[name].close();
      delete open[name];
    }
  }
}
on('status', syncStreams);

/** Keeps a stream open while the caller needs it. Returns the release function. */
export function use(name) {
  wanted[name]++;
  syncStreams();
  let released = false;
  return () => {
    if (released) return;
    released = true;
    wanted[name]--;
    syncStreams();
  };
}

export function setLogLevel(level) {
  state.logLevel = level;
  localStorage.setItem('ferry.logLevel', level);
  if (open.logs) {
    open.logs.close();
    delete open.logs;
  }
  syncStreams();
}

export function clearLogs() {
  state.logs.length = 0;
  emit('logs-cleared');
}

/** Pauses everything while the window is hidden; resumes when it is shown. */
export function setActive(value) {
  if (active === value) return;
  active = value;
  if (active) {
    refreshStatus().then(schedulePoll);
  } else {
    clearTimeout(pollTimer);
    syncStreams();
  }
}

export async function start() {
  await loadConn().catch(() => {});
  await refreshStatus();
  schedulePoll();
}
