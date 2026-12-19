// Talking to the Ferry core (HTTP + WebSocket) and to the Tauri shell.

/** The Tauri bridge, or null when the page is opened in a plain browser. */
export const tauri = window.__TAURI__ ?? null;

let conn = { base: '', secret: '' };

/**
 * Finds out where the core is. In the app the Tauri backend tells us; in a
 * browser (development against gui/dev/mock-core.mjs) it comes from
 * window.__FERRY_DEV__ = { base, secret }, then ?base=&secret= in the URL,
 * then this page's own origin with the secret "dev".
 */
export async function loadConn() {
  if (tauri) {
    conn = await tauri.core.invoke('api_info');
  } else {
    const query = new URLSearchParams(location.search);
    const dev = window.__FERRY_DEV__ || {};
    conn = {
      base: dev.base || query.get('base') || location.origin,
      secret: dev.secret || query.get('secret') || 'dev',
    };
  }
  conn.base = conn.base.replace(/\/+$/, '');
  return conn;
}

export const apiBase = () => conn.base;

export class ApiError extends Error {
  constructor(message, status) {
    super(message);
    this.status = status; // 0 = the core could not be reached at all
  }
}

/** One API call. Resolves with the parsed JSON body, or null for an empty one. */
export async function api(method, path, body) {
  let response;
  try {
    response = await fetch(conn.base + path, {
      method,
      headers: {
        Authorization: `Bearer ${conn.secret}`,
        ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
      },
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
  } catch {
    throw new ApiError('无法连接内核', 0);
  }
  const text = await response.text();
  let data = null;
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = null;
    }
  }
  if (!response.ok) {
    throw new ApiError(data?.message || `请求失败（${response.status}）`, response.status);
  }
  return data;
}

/**
 * Opens a WebSocket stream of JSON messages and keeps it open, reconnecting
 * with a short back-off, until close() is called.
 */
export function stream(path, onMessage, params = {}) {
  let socket = null;
  let closed = false;
  let retry = 500;
  let timer = null;

  const open = () => {
    const url = new URL(conn.base.replace(/^http/, 'ws') + path);
    for (const [key, value] of Object.entries(params)) url.searchParams.set(key, value);
    url.searchParams.set('token', conn.secret);
    socket = new WebSocket(url);
    socket.onopen = () => {
      retry = 500;
    };
    socket.onmessage = (event) => {
      let data;
      try {
        data = JSON.parse(event.data);
      } catch {
        return;
      }
      onMessage(data);
    };
    socket.onclose = () => {
      if (closed) return;
      timer = setTimeout(open, retry);
      retry = Math.min(retry * 2, 5000);
    };
    socket.onerror = () => socket.close();
  };
  open();

  return {
    close() {
      closed = true;
      clearTimeout(timer);
      if (socket) {
        socket.onclose = null;
        socket.close();
      }
    },
  };
}

/** Calls a command of the Tauri shell; rejects in a plain browser. */
export function invoke(command, args) {
  if (!tauri) return Promise.reject(new Error('仅在桌面应用中可用'));
  return tauri.core.invoke(command, args);
}
