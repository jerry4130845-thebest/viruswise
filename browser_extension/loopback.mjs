const ORIGIN = 'http://127.0.0.1:37653';
const PAIR_URL = ORIGIN + '/v1/pair';
const EVENT_URL = ORIGIN + '/v1/event';
const TIMEOUT_MS = 3500;
const MAX_REPLY_BYTES = 2048;

export function validToken(token) {
  return typeof token === 'string' && /^[A-Za-z0-9._~+/\-]{1,512}=*$/.test(token) && token.length <= 512;
}

function post(url, data, signal, token) {
  const headers = { 'Content-Type': 'application/json' };
  if (token) headers.Authorization = 'Bearer ' + token;
  return fetch(url, {
    method: 'POST', headers, body: JSON.stringify(data), signal,
    mode: 'cors', cache: 'no-store', credentials: 'omit', redirect: 'error', referrer: '',
  });
}

async function readPairReply(response) {
  const reader = response.body?.getReader();
  if (!reader) return null;
  const decoder = new TextDecoder('utf-8', { fatal: true });
  let text = '';
  let size = 0;
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > MAX_REPLY_BYTES) return null;
      text += decoder.decode(value, { stream: true });
    }
    const data = JSON.parse(text + decoder.decode());
    return validToken(data?.token) ? data.token : null;
  } catch {
    return null;
  } finally {
    void reader.cancel().catch(() => {});
  }
}

export async function pairWithDesktop(code) {
  const signal = AbortSignal.timeout(TIMEOUT_MS);
  let response;
  try { response = await post(PAIR_URL, { code }, signal); }
  catch { return { ok: false, error: 'offline' }; }
  if (!response.ok) {
    void response.body?.cancel().catch(() => {});
    return { ok: false, error: response.status >= 500 ? 'offline' : 'pair_rejected' };
  }
  const token = await readPairReply(response);
  return token ? { ok: true, token } : { ok: false, error: 'bad_reply' };
}

export async function sendReport(event, token, stop) {
  const signal = AbortSignal.any([stop, AbortSignal.timeout(TIMEOUT_MS)]);
  try {
    const response = await post(EVENT_URL, event, signal, token);
    void response.body?.cancel().catch(() => {});
    if (response.status === 401) return 'revoked';
    return response.ok ? 'delivered' : 'not_checked';
  } catch {
    return 'offline';
  }
}

export function reportableUrl(raw) {
  if (typeof raw !== 'string' || raw.length > 8192) return null;
  try {
    const url = new URL(raw);
    if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password || url.origin === ORIGIN) return null;
    url.hash = '';
    return url.href.length <= 8192 ? url.href : null;
  } catch {
    return null;
  }
}
