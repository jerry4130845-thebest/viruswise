const ORIGIN = 'http://127.0.0.1:37653';
const TIMEOUT_MS = 3500;
const MAX_REPLY_BYTES = 2048;
const utf8 = new TextEncoder();

function encode(bytes) {
  return btoa(String.fromCharCode(...new Uint8Array(bytes))).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
}

function decode(text) {
  return Uint8Array.from(atob(text.replaceAll('-', '+').replaceAll('_', '/')), c => c.charCodeAt(0));
}

// A 32-byte code, session key or MAC has exactly one canonical representation.
export function validToken(token) {
  return typeof token === 'string' && /^[A-Za-z0-9_-]{43}$/.test(token) && encode(decode(token)) === token;
}

function hmacKey(raw) {
  return crypto.subtle.importKey('raw', raw, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']);
}

function post(path, data, signal) {
  signal.throwIfAborted();
  return fetch(ORIGIN + path, {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(data), signal,
    mode: 'cors', cache: 'no-store', credentials: 'omit', redirect: 'error', referrer: '',
  });
}

async function readProof(response) {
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
    return validToken(data?.proof) && Object.keys(data).length === 1 ? decode(data.proof) : null;
  } catch {
    return null;
  } finally {
    void reader.cancel().catch(() => {});
  }
}

export async function pairWithDesktop(code) {
  if (!validToken(code)) return { ok: false, error: 'invalid_code' };
  try {
    const key = await hmacKey(decode(code));
    const nonce = encode(crypto.getRandomValues(new Uint8Array(16)));
    const proof = encode(await crypto.subtle.sign('HMAC', key, utf8.encode('client:' + nonce)));
    const response = await post('/v2/pair', { nonce, proof }, AbortSignal.timeout(TIMEOUT_MS));
    if (response.status !== 200) {
      void response.body?.cancel().catch(() => {});
      return { ok: false, error: response.status >= 500 ? 'offline' : 'pair_rejected' };
    }
    const reply = await readProof(response);
    if (!reply || !await crypto.subtle.verify('HMAC', key, reply, utf8.encode('server:' + nonce))) {
      return { ok: false, error: 'bad_reply' };
    }
    const token = encode(await crypto.subtle.sign('HMAC', key, utf8.encode('session:' + nonce)));
    return { ok: true, token };
  } catch {
    return { ok: false, error: 'offline' };
  }
}

export async function sendReport(event, token, stop) {
  if (!validToken(token)) return 'revoked';
  try {
    const signal = AbortSignal.any([stop, AbortSignal.timeout(TIMEOUT_MS)]);
    const raw = decode(token);
    const key = await crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt']);
    const nonce = crypto.getRandomValues(new Uint8Array(12));
    const iv = encode(nonce);
    const box = encode(await crypto.subtle.encrypt({
      name: 'AES-GCM', iv: nonce, additionalData: utf8.encode('VirusWise/v2'), tagLength: 128,
    }, key, utf8.encode(JSON.stringify(event))));
    const response = await post('/v2/event', { iv, box }, signal);
    if (response.status !== 202) {
      void response.body?.cancel().catch(() => {});
      return response.status === 401 ? 'revoked' : 'not_checked';
    }
    const proof = await readProof(response);
    const accepted = utf8.encode('accepted:' + iv + ':' + box);
    return proof && await crypto.subtle.verify('HMAC', await hmacKey(raw), proof, accepted) ? 'delivered' : 'revoked';
  } catch {
    return 'offline';
  }
}

export function reportableUrl(raw) {
  if (typeof raw !== 'string' || raw.length > 4096) return null;
  try {
    const url = new URL(raw);
    if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password || url.origin === ORIGIN) return null;
    url.hash = '';
    return url.href.length <= 4096 ? url.href : null;
  } catch {
    return null;
  }
}
