const enc = new TextEncoder();
const dec = new TextDecoder();
export const b64 = (buf: ArrayBuffer | Uint8Array) => btoa(String.fromCharCode(...new Uint8Array(buf instanceof Uint8Array ? buf : buf)));
export const unb64 = (s: string) => Uint8Array.from(atob(s), c => c.charCodeAt(0));
export function randomToken(n = 32) {
  const a = new Uint8Array(n);
  crypto.getRandomValues(a);
  return [...a].map(x => x.toString(16).padStart(2, '0')).join('');
}
export async function passwordHash(password: string, salt?: string) {
  const s = salt ? unb64(salt) : crypto.getRandomValues(new Uint8Array(16));
  const key = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', salt: s as Uint8Array<ArrayBuffer>, iterations: 310000, hash: 'SHA-256' }, key, 256);
  return { salt: b64(s), hash: b64(bits) };
}
export async function verifyPassword(password: string, salt: string, hash: string) {
  const x = await passwordHash(password, salt);
  return timingSafe(x.hash, hash);
}
function timingSafe(a: string, b: string) {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}
async function hmacKey(secret: string) {
  return crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']);
}
export async function signSession(payload: object, secret: string) {
  const body = b64(enc.encode(JSON.stringify(payload)));
  const sig = await crypto.subtle.sign('HMAC', await hmacKey(secret), enc.encode(body));
  return `${body}.${b64(sig)}`;
}
export async function verifySession(token: string, secret: string) {
  try {
    const [body, sig] = token.split('.');
    if (!body || !sig) return null;
    const ok = await crypto.subtle.verify('HMAC', await hmacKey(secret), unb64(sig) as Uint8Array<ArrayBuffer>, enc.encode(body));
    if (!ok) return null;
    return JSON.parse(dec.decode(unb64(body)));
  } catch {
    return null;
  }
}
export async function encryptSecret(value: string, secret: string) {
  const key = await crypto.subtle.importKey('raw', await crypto.subtle.digest('SHA-256', enc.encode(secret)), { name: 'AES-GCM' }, false, ['encrypt']);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const data = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, enc.encode(value));
  return `${b64(iv)}.${b64(data)}`;
}
export async function decryptSecret(value: string, secret: string) {
  const [iv, data] = value.split('.');
  const key = await crypto.subtle.importKey('raw', await crypto.subtle.digest('SHA-256', enc.encode(secret)), { name: 'AES-GCM' }, false, ['decrypt']);
  const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(iv) as Uint8Array<ArrayBuffer> }, key, unb64(data) as Uint8Array<ArrayBuffer>);
  return dec.decode(plain);
}
export async function sha256Hex(data: ArrayBuffer | Uint8Array) {
  const buf = (data instanceof Uint8Array ? data.slice().buffer : data) as BufferSource;
  const h = await crypto.subtle.digest('SHA-256', buf);
  return [...new Uint8Array(h)].map(x => x.toString(16).padStart(2, '0')).join('');
}
