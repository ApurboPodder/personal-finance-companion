import { createHmac, randomBytes, scrypt as scryptCallback, timingSafeEqual, createHash } from 'node:crypto';
import { promisify } from 'node:util';
import { get, put } from '@vercel/blob';

const scrypt = promisify(scryptCallback);
const SESSION_COOKIE = 'daybook_session';
const SESSION_AGE = 60 * 60 * 24 * 30;

export function sendJson(res, status, value, headers = {}) {
  res.statusCode = status;
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');
  for (const [name, content] of Object.entries(headers)) res.setHeader(name, content);
  res.end(JSON.stringify(value));
}

export function parseBody(req) {
  if (req.body && typeof req.body === 'object') return req.body;
  if (typeof req.body === 'string') return JSON.parse(req.body);
  return {};
}

export function requireSessionSecret() {
  if (!process.env.SESSION_SECRET || process.env.SESSION_SECRET.length < 32) {
    const error = new Error('SESSION_SECRET must be configured with at least 32 characters.');
    error.statusCode = 503;
    throw error;
  }
}

export function safeRequestOrigin(req) {
  const origin = req.headers.origin;
  if (!origin) return true;
  const host = req.headers['x-forwarded-host'] || req.headers.host;
  try { return new URL(origin).host === host; } catch { return false; }
}

function sign(value) {
  return createHmac('sha256', process.env.SESSION_SECRET).update(value).digest('base64url');
}

export function setSessionCookie(res, userId) {
  const payload = Buffer.from(JSON.stringify({ sub: userId, exp: Math.floor(Date.now() / 1000) + SESSION_AGE })).toString('base64url');
  const token = `${payload}.${sign(payload)}`;
  const secure = process.env.VERCEL_ENV === 'production' || process.env.NODE_ENV === 'production' ? '; Secure' : '';
  res.setHeader('Set-Cookie', `${SESSION_COOKIE}=${token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${SESSION_AGE}${secure}`);
}

export function clearSessionCookie(res) {
  const secure = process.env.VERCEL_ENV === 'production' || process.env.NODE_ENV === 'production' ? '; Secure' : '';
  res.setHeader('Set-Cookie', `${SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0${secure}`);
}

export function getSession(req) {
  const cookies = Object.fromEntries((req.headers.cookie || '').split(';').map(part => {
    const index = part.indexOf('=');
    return index < 0 ? ['', ''] : [part.slice(0, index).trim(), part.slice(index + 1).trim()];
  }));
  const token = cookies[SESSION_COOKIE];
  if (!token) return null;
  const [payload, signature, extra] = token.split('.');
  if (!payload || !signature || extra) return null;
  const expected = Buffer.from(sign(payload));
  const received = Buffer.from(signature);
  if (expected.length !== received.length || !timingSafeEqual(expected, received)) return null;
  try {
    const value = JSON.parse(Buffer.from(payload, 'base64url').toString());
    return value.exp > Math.floor(Date.now() / 1000) && typeof value.sub === 'string' ? value : null;
  } catch { return null; }
}

export function accountPath(email) {
  const key = createHash('sha256').update(email).digest('hex');
  return `daybook/accounts/${key}.json`;
}

export function dataPath(userId) {
  return `daybook/users/${userId}/data.json`;
}

export async function readPrivateJson(pathname) {
  const result = await get(pathname, { access: 'private', useCache: false });
  if (!result || result.statusCode !== 200 || !result.stream) return null;
  return { value: JSON.parse(await new Response(result.stream).text()), etag: result.blob.etag };
}

export async function writePrivateJson(pathname, value, etag) {
  const options = { access: 'private', contentType: 'application/json', allowOverwrite: true, cacheControlMaxAge: 60 };
  if (etag) options.ifMatch = etag;
  return put(pathname, JSON.stringify(value), options);
}

export async function createPrivateJson(pathname, value) {
  return put(pathname, JSON.stringify(value), { access: 'private', contentType: 'application/json', cacheControlMaxAge: 60 });
}

export async function hashPassword(password, salt = randomBytes(16).toString('hex')) {
  const hash = await scrypt(password, salt, 64);
  return { salt, passwordHash: Buffer.from(hash).toString('hex') };
}

export async function passwordMatches(password, user) {
  const candidate = Buffer.from((await hashPassword(password, user.salt)).passwordHash, 'hex');
  const stored = Buffer.from(user.passwordHash, 'hex');
  return candidate.length === stored.length && timingSafeEqual(candidate, stored);
}

export function initialUserData(profile, input) {
  const data = input && typeof input === 'object' ? input : {};
  const account = data.account && typeof data.account === 'object' ? data.account : {};
  let wallets = Array.isArray(data.wallets) ? data.wallets : null;
  if (!wallets) wallets = [
    { id: 'bkash', name: 'bKash', type: 'bKash', openingBalance: 0, entries: [] },
    { id: 'nagad', name: 'Nagad', type: 'Nagad', openingBalance: 0, entries: [] },
    { id: 'rocket', name: 'Rocket', type: 'Rocket', openingBalance: 0, entries: [] },
    { id: 'bank', name: 'Bank account', type: 'Bank', openingBalance: 0, entries: [] },
    { id: 'cash-in-hand', name: 'Cash in hand', type: 'Cash', openingBalance: 0, entries: [] },
  ];
  return {
    transactions: Array.isArray(data.transactions) ? data.transactions.slice(0, 20000) : [],
    wallets: wallets.slice(0, 100),
    account: { name: String(profile.name || account.name || '').slice(0, 60), email: profile.email, phone: String(account.phone || '').slice(0, 40), currency: ['BDT', 'USD', 'EUR', 'GBP', 'INR'].includes(account.currency) ? account.currency : 'BDT' },
  };
}
