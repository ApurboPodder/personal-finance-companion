import { randomUUID } from 'node:crypto';
import { clearSessionCookie, createPrivateJson, getSession, hashPassword, initialUserData, parseBody, passwordMatches, readPrivateJson, requireSessionSecret, safeRequestOrigin, sendJson, setSessionCookie, accountPath, dataPath, writePrivateJson } from '../lib/server.js';

function normalizeEmail(value) {
  return typeof value === 'string' ? value.trim().toLowerCase().slice(0, 254) : '';
}

export default async function handler(req, res) {
  try {
    requireSessionSecret();
    const action = new URL(req.url, 'http://localhost').searchParams.get('action');
    if (req.method === 'GET' && action === 'me') {
      const session = getSession(req);
      if (!session) return sendJson(res, 401, { error: 'Sign in required.' });
      setSessionCookie(res, session.sub);
      return sendJson(res, 200, { user: { id: session.sub } });
    }
    if (req.method !== 'POST') return sendJson(res, 405, { error: 'Method not allowed.' }, { Allow: 'GET, POST' });
    if (!safeRequestOrigin(req)) return sendJson(res, 403, { error: 'Request origin not allowed.' });
    const body = parseBody(req);

    if (body.action === 'logout') {
      clearSessionCookie(res);
      return sendJson(res, 200, { ok: true });
    }

    const email = normalizeEmail(body.email);
    const password = typeof body.password === 'string' ? body.password : '';
    if (!email.includes('@') || email.length > 254) return sendJson(res, 400, { error: 'Enter a valid email address.' });
    if (password.length < 10 || password.length > 128) return sendJson(res, 400, { error: 'Password must be between 10 and 128 characters.' });
    const pathname = accountPath(email);

    if (body.action === 'register') {
      const existing = await readPrivateJson(pathname);
      if (existing) return sendJson(res, 409, { error: 'An account with this email already exists.' });
      const name = typeof body.name === 'string' ? body.name.trim().slice(0, 60) : '';
      if (!name) return sendJson(res, 400, { error: 'Enter your name to create an account.' });
      const userId = randomUUID();
      const credentials = await hashPassword(password);
      const record = { id: userId, email, name, ...credentials, createdAt: new Date().toISOString() };
      try {
        await createPrivateJson(pathname, record);
      } catch (error) {
        const raced = await readPrivateJson(pathname).catch(() => null);
        if (raced) return sendJson(res, 409, { error: 'An account with this email already exists.' });
        throw error;
      }
      const data = initialUserData({ id: userId, email, name }, body.initialData);
      await writePrivateJson(dataPath(userId), data);
      setSessionCookie(res, userId);
      return sendJson(res, 201, { user: { id: userId, email, name } });
    }

    if (body.action === 'login') {
      const found = await readPrivateJson(pathname);
      if (!found || !await passwordMatches(password, found.value)) return sendJson(res, 401, { error: 'Email or password is incorrect.' });
      setSessionCookie(res, found.value.id);
      return sendJson(res, 200, { user: { id: found.value.id, email: found.value.email, name: found.value.name } });
    }

    return sendJson(res, 400, { error: 'Choose sign in or create account.' });
  } catch (error) {
    console.error('Auth request failed:', error?.message || error);
    return sendJson(res, error.statusCode || 500, { error: error.statusCode ? error.message : 'Authentication is temporarily unavailable.' });
  }
}
