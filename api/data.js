import { dataPath, getSession, initialUserData, parseBody, readPrivateJson, requireSessionSecret, safeRequestOrigin, sendJson, setSessionCookie, writePrivateJson } from '../lib/server.js';

export default async function handler(req, res) {
  try {
    requireSessionSecret();
    const session = getSession(req);
    if (!session) return sendJson(res, 401, { error: 'Sign in required.' });
    setSessionCookie(res, session.sub);
    const pathname = dataPath(session.sub);
    if (req.method === 'GET') {
      let stored = await readPrivateJson(pathname);
      if (!stored) {
        const data = initialUserData({}, null);
        await writePrivateJson(pathname, data);
        stored = await readPrivateJson(pathname);
      }
      return sendJson(res, 200, { data: stored.value, version: stored.etag });
    }
    if (req.method !== 'PUT') return sendJson(res, 405, { error: 'Method not allowed.' }, { Allow: 'GET, PUT' });
    if (!safeRequestOrigin(req)) return sendJson(res, 403, { error: 'Request origin not allowed.' });
    const body = parseBody(req);
    if (!body.data || typeof body.data !== 'object' || !Array.isArray(body.data.transactions) || !Array.isArray(body.data.wallets) || !body.data.account || typeof body.data.account !== 'object') {
      return sendJson(res, 400, { error: 'Invalid finance data.' });
    }
    const dataSize = Buffer.byteLength(JSON.stringify(body.data));
    if (dataSize > 1_500_000) return sendJson(res, 413, { error: 'Your finance data is too large to save.' });
    const current = await readPrivateJson(pathname);
    if (current && body.version && body.version !== current.etag) return sendJson(res, 409, { error: 'These logs changed in another session. Reload to get the latest data before saving.' });
    try {
      const saved = await writePrivateJson(pathname, body.data, current?.etag);
      return sendJson(res, 200, { ok: true, version: saved.etag });
    } catch (error) {
      if (error?.name === 'BlobPreconditionFailedError') return sendJson(res, 409, { error: 'These logs changed in another session. Reload to get the latest data before saving.' });
      throw error;
    }
  } catch (error) {
    console.error('Data request failed:', error?.message || error);
    return sendJson(res, error.statusCode || 500, { error: error.statusCode ? error.message : 'Your data could not be loaded or saved.' });
  }
}
