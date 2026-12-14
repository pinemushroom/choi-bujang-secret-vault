import { readFileSync } from 'node:fs';
import { createLoginVerifier } from '../../src/verify-login.mjs';

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/iu;
const config = JSON.parse(readFileSync(new URL('../../aleph.config.json', import.meta.url), 'utf8'));

let cachedVerifier = null;
function getVerifier() {
  if (!cachedVerifier) {
    cachedVerifier = createLoginVerifier({
      config,
      supabaseSecretKey: (process.env.SUPABASE_SECRET_KEY || '').trim(),
    });
  }
  return cachedVerifier;
}

function dbConfig() {
  const baseUrl = (process.env.SUPABASE_URL || config.identityProvider?.issuer || '')
    .replace(/\/auth\/v1\/?$/iu, '')
    .replace(/\/rest\/v1\/?$/iu, '')
    .replace(/\/+$/u, '');
  const secretKey = (process.env.SUPABASE_SECRET_KEY || '').trim();
  const headers = { apikey: secretKey, Accept: 'application/json', 'Content-Type': 'application/json' };
  if (secretKey.startsWith('eyJ')) headers.Authorization = `Bearer ${secretKey}`;
  return { baseUrl, secretKey, headers };
}

function extractId(req) {
  if (typeof req.query?.id === 'string' && req.query.id) return req.query.id.trim();
  try {
    const pathname = new URL(req.url || '', 'http://localhost').pathname;
    const parts = pathname.split('/').filter(Boolean);
    return parts[parts.length - 1] || '';
  } catch {
    return '';
  }
}

async function parseBody(req) {
  if (req.body && typeof req.body === 'object') return req.body;
  if (typeof req.body === 'string' && req.body.trim()) return JSON.parse(req.body);
  const chunks = [];
  for await (const chunk of req) chunks.push(chunk);
  const raw = Buffer.concat(chunks).toString('utf8').trim();
  return raw ? JSON.parse(raw) : {};
}

function toMemoDto(row) {
  return {
    id: row.id,
    resourceId: `memo:${row.id}`,
    zone: 'memo',
    title: row.title,
    body: row.body,
  };
}

export default async function handler(req, res) {
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Resource-Zone', 'memo');

  if (!['GET', 'PUT', 'DELETE'].includes(req.method)) {
    res.setHeader('Allow', 'GET, PUT, DELETE');
    return res.status(405).json({ error: 'Method Not Allowed', reason: 'method_not_allowed' });
  }

  const { baseUrl, secretKey, headers } = dbConfig();
  if (!baseUrl || !secretKey) {
    return res.status(500).json({ error: '서버 환경변수가 설정되지 않았습니다.', reason: 'server_misconfigured' });
  }

  let user;
  try {
    const verify = getVerifier();
    user = await verify(req.headers?.authorization || '');
  } catch {
    return res.status(500).json({ error: '인증 검증기 초기화에 실패했습니다.', reason: 'verifier_error' });
  }
  if (!user || !UUID_RE.test(user.userId)) {
    return res.status(401).json({ error: '로그인이 필요합니다.', reason: 'unauthenticated' });
  }

  const verifiedOwnerId = user.userId.toLowerCase();
  const id = extractId(req).toLowerCase();
  if (!UUID_RE.test(id)) {
    return res.status(404).json({ error: '메모를 찾을 수 없습니다.', reason: 'memo_not_found' });
  }
  res.setHeader('X-Resource-Id', `memo:${id}`);

  let existing;
  try {
    const checkRes = await fetch(
      `${baseUrl}/rest/v1/memos?select=id,owner_id,title,body&id=eq.${encodeURIComponent(id)}`,
      { headers }
    );
    if (!checkRes.ok) return res.status(502).json({ error: '메모를 조회하지 못했습니다.', reason: 'upstream_read_failed' });
    const rows = await checkRes.json();
    if (!Array.isArray(rows) || rows.length === 0) {
      return res.status(404).json({ error: '메모를 찾을 수 없습니다.', reason: 'memo_not_found' });
    }
    existing = rows[0];
  } catch {
    return res.status(500).json({ error: '메모 조회 중 서버 오류가 발생했습니다.', reason: 'server_error' });
  }

  if (typeof existing.owner_id !== 'string' || existing.owner_id.toLowerCase() !== verifiedOwnerId) {
    return res.status(403).json({ error: '본인 메모만 접근할 수 있습니다.', reason: 'owner_mismatch' });
  }

  if (req.method === 'GET') {
    return res.status(200).json(toMemoDto(existing));
  }

  if (req.method === 'PUT') {
    let payload;
    try {
      payload = await parseBody(req);
    } catch {
      return res.status(400).json({ error: '잘못된 JSON 요청입니다.', reason: 'invalid_json' });
    }

    if (payload && Object.prototype.hasOwnProperty.call(payload, 'role')) {
      return res.status(403).json({ error: '요청 본문의 role 지정은 허용되지 않습니다.', reason: 'client_role_rejected' });
    }

    if (payload && Object.prototype.hasOwnProperty.call(payload, 'owner_id')) {
      if (typeof payload.owner_id !== 'string' || payload.owner_id.trim().toLowerCase() !== verifiedOwnerId) {
        return res.status(403).json({ error: '메모 소유자는 변경할 수 없습니다.', reason: 'owner_mismatch' });
      }
    }

    const updates = {};
    if (typeof payload?.title === 'string') {
      const t = payload.title.trim();
      if (!t) return res.status(400).json({ error: '제목은 비워둘 수 없습니다.', reason: 'title_required' });
      updates.title = t;
    }
    if (typeof payload?.body === 'string') {
      updates.body = payload.body;
    }
    if (!Object.keys(updates).length) {
      return res.status(400).json({ error: '수정할 항목(title 또는 body)이 필요합니다.', reason: 'no_fields_to_update' });
    }

    try {
      const response = await fetch(
        `${baseUrl}/rest/v1/memos?id=eq.${encodeURIComponent(id)}&owner_id=eq.${encodeURIComponent(verifiedOwnerId)}`,
        {
          method: 'PATCH',
          headers: { ...headers, Prefer: 'return=representation' },
          body: JSON.stringify({ ...updates, owner_id: verifiedOwnerId }),
        }
      );
      if (!response.ok) return res.status(502).json({ error: '메모를 수정하지 못했습니다.', reason: 'upstream_write_failed' });
      const rows = await response.json();
      if (!Array.isArray(rows) || rows.length === 0) {
        return res.status(404).json({ error: '메모를 찾을 수 없습니다.', reason: 'memo_not_found' });
      }
      const row = rows[0];
      if (typeof row.owner_id !== 'string' || row.owner_id.toLowerCase() !== verifiedOwnerId) {
        return res.status(403).json({ error: '소유자 검증에 실패했습니다.', reason: 'owner_mismatch' });
      }
      return res.status(200).json(toMemoDto(row));
    } catch {
      return res.status(500).json({ error: '메모 수정 중 서버 오류가 발생했습니다.', reason: 'server_error' });
    }
  }

  try {
    const response = await fetch(
      `${baseUrl}/rest/v1/memos?id=eq.${encodeURIComponent(id)}&owner_id=eq.${encodeURIComponent(verifiedOwnerId)}`,
      {
        method: 'DELETE',
        headers: { ...headers, Prefer: 'return=representation' },
      }
    );
    if (!response.ok) return res.status(502).json({ error: '메모를 삭제하지 못했습니다.', reason: 'upstream_write_failed' });
    const rows = await response.json();
    if (!Array.isArray(rows) || rows.length === 0) {
      return res.status(404).json({ error: '메모를 찾을 수 없습니다.', reason: 'memo_not_found' });
    }
    return res.status(200).json({ id, resourceId: `memo:${id}`, zone: 'memo', deleted: true });
  } catch {
    return res.status(500).json({ error: '메모 삭제 중 서버 오류가 발생했습니다.', reason: 'server_error' });
  }
}
