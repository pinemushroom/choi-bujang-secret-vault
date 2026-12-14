import { randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createLoginVerifier } from '../src/verify-login.mjs';

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/iu;
const config = JSON.parse(readFileSync(new URL('../aleph.config.json', import.meta.url), 'utf8'));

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
  res.setHeader('X-Resource-Id', 'memo:collection');

  if (req.method !== 'GET' && req.method !== 'POST') {
    res.setHeader('Allow', 'GET, POST');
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

  if (req.method === 'GET') {
    try {
      const response = await fetch(
        `${baseUrl}/rest/v1/memos?select=id,owner_id,title,body&owner_id=eq.${encodeURIComponent(verifiedOwnerId)}&order=created_at.asc`,
        { headers }
      );
      if (!response.ok) return res.status(502).json({ error: '메모 목록을 읽지 못했습니다.', reason: 'upstream_read_failed' });
      const rows = await response.json();
      const owned = Array.isArray(rows)
        ? rows.filter((r) => typeof r.owner_id === 'string' && r.owner_id.toLowerCase() === verifiedOwnerId)
        : [];
      return res.status(200).json(owned.map(toMemoDto));
    } catch {
      return res.status(500).json({ error: '메모 목록 조회 중 서버 오류가 발생했습니다.', reason: 'server_error' });
    }
  }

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
      return res.status(403).json({ error: '다른 소유자 ID로 메모를 생성할 수 없습니다.', reason: 'owner_mismatch' });
    }
  }

  const title = typeof payload?.title === 'string' ? payload.title.trim() : '';
  const body = typeof payload?.body === 'string' ? payload.body : '';
  if (!title) {
    return res.status(400).json({ error: '제목을 입력해 주세요.', reason: 'title_required' });
  }

  let id = randomUUID();
  if (payload?.id !== undefined && payload?.id !== null && payload?.id !== '') {
    if (typeof payload.id !== 'string' || !UUID_RE.test(payload.id.trim())) {
      return res.status(400).json({ error: 'id는 유효한 UUID 형식이어야 합니다.', reason: 'invalid_memo_id' });
    }
    id = payload.id.trim().toLowerCase();
  }

  try {
    const response = await fetch(`${baseUrl}/rest/v1/memos`, {
      method: 'POST',
      headers: { ...headers, Prefer: 'return=representation' },
      body: JSON.stringify({ id, owner_id: verifiedOwnerId, title, body }),
    });
    if (response.status === 409) {
      return res.status(409).json({ error: '이미 존재하는 메모 ID입니다.', reason: 'duplicate_memo_id' });
    }
    if (!response.ok) return res.status(502).json({ error: '메모를 저장하지 못했습니다.', reason: 'upstream_write_failed' });
    const created = await response.json();
    const row = Array.isArray(created) ? created[0] : created;
    if (!row || typeof row.owner_id !== 'string' || row.owner_id.toLowerCase() !== verifiedOwnerId) {
      return res.status(403).json({ error: '소유자 검증에 실패했습니다.', reason: 'owner_mismatch' });
    }
    res.setHeader('X-Resource-Id', `memo:${row.id}`);
    return res.status(201).json(toMemoDto(row));
  } catch {
    return res.status(500).json({ error: '메모 저장 중 서버 오류가 발생했습니다.', reason: 'server_error' });
  }
}
