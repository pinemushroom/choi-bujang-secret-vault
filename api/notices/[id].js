import { readFileSync } from 'node:fs';
import { createLoginVerifier } from '../../src/verify-login.mjs';
import { CLASS_NOTICES } from '../notices.js';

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

export default async function handler(req, res) {
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Resource-Zone', 'notice');

  const noticeId = extractId(req).toLowerCase();
  res.setHeader('X-Resource-Id', `notice:${noticeId || 'unknown'}`);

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

  if (req.method !== 'GET') {
    res.setHeader('Allow', 'GET');
    return res.status(403).json({
      error: '반 공지 경로는 읽기(GET)만 허용됩니다.',
      reason: 'notice_write_forbidden',
    });
  }

  const found = CLASS_NOTICES.find((item) => item.id === noticeId);
  if (!found) {
    return res.status(404).json({ error: '반 공지를 찾을 수 없습니다.', reason: 'notice_not_found' });
  }

  return res.status(200).json(found);
}
