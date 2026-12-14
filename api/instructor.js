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

function isVerifiedInstructor(user) {
  if (!user || !UUID_RE.test(user.userId)) return false;
  const allowlist = (process.env.INSTRUCTOR_USER_IDS || '')
    .split(',')
    .map((id) => id.trim().toLowerCase())
    .filter(Boolean);
  return allowlist.includes(user.userId.toLowerCase());
}

export default async function handler(req, res) {
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Resource-Zone', 'instructor');
  res.setHeader('X-Resource-Id', 'instructor:manage');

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

  if (!isVerifiedInstructor(user)) {
    return res.status(403).json({
      error: '강사 권한이 확인되지 않아 강사 구역 접근이 거부되었습니다.',
      reason: 'instructor_role_required',
    });
  }

  return res.status(200).json({
    resourceId: 'instructor:manage',
    zone: 'instructor',
    verifiedInstructorId: user.userId.toLowerCase(),
  });
}
