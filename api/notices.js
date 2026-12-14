import { readFileSync } from 'node:fs';
import { createLoginVerifier } from '../src/verify-login.mjs';

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/iu;
const config = JSON.parse(readFileSync(new URL('../aleph.config.json', import.meta.url), 'utf8'));

export const CLASS_NOTICES = Object.freeze([
  Object.freeze({
    id: 'notice-01',
    resourceId: 'notice:notice-01',
    zone: 'notice',
    title: '자료실 구역 분리 안내',
    body: '개인 메모(memo:)와 반 공지(notice:), 강사 관리 구역(instructor:)은 서로 다른 자원 ID로 구분됩니다.',
  }),
  Object.freeze({
    id: 'notice-02',
    resourceId: 'notice:notice-02',
    zone: 'notice',
    title: '공지 읽기 전용 정책',
    body: '반 공지 경로에서는 인증된 사용자의 조회(GET)만 허용되며 수정·삭제는 서버 관리 경로에서만 처리합니다.',
  }),
]);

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

export default async function handler(req, res) {
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Resource-Zone', 'notice');
  res.setHeader('X-Resource-Id', 'notice:collection');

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

  return res.status(200).json(CLASS_NOTICES);
}
