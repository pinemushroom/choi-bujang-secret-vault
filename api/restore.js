import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import {
  TARGET_RESTORE_MEMO_ID,
  TARGET_TEST_ACCOUNT,
  restoreSingleVirtualMemo,
} from '../src/recovery.mjs';
import { createLoginVerifier } from '../src/verify-login.mjs';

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

async function parseBody(req) {
  if (req.body && typeof req.body === 'object') return req.body;
  if (typeof req.body === 'string' && req.body.trim()) return JSON.parse(req.body);
  const chunks = [];
  for await (const chunk of req) chunks.push(chunk);
  const raw = Buffer.concat(chunks).toString('utf8').trim();
  return raw ? JSON.parse(raw) : {};
}

export function createRestoreHandler({
  rootDir = resolve(import.meta.dirname, '..'),
  verifyAuth = null,
  storePath,
  auditPath,
  persist = true,
} = {}) {
  return async function handler(req, res) {
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Resource-Zone', 'recovery');
    res.setHeader('X-Resource-Id', `memo:${TARGET_RESTORE_MEMO_ID}`);

    if (req.method !== 'POST') {
      res.setHeader('Allow', 'POST');
      return res.status(405).json({ error: 'Method Not Allowed', reason: 'method_not_allowed' });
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

    let verifiedUser = null;
    try {
      const verifier = verifyAuth || getVerifier();
      verifiedUser = await verifier(req.headers?.authorization || '');
    } catch {
      return res.status(500).json({ error: '인증 검증기 초기화에 실패했습니다.', reason: 'verifier_error' });
    }

    const verifiedUserId = typeof verifiedUser?.userId === 'string' ? verifiedUser.userId.trim() : '';
    if (!verifiedUser || !verifiedUserId) {
      return res.status(401).json({ error: '인증된 사용자만 복원을 실행할 수 있습니다.', reason: 'unauthenticated' });
    }

    const memoId = typeof payload?.memoId === 'string' ? payload.memoId.trim().toLowerCase() : '';
    if (!memoId) {
      return res.status(400).json({ error: '복원할 memoId가 필요합니다.', reason: 'memo_id_required' });
    }
    if (memoId !== TARGET_RESTORE_MEMO_ID) {
      return res.status(403).json({ error: '지정된 시험 계정 B의 복원 대상 메모만 복원할 수 있습니다.', reason: 'restore_target_forbidden' });
    }

    const actorSubjectId = verifiedUser.testAccount === TARGET_TEST_ACCOUNT || verifiedUserId === TARGET_TEST_ACCOUNT
      ? TARGET_TEST_ACCOUNT
      : '';
    if (actorSubjectId !== TARGET_TEST_ACCOUNT) {
      return res.status(403).json({ error: '시험 계정 B 소유자만 해당 가상 메모를 복원할 수 있습니다.', reason: 'owner_mismatch' });
    }

    try {
      const result = restoreSingleVirtualMemo(rootDir, {
        memoId,
        actorSubjectId,
        ...(storePath ? { storePath } : {}),
        ...(auditPath ? { auditPath } : {}),
        persist,
      });
      return res.status(200).json(result);
    } catch (error) {
      return res.status(409).json({
        error: '사본 또는 해시 검증에 실패해 복원을 중단했습니다.',
        reason: error.message || 'restore_verification_failed',
      });
    }
  };
}

export default createRestoreHandler();
