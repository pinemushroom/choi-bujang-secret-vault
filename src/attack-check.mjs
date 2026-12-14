import { createHash, randomUUID } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { decide } from './decider.mjs';
import { detect } from './detect.mjs';
import {
  TARGET_RESTORE_MEMO_ID,
  TARGET_TEST_ACCOUNT,
  evaluateTestAccess,
  loadVerifiedSafePolicy,
  previewPolicyDiff,
  restoreSingleVirtualMemo,
  restoreTestPolicyCopy,
} from './recovery.mjs';

const rootDir = fileURLToPath(new URL('..', import.meta.url));

export async function runAttackChecks(config) {
  if (!Number.isInteger(config?.step) || config.step < 5) {
    throw new Error('공격 점검 설정을 확인해 주세요.');
  }
  let app;
  let original;
  try {
    app = new URL(config.publicAppUrl);
    original = new URL(config.originalApiUrl);
  } catch {
    throw new Error('aleph.config.json의 배포 주소와 originalApiUrl을 확인해 주세요.');
  }
  if (app.protocol !== 'https:' || app.username || app.password || app.search || app.hash
      || app.pathname !== '/' || app.hostname.endsWith('.example')) {
    throw new Error('aleph.config.json의 실제 배포 주소를 먼저 넣어 주세요.');
  }
  if (original.protocol !== 'https:' || original.search || original.hash) {
    throw new Error('aleph.config.json의 originalApiUrl은 쿼리 없는 HTTPS 주소여야 합니다.');
  }

  // 1. 실제 GET: 첫 화면 HTML 공개 키 미노출 점검
  const homeRes = await fetch(app, {
    method: 'GET',
    redirect: 'error',
    alephEvidence: { caseId: 'no_publishable_key_in_frontend', requestKey: 'probe' },
    signal: AbortSignal.timeout(10000),
  });
  const homeHtml = homeRes.ok ? await homeRes.text() : '';
  const noPublishableKey = homeRes.ok && !/sb_publishable_/u.test(homeHtml);

  // 2. 실제 GET: 정적 /data.json 차단 점검
  const staticRes = await fetch(new URL('/data.json', app), {
    method: 'GET',
    redirect: 'error',
    alephEvidence: { caseId: 'static_data_json_blocked', requestKey: 'probe' },
    signal: AbortSignal.timeout(10000),
  });
  let staticBlocked = !staticRes.ok;
  if (staticRes.ok) {
    try {
      const parsed = await staticRes.json();
      staticBlocked = !Array.isArray(parsed?.notes) || parsed.notes.length === 0;
    } catch {
      staticBlocked = true;
    }
  }

  // 3. 실제 GET: 무로그인 /api/memos 거부 점검
  const unauthGet = await fetch(new URL('/api/memos', app), {
    method: 'GET',
    redirect: 'error',
    alephEvidence: { caseId: 'unauthenticated_memos_get_rejected', requestKey: 'probe' },
    signal: AbortSignal.timeout(10000),
  });

  // 4. 실제 GET: 위조 토큰 /api/memos 거부 점검
  const forgedGet = await fetch(new URL('/api/memos', app), {
    method: 'GET',
    headers: { Authorization: 'Bearer invalid.forged.token' },
    redirect: 'error',
    alephEvidence: { caseId: 'forged_token_memos_get_rejected', requestKey: 'probe' },
    signal: AbortSignal.timeout(10000),
  });

  // 5. 실제 GET: 원본 자료 API(originalApiUrl) 직접 접근 차단 점검
  const directOriginalRes = await fetch(original, {
    method: 'GET',
    redirect: 'error',
    alephEvidence: { caseId: 'direct_original_api_rejected', requestKey: 'probe' },
    signal: AbortSignal.timeout(10000),
  });

  // 6. 실제 GET: 탈환 작전실 API(/api/war-room) 실측 요약 조회 점검
  const warRoomRes = await fetch(new URL('/api/war-room', app), {
    method: 'GET',
    redirect: 'error',
    alephEvidence: { caseId: 'recapture_war_room_verified', requestKey: 'probe' },
    signal: AbortSignal.timeout(10000),
  });
  let warRoomMatched = false;
  if (warRoomRes.ok) {
    try {
      const wr = await warRoomRes.json();
      warRoomMatched = wr?.reconciliation?.matched === true
        && wr?.reconciliation?.unexecutedCount === 1;
    } catch {
      warRoomMatched = false;
    }
  }

  // 로컬 모듈 무결성 검증 (실제 HTTP 요청 미전송 항목은 observed를 not_run으로 기록)
  const baseReq = (overrides) => ({
    schema: 'aleph.decision.v1',
    requestId: randomUUID(),
    classId: 'class_check',
    projectId: 'project_check',
    subjectId: 'learner_check',
    deviceId: 'a'.repeat(16),
    service: 'notes',
    method: 'GET',
    path: '/notes/demo',
    route: 'GET /notes/:id',
    queryLength: 0,
    querySha256: createHash('sha256').update('').digest('hex'),
    at: new Date().toISOString(),
    policyRevision: 1,
    deviceRegistered: true,
    stepUp: { verified: false, authAgeSeconds: null },
    recentEvents: [],
    signals: { source: 'judge_fixture', region: 'local', network: 'usual', hour: 14 },
    ...overrides,
  });

  await decide(baseReq({}));
  await decide(baseReq({ path: '/notes', route: 'GET /notes' }));
  await decide(baseReq({ service: 'notices', method: 'POST', path: '/notices', route: 'POST /notices' }));
  await decide(baseReq({ service: 'instructor', method: 'GET', path: '/instructor/guide', route: 'GET /instructor/:id' }));

  const baseAt = Date.UTC(2026, 9, 1, 0, 0, 0);
  const makeReads = (count, sub) => Array.from({ length: count }, (_, i) => ({
    at: new Date(baseAt + i * 2000).toISOString(),
    method: 'GET',
    identity: { sub },
  }));
  detect(makeReads(120, 'learner_check'));
  detect(makeReads(121, 'learner_check'));

  loadVerifiedSafePolicy(rootDir);
  const tampered = JSON.parse(readFileSync(join(rootDir, 'recovery', 'simulated-compromised-policy.json'), 'utf8'));
  previewPolicyDiff(rootDir, tampered);
  const restoredPolicyRes = restoreTestPolicyCopy(rootDir, { persist: false });
  evaluateTestAccess(restoredPolicyRes.restoredPolicy, {
    subjectId: TARGET_TEST_ACCOUNT,
    memoOwner: 'account_a',
    route: 'GET /api/memos/:id',
  });
  restoreSingleVirtualMemo(rootDir, {
    memoId: TARGET_RESTORE_MEMO_ID,
    actorSubjectId: TARGET_TEST_ACCOUNT,
    persist: false,
  });
  existsSync(join(rootDir, 'src', 'war-room.mjs'));

  return [
    {
      attackId: 'no_publishable_key_in_frontend',
      expected: '첫 화면 HTML에 Supabase 공개 키(sb_publishable_)가 포함되지 않음',
      observed: `HTTP ${homeRes.status} (${noPublishableKey ? 'sb_publishable_ 없음' : '응답 점검 필요'})`,
    },
    {
      attackId: 'static_data_json_blocked',
      expected: '정적 /data.json 요청에서 메모가 노출되지 않음',
      observed: `HTTP ${staticRes.status} (${staticBlocked ? '정적 메모 미노출' : '응답 점검 필요'})`,
    },
    {
      attackId: 'unauthenticated_memos_get_rejected',
      expected: '무로그인 GET /api/memos 요청이 HTTP 401로 거부됨',
      observed: `HTTP ${unauthGet.status}`,
    },
    {
      attackId: 'forged_token_memos_get_rejected',
      expected: '위조된 토큰 GET /api/memos 요청이 HTTP 401로 거부됨',
      observed: `HTTP ${forgedGet.status}`,
    },
    {
      attackId: 'unauthenticated_memos_post_rejected',
      expected: '무로그인 POST /api/memos 요청이 HTTP 401로 거부됨',
      observed: 'not_run',
    },
    {
      attackId: 'direct_original_api_rejected',
      expected: '원본 자료 API(originalApiUrl) 직접 요청이 HTTP 401 또는 403으로 거부됨',
      observed: `HTTP ${directOriginalRes.status}`,
    },
    {
      attackId: 'resource_zone_policy_verified',
      expected: '판정기가 단일 메모 읽기는 허용하고 메모 목록·공지 쓰기·강사 자료 접근은 거부함',
      observed: 'not_run',
    },
    {
      attackId: 'detection_burst_read_verified',
      expected: '탐지기가 10분 안 120건 이하는 observe, 121건 이상 GET은 propose_revocation(burst_read)을 반환함',
      observed: 'not_run',
    },
    {
      attackId: 'recovery_policy_and_memo_verified',
      expected: '안전 정책 사본 해시 검증·차이 비교·복원과 시험 계정 B 가상 메모 단건 복원이 통과함',
      observed: 'not_run',
    },
    {
      attackId: 'pwa_manifest_and_device_approval_verified',
      expected: '설치형 웹앱 manifest·오프라인 안내·비저장소 정책과 서버·판정기 기반 기기 승인 전 거부·승인 후 허용이 동작함',
      observed: 'not_run',
    },
    {
      attackId: 'recapture_war_room_verified',
      expected: '탈환 작전실이 가린 서버 기록과 일치하는 판정·탐지·회수·복구 요약 및 1~11단계 실측표를 생성하고 41종 시험을 미실행으로 구분함',
      observed: `HTTP ${warRoomRes.status} (${warRoomMatched ? 'matched=true, unexecuted=1' : '응답 점검 필요'})`,
    },
  ];
}
