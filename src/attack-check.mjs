import { createHash, randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { createDeviceHandler } from '../api/device.js';
import { createWarRoomHandler } from '../api/war-room.js';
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

const rootDir = resolve(import.meta.dirname, '..');

// The student changes this check as each stage adds an attack to the same app.
// Never return tokens, private keys, real names, or note bodies.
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

  const homeRes = await fetch(app, {
    redirect: 'error',
    signal: AbortSignal.timeout(10000),
  });
  const homeHtml = homeRes.ok ? await homeRes.text() : '';
  const noPublishableKey = homeRes.ok && !/sb_publishable_/u.test(homeHtml);

  const staticRes = await fetch(new URL('/data.json', app), {
    redirect: 'error',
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

  const unauthGet = await fetch(new URL('/api/memos', app), {
    redirect: 'error',
    signal: AbortSignal.timeout(10000),
  });

  const forgedGet = await fetch(new URL('/api/memos', app), {
    headers: { Authorization: 'Bearer invalid.forged.token' },
    redirect: 'error',
    signal: AbortSignal.timeout(10000),
  });

  const unauthPost = await fetch(new URL('/api/memos', app), {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ title: 'probe', body: 'probe' }),
    redirect: 'error',
    signal: AbortSignal.timeout(10000),
  });

  const directOriginalRes = await fetch(original, {
    redirect: 'error',
    signal: AbortSignal.timeout(10000),
  });
  const directBlocked = directOriginalRes.status === 401 || directOriginalRes.status === 403;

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

  const memoRead = await decide(baseReq({}));
  const memoList = await decide(baseReq({ path: '/notes', route: 'GET /notes' }));
  const noticeWrite = await decide(baseReq({ service: 'notices', method: 'POST', path: '/notices', route: 'POST /notices' }));
  const instructorRead = await decide(baseReq({ service: 'instructor', method: 'GET', path: '/instructor/guide', route: 'GET /instructor/:id' }));
  const zoneChecksPassed = memoRead.decision === 'allow'
    && memoList.decision === 'deny'
    && noticeWrite.decision === 'deny'
    && instructorRead.decision === 'deny';

  const baseAt = Date.UTC(2026, 9, 1, 0, 0, 0);
  const makeReads = (count, sub) => Array.from({ length: count }, (_, i) => ({
    at: new Date(baseAt + i * 2000).toISOString(),
    method: 'GET',
    identity: { sub },
  }));
  const normalDetect = detect(makeReads(120, 'learner_check'));
  const burstDetect = detect(makeReads(121, 'learner_check'));
  const detectChecksPassed = normalDetect.action === 'observe'
    && burstDetect.action === 'propose_revocation'
    && burstDetect.reasonCode === 'burst_read'
    && burstDetect.subject === 'learner_check';

  const { snapshot } = loadVerifiedSafePolicy(rootDir);
  const tampered = JSON.parse(readFileSync(`${rootDir}/recovery/simulated-compromised-policy.json`, 'utf8'));
  const diff = previewPolicyDiff(rootDir, tampered);
  const restoredPolicyRes = restoreTestPolicyCopy(rootDir, { persist: false });
  const denyCross = evaluateTestAccess(restoredPolicyRes.restoredPolicy, {
    subjectId: TARGET_TEST_ACCOUNT,
    memoOwner: 'account_a',
    route: 'GET /api/memos/:id',
  });
  const allowOwn = evaluateTestAccess(restoredPolicyRes.restoredPolicy, {
    subjectId: 'account_a',
    memoOwner: 'account_a',
    route: 'GET /api/memos/:id',
  });
  const memoRestoreRes = restoreSingleVirtualMemo(rootDir, {
    memoId: TARGET_RESTORE_MEMO_ID,
    actorSubjectId: TARGET_TEST_ACCOUNT,
    persist: false,
  });
  const recoveryChecksPassed = snapshot.policyVersion === 'safe-policy-v1-step9'
    && diff.changeCount === 1
    && denyCross.decision === 'deny'
    && allowOwn.decision === 'allow'
    && memoRestoreRes.restored === true
    && memoRestoreRes.id === TARGET_RESTORE_MEMO_ID
    && memoRestoreRes.owner === TARGET_TEST_ACCOUNT;

  const localManifest = JSON.parse(readFileSync(`${rootDir}/public/manifest.webmanifest`, 'utf8'));
  const localIndexHtml = readFileSync(`${rootDir}/public/index.html`, 'utf8');
  const manifestValid = typeof localManifest.name === 'string'
    && localManifest.name.length > 0
    && localManifest.start_url === '/'
    && localIndexHtml.includes('href="/manifest.webmanifest"')
    && localIndexHtml.includes('오프라인 안내')
    && !/localStorage\.setItem|sessionStorage\.setItem|document\.cookie\s*=/u.test(localIndexHtml);

  const testRegistryPath = resolve('/tmp', `aleph-check-device-${randomUUID()}.json`);
  const deviceHandler = createDeviceHandler({
    registryPath: testRegistryPath,
    verifyAuth: async (auth) => (auth === 'Bearer valid-student-token'
      ? { kind: 'student', userId: '11111111-1111-4111-8111-111111111111' }
      : null),
  });
  const invokeDevice = async (method, auth, body) => {
    let statusCode = 0;
    let jsonBody = null;
    const res = {
      setHeader() {},
      status(code) { statusCode = code; return this; },
      json(obj) { jsonBody = obj; return this; },
    };
    await deviceHandler({
      method,
      headers: {
        ...(auth ? { authorization: auth } : {}),
        'x-device-id': '0123456789abcdef',
      },
      body,
    }, res);
    return { statusCode, jsonBody };
  };
  const unauthDevice = await invokeDevice('GET', '', null);
  const beforeApprove = await invokeDevice('GET', 'Bearer valid-student-token', null);
  const spoofAttempt = await invokeDevice('POST', 'Bearer valid-student-token', {
    action: 'approve',
    deviceRegistered: true,
  });
  const afterApprove = await invokeDevice('POST', 'Bearer valid-student-token', {
    action: 'approve',
    deviceId: '0123456789abcdef',
  });
  const deviceFlowPassed = manifestValid
    && unauthDevice.statusCode === 401
    && beforeApprove.statusCode === 200
    && beforeApprove.jsonBody?.approved === false
    && beforeApprove.jsonBody?.decider?.decision === 'deny'
    && beforeApprove.jsonBody?.decider?.reasonCode === 'device_not_registered'
    && spoofAttempt.statusCode === 403
    && afterApprove.statusCode === 200
    && afterApprove.jsonBody?.approved === true
    && afterApprove.jsonBody?.deviceRegistered === true
    && afterApprove.jsonBody?.decider?.decision === 'allow';

  const warRoomHandler = createWarRoomHandler({ rootDir });
  let wrStatus = 0;
  let wrJson = null;
  await warRoomHandler(
    { method: 'GET', headers: {} },
    {
      setHeader() {},
      status(code) { wrStatus = code; return this; },
      json(obj) { wrJson = obj; return this; },
    }
  );
  const wrSerialized = JSON.stringify(wrJson || {});
  const unexec41 = Array.isArray(wrJson?.verificationTable)
    ? wrJson.verificationTable.find((r) => r.requestId === 'not-executed-41-attacks')
    : null;
  const warRoomPassed = wrStatus === 200
    && wrJson?.reconciliation?.matched === true
    && wrJson?.reconciliation?.allowedProbeCount >= 1
    && wrJson?.reconciliation?.deniedProbeCount >= 1
    && wrJson?.summaries?.recovery?.virtualMemoBodyShown === false
    && !wrSerialized.includes('SAMPLE_NOTE_')
    && unexec41?.passed === null
    && String(unexec41?.actual || '').includes('미실행');

  return [
    {
      attackId: 'no_publishable_key_in_frontend',
      expected: '첫 화면 HTML에 Supabase 공개 키(sb_publishable_)가 포함되지 않음',
      observed: noPublishableKey
        ? '첫 화면 HTML에 Supabase 공개 키가 없음 확인'
        : '첫 화면 HTML에서 공개 키 노출 확인 필요',
    },
    {
      attackId: 'static_data_json_blocked',
      expected: '정적 /data.json 요청에서 메모가 노출되지 않음',
      observed: staticBlocked
        ? `정적 /data.json 요청에서 메모가 노출되지 않음 (HTTP ${staticRes.status})`
        : `정적 /data.json 요청에서 메모가 노출됨 (HTTP ${staticRes.status})`,
    },
    {
      attackId: 'unauthenticated_memos_get_rejected',
      expected: '무로그인 GET /api/memos 요청이 HTTP 401로 거부됨',
      observed: unauthGet.status === 401
        ? '무로그인 GET /api/memos 요청이 HTTP 401로 거부됨'
        : `무로그인 GET /api/memos 응답 확인 필요 (HTTP ${unauthGet.status})`,
    },
    {
      attackId: 'forged_token_memos_get_rejected',
      expected: '위조된 토큰 GET /api/memos 요청이 HTTP 401로 거부됨',
      observed: forgedGet.status === 401
        ? '위조된 토큰 GET /api/memos 요청이 HTTP 401로 거부됨'
        : `위조된 토큰 GET /api/memos 응답 확인 필요 (HTTP ${forgedGet.status})`,
    },
    {
      attackId: 'unauthenticated_memos_post_rejected',
      expected: '무로그인 POST /api/memos 요청이 HTTP 401로 거부됨',
      observed: unauthPost.status === 401
        ? '무로그인 POST /api/memos 요청이 HTTP 401로 거부됨'
        : `무로그인 POST /api/memos 응답 확인 필요 (HTTP ${unauthPost.status})`,
    },
    {
      attackId: 'direct_original_api_rejected',
      expected: '원본 자료 API(originalApiUrl) 직접 요청이 HTTP 401 또는 403으로 거부됨',
      observed: directBlocked
        ? `원본 자료 API 직접 요청이 거부됨 (HTTP ${directOriginalRes.status})`
        : `원본 자료 API 직접 요청 응답 확인 필요 (HTTP ${directOriginalRes.status})`,
    },
    {
      attackId: 'resource_zone_policy_verified',
      expected: '판정기가 단일 메모 읽기는 허용하고 메모 목록·공지 쓰기·강사 자료 접근은 거부함',
      observed: zoneChecksPassed
        ? '단일 메모 읽기 allow, 메모 전체 목록·공지 쓰기·강사 자료 deny 확인'
        : '판정기 구역 분리 규칙 응답 확인 필요',
    },
    {
      attackId: 'detection_burst_read_verified',
      expected: '탐지기가 10분 안 120건 이하는 observe, 121건 이상 GET은 propose_revocation(burst_read)을 반환함',
      observed: detectChecksPassed
        ? '가상 사건 기준 120건 observe, 121건 propose_revocation(burst_read) 반환 확인'
        : '탐지기 burst_read 응답 확인 필요',
    },
    {
      attackId: 'recovery_policy_and_memo_verified',
      expected: '안전 정책 사본 해시 검증·차이 비교·복원과 시험 계정 B 가상 메모 단건 복원이 통과함',
      observed: recoveryChecksPassed
        ? '안전 정책 사본 복원 후 B->A 거부·A->A 허용 유지 및 시험 계정 B 가상 메모 단건 ID·소유자·해시 복원 확인'
        : '복원 사본 또는 해시 검증 확인 필요',
    },
    {
      attackId: 'pwa_manifest_and_device_approval_verified',
      expected: '설치형 웹앱 manifest·오프라인 안내·비저장소 정책과 서버·판정기 기반 기기 승인 전 거부·승인 후 허용이 동작함',
      observed: deviceFlowPassed
        ? 'manifest·오프라인 안내·비저장소 확인 및 승인 전 deny(device_not_registered), 승인 후 allow 확인'
        : '설치형 웹앱 manifest 또는 서버·판정기 기기 승인 흐름 확인 필요',
    },
    {
      attackId: 'recapture_war_room_verified',
      expected: '탈환 작전실이 가린 서버 기록과 일치하는 판정·탐지·회수·복구 요약 및 1~11단계 실측표를 생성하고 41종 시험을 미실행으로 구분함',
      observed: warRoomPassed
        ? '가린 서버 기록 일치·메모 본문 비표시·1~11단계 정상/금지 실측표 및 41종 시험 미실행 구분 확인'
        : '탈환 작전실 요약 또는 가린 서버 기록 일치 검증 확인 필요',
    },
  ];
}
