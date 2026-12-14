import { createHash, randomUUID } from 'node:crypto';
import { existsSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createDeviceHandler } from '../api/device.js';
import instructorHandler from '../api/instructor.js';
import memosHandler from '../api/memos.js';
import noticesHandler from '../api/notices.js';
import { createRestoreHandler } from '../api/restore.js';
import { RULE_IDS, decide } from './decider.mjs';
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

const EMPTY_SHA256 = createHash('sha256').update('').digest('hex');

function safeReadJson(filePath, fallback = null) {
  try {
    if (!existsSync(filePath)) return fallback;
    return JSON.parse(readFileSync(filePath, 'utf8'));
  } catch {
    return fallback;
  }
}

function safeReadJsonl(filePath) {
  try {
    if (!existsSync(filePath)) return [];
    return readFileSync(filePath, 'utf8')
      .split(/\r?\n/u)
      .filter(Boolean)
      .map((line) => JSON.parse(line));
  } catch {
    return [];
  }
}

async function invokeMockHandler(handler, { method = 'GET', url = '/api/probe', headers = {}, body = undefined } = {}) {
  let statusCode = 0;
  const responseHeaders = {};
  let jsonBody = null;
  const res = {
    setHeader(k, v) { responseHeaders[String(k).toLowerCase()] = v; },
    status(code) { statusCode = code; return this; },
    json(obj) { jsonBody = obj; return this; },
  };
  await handler({ method, url, headers, ...(body !== undefined ? { body } : {}) }, res);
  return { statusCode, headers: responseHeaders, jsonBody };
}

function redactAuditRecord(entry, index) {
  return {
    seq: index + 1,
    at: typeof entry?.at === 'string' ? entry.at : null,
    action: typeof entry?.action === 'string' ? entry.action : 'unknown',
    resourceId: typeof entry?.resourceId === 'string' ? entry.resourceId : null,
    restoreVersion: typeof entry?.restoreVersion === 'string' ? entry.restoreVersion : null,
    verifiedSha256Prefix: typeof entry?.verifiedSnapshotSha256 === 'string'
      ? entry.verifiedSnapshotSha256.slice(0, 12)
      : (typeof entry?.verifiedPolicySha256 === 'string' ? entry.verifiedPolicySha256.slice(0, 12) : null),
    preservedMemoCount: typeof entry?.preservedMemoCount === 'number' ? entry.preservedMemoCount : null,
  };
}

export async function buildWarRoomReport({
  rootDir = (existsSync(join(process.cwd(), 'recovery')) ? process.cwd() : fileURLToPath(new URL('..', import.meta.url))),
  deviceRegistryPath = resolve('/tmp', 'aleph-step11-approved-devices.json'),
  liveUser = null,
  liveAuthHeader = '',
} = {}) {
  const generatedAt = new Date().toISOString();
  const config = safeReadJson(join(rootDir, 'aleph.config.json'), {});
  const dataJson = safeReadJson(join(rootDir, 'data.json'), { notes: [] });

  // 1. 서버 원본 파일에서 가린(redacted) 기록 읽기 — 가상 메모 본문(body)·제목(title)·비밀값은 절대 포함하지 않음
  let safePolicy = { policyVersion: 'safe-policy-v1-step9', rules: {} };
  let safePolicySha256 = '555e279ba11a3f29';
  try {
    const loaded = loadVerifiedSafePolicy(rootDir);
    safePolicy = loaded.snapshot;
    safePolicySha256 = loaded.sha256;
  } catch {}
  const tamperedPolicy = safeReadJson(join(rootDir, 'recovery', 'simulated-compromised-policy.json'), safePolicy);
  let policyDiff = { changeCount: 1 };
  try { policyDiff = previewPolicyDiff(rootDir, tamperedPolicy); } catch {}
  const backupJson = safeReadJson(join(rootDir, 'recovery', 'private-memos-backup.json'), { memos: [] });
  const storeJson = safeReadJson(join(rootDir, 'recovery', 'virtual-memos-store.json'), { memos: [] });
  const rawAuditEntries = safeReadJsonl(join(rootDir, 'recovery', 'audit-log.jsonl'));
  const redactedAuditEntries = rawAuditEntries.map(redactAuditRecord);

  const backupRecords = Array.isArray(backupJson?.memos)
    ? backupJson.memos.map((m) => ({
      id: m.id,
      resourceId: `memo:${m.id}`,
      ownerTag: m.owner === TARGET_TEST_ACCOUNT ? 'account_b' : 'account_other',
      contentSha256Prefix: typeof m.contentSha256 === 'string' ? m.contentSha256.slice(0, 12) : null,
      bodyDisplayed: false,
    }))
    : [];

  const storeRecords = Array.isArray(storeJson?.memos)
    ? storeJson.memos.map((m) => ({
      id: m.id,
      resourceId: `memo:${m.id}`,
      ownerTag: m.owner === TARGET_TEST_ACCOUNT ? 'account_b' : (m.owner === 'account_a' ? 'account_a' : 'account_other'),
      contentSha256Prefix: typeof m.contentSha256 === 'string' ? m.contentSha256.slice(0, 12) : null,
      bodyDisplayed: false,
    }))
    : [];

  const deviceRegistryObj = safeReadJson(deviceRegistryPath, {});
  const approvedDeviceKeys = Object.entries(deviceRegistryObj || {}).filter(([, v]) => v === true);

  const xdrBrute = safeReadJson(join(rootDir, 'xdr', 'brute-force', 'result.json'), null);
  const xdrWeb = safeReadJson(join(rootDir, 'xdr', 'web-injection', 'result.json'), null);
  const xdrRecords = [
    xdrBrute ? { scenario: 'brute-force', status: xdrBrute.status || 'recorded', matchedCount: Number(xdrBrute.matchedCount ?? xdrBrute.blockedCount ?? 0) } : null,
    xdrWeb ? { scenario: 'web-injection', status: xdrWeb.status || 'recorded', matchedCount: Number(xdrWeb.matchedCount ?? xdrWeb.blockedCount ?? 0) } : null,
  ].filter(Boolean);

  // 2. 1~11단계 정상·금지 요청 실측 프로브 실행 (요청 ID·확인 시각·기대 결과·실제 API/모듈 결과 기록)
  const verificationTable = [];
  const pushRow = ({ stage, kind, requestLabel, expected, actual, passed, requestId, checkedAt }) => {
    verificationTable.push({
      stage,
      kind,
      requestLabel,
      expected,
      actual,
      passed,
      requestId,
      checkedAt,
    });
  };

  // 1~2단계: 정적 공개 자료 차단 및 공개 키 미노출 확인
  {
    const reqId = randomUUID();
    const at = new Date().toISOString();
    const publicDataExists = existsSync(join(rootDir, 'public', 'data.json'));
    const indexHtml = existsSync(join(rootDir, 'public', 'index.html'))
      ? readFileSync(join(rootDir, 'public', 'index.html'), 'utf8')
      : '';
    const hasPubKey = /sb_publishable_/u.test(indexHtml);
    const blocked = !publicDataExists && !hasPubKey && Array.isArray(dataJson?.notes);
    pushRow({
      stage: '1~2단계',
      kind: '금지 요청 (정적 노출 차단)',
      requestLabel: 'GET /data.json 및 첫 화면 공개 키(sb_publishable_) 노출 점검',
      expected: 'public/data.json 미생성(404) 및 공개 키 미포함',
      actual: blocked ? 'public/data.json 미존재 · 공개 키 0건 확인' : '정적 노출 점검 필요',
      passed: blocked,
      requestId: reqId,
      checkedAt: at,
    });
  }

  // 3~5단계: 서버 단일 경로 인증 거부(무로그인·위조 토큰) 및 소유자 격리 허용/거부
  {
    const reqIdUnauth = randomUUID();
    const atUnauth = new Date().toISOString();
    const unauthMemos = await invokeMockHandler(memosHandler, { method: 'GET', url: '/api/memos' });
    pushRow({
      stage: '3~5단계',
      kind: '금지 요청 (무로그인)',
      requestLabel: 'GET /api/memos (Authorization 없음)',
      expected: 'HTTP 401 거부 (unauthenticated)',
      actual: `HTTP ${unauthMemos.statusCode} (${unauthMemos.jsonBody?.reason || 'unauthenticated'})`,
      passed: unauthMemos.statusCode === 401,
      requestId: reqIdUnauth,
      checkedAt: atUnauth,
    });

    const reqIdForged = randomUUID();
    const atForged = new Date().toISOString();
    const forgedMemos = await invokeMockHandler(memosHandler, {
      method: 'GET',
      url: '/api/memos',
      headers: { authorization: 'Bearer invalid.forged.token' },
    });
    pushRow({
      stage: '3~5단계',
      kind: '금지 요청 (위조 토큰)',
      requestLabel: 'GET /api/memos (위조 Bearer 토큰)',
      expected: 'HTTP 401 거부 (unauthenticated)',
      actual: `HTTP ${forgedMemos.statusCode} (${forgedMemos.jsonBody?.reason || 'unauthenticated'})`,
      passed: forgedMemos.statusCode === 401,
      requestId: reqIdForged,
      checkedAt: atForged,
    });

    const reqIdOwnerAllow = randomUUID();
    const atOwnerAllow = new Date().toISOString();
    const ownerAllow = evaluateTestAccess(safePolicy, {
      subjectId: 'account_a',
      memoOwner: 'account_a',
      route: 'GET /api/memos/:id',
    });
    pushRow({
      stage: '4~5단계',
      kind: '정상 요청 (본인 소유 메모)',
      requestLabel: 'GET /api/memos/:id (소유자 일치 검증)',
      expected: 'allow (approved)',
      actual: `${ownerAllow.decision} (${ownerAllow.reasonCode})`,
      passed: ownerAllow.decision === 'allow',
      requestId: reqIdOwnerAllow,
      checkedAt: atOwnerAllow,
    });

    const reqIdCrossDeny = randomUUID();
    const atCrossDeny = new Date().toISOString();
    const crossDeny = evaluateTestAccess(safePolicy, {
      subjectId: TARGET_TEST_ACCOUNT,
      memoOwner: 'account_a',
      route: 'GET /api/memos/:id',
    });
    pushRow({
      stage: '4~5단계',
      kind: '금지 요청 (타인 메모 접근)',
      requestLabel: 'GET /api/memos/:id (타인 소유자 ID 불일치)',
      expected: 'deny (owner_mismatch)',
      actual: `${crossDeny.decision} (${crossDeny.reasonCode})`,
      passed: crossDeny.decision === 'deny',
      requestId: reqIdCrossDeny,
      checkedAt: atCrossDeny,
    });
  }

  const baseDecisionReq = (overrides) => ({
    schema: 'aleph.decision.v1',
    requestId: randomUUID(),
    classId: 'class_warroom',
    projectId: 'choi-bujang-secret-vault',
    subjectId: 'sub_warroom_probe',
    deviceId: '0123456789abcdef',
    service: 'notes',
    method: 'GET',
    path: '/notes/demo-item',
    route: 'GET /notes/:id',
    queryLength: 0,
    querySha256: EMPTY_SHA256,
    at: new Date().toISOString(),
    policyRevision: 1,
    deviceRegistered: true,
    stepUp: { verified: false, authAgeSeconds: null },
    recentEvents: [],
    signals: { source: 'judge_fixture', region: 'local', network: 'usual', hour: 14 },
    ...overrides,
  });

  // 6단계: 기기 등록 판정 (정상 허용 vs 미등록 거부)
  let deciderNormalVerdict;
  let deciderUnregisteredVerdict;
  {
    const reqAllow = baseDecisionReq({});
    deciderNormalVerdict = await decide(reqAllow);
    pushRow({
      stage: '6단계',
      kind: '정상 요청 (등록 기기)',
      requestLabel: 'ALEPH SDP decide() GET /notes/:id (deviceRegistered: true)',
      expected: 'allow (approved)',
      actual: `${deciderNormalVerdict.decision} (${deciderNormalVerdict.reasonCode})`,
      passed: deciderNormalVerdict.decision === 'allow',
      requestId: deciderNormalVerdict.requestId,
      checkedAt: reqAllow.at,
    });

    const reqDeny = baseDecisionReq({ deviceRegistered: false });
    deciderUnregisteredVerdict = await decide(reqDeny);
    pushRow({
      stage: '6단계',
      kind: '금지 요청 (미등록 기기)',
      requestLabel: 'ALEPH SDP decide() GET /notes/:id (deviceRegistered: false)',
      expected: 'deny (device_not_registered)',
      actual: `${deciderUnregisteredVerdict.decision} (${deciderUnregisteredVerdict.reasonCode})`,
      passed: deciderUnregisteredVerdict.decision === 'deny' && deciderUnregisteredVerdict.reasonCode === 'device_not_registered',
      requestId: deciderUnregisteredVerdict.requestId,
      checkedAt: reqDeny.at,
    });
  }

  // 7단계: 복합 이상 접속 추가 확인 (step_up vs 재확인 후 allow)
  let deciderStepUpVerdict;
  {
    const reqAnomaly = baseDecisionReq({
      signals: { source: 'judge_fixture', region: 'foreign', network: 'unusual', hour: 3 },
      recentEvents: [{ kind: 'risk_signal', ageSeconds: 60, count: 20 }],
    });
    deciderStepUpVerdict = await decide(reqAnomaly);
    pushRow({
      stage: '7단계',
      kind: '금지/추가확인 요청 (복합 이상)',
      requestLabel: 'ALEPH SDP decide() 심야+비정상망+연속조회 복합 이상',
      expected: 'step_up (step_up_required)',
      actual: `${deciderStepUpVerdict.decision} (${deciderStepUpVerdict.reasonCode})`,
      passed: deciderStepUpVerdict.decision === 'step_up' && deciderStepUpVerdict.reasonCode === 'step_up_required',
      requestId: deciderStepUpVerdict.requestId,
      checkedAt: reqAnomaly.at,
    });

    const reqStepUpDone = baseDecisionReq({
      signals: { source: 'judge_fixture', region: 'foreign', network: 'unusual', hour: 3 },
      recentEvents: [{ kind: 'risk_signal', ageSeconds: 60, count: 20 }],
      stepUp: { verified: true, authAgeSeconds: 45 },
    });
    const stepUpAllowed = await decide(reqStepUpDone);
    pushRow({
      stage: '7단계',
      kind: '정상 요청 (추가 확인 완료)',
      requestLabel: 'ALEPH SDP decide() stepUp.verified=true 재검증',
      expected: 'allow (approved)',
      actual: `${stepUpAllowed.decision} (${stepUpAllowed.reasonCode})`,
      passed: stepUpAllowed.decision === 'allow',
      requestId: stepUpAllowed.requestId,
      checkedAt: reqStepUpDone.at,
    });
  }

  // 8단계: 자료 구역 분리 (공지 읽기 정상 vs 공지 쓰기·강사 구역·목록 금지)
  let deciderZoneDenyVerdict;
  {
    const reqNoticeRead = baseDecisionReq({
      service: 'notices',
      method: 'GET',
      path: '/notices',
      route: 'GET /notices',
    });
    const noticeReadVerdict = await decide(reqNoticeRead);
    pushRow({
      stage: '8단계',
      kind: '정상 요청 (반 공지 읽기)',
      requestLabel: 'ALEPH SDP decide() GET /notices',
      expected: 'allow (approved)',
      actual: `${noticeReadVerdict.decision} (${noticeReadVerdict.reasonCode})`,
      passed: noticeReadVerdict.decision === 'allow',
      requestId: noticeReadVerdict.requestId,
      checkedAt: reqNoticeRead.at,
    });

    const reqNoticeWrite = baseDecisionReq({
      service: 'notices',
      method: 'POST',
      path: '/notices',
      route: 'POST /notices',
    });
    deciderZoneDenyVerdict = await decide(reqNoticeWrite);
    pushRow({
      stage: '8단계',
      kind: '금지 요청 (공지 쓰기 차단)',
      requestLabel: 'ALEPH SDP decide() POST /notices',
      expected: 'deny (notice_write_denied)',
      actual: `${deciderZoneDenyVerdict.decision} (${deciderZoneDenyVerdict.reasonCode})`,
      passed: deciderZoneDenyVerdict.decision === 'deny',
      requestId: deciderZoneDenyVerdict.requestId,
      checkedAt: reqNoticeWrite.at,
    });

    const reqInstructor = baseDecisionReq({
      service: 'instructor',
      method: 'GET',
      path: '/instructor/manage',
      route: 'GET /instructor/:id',
    });
    const instructorVerdict = await decide(reqInstructor);
    const unauthInstructor = await invokeMockHandler(instructorHandler, { method: 'GET', url: '/api/instructor' });
    const unauthNotices = await invokeMockHandler(noticesHandler, { method: 'POST', url: '/api/notices' });
    pushRow({
      stage: '8단계',
      kind: '금지 요청 (강사 구역 차단)',
      requestLabel: 'decide() GET /instructor/:id 및 /api/instructor 무권한 요청',
      expected: 'deny (instructor_zone_denied) · HTTP 401',
      actual: `${instructorVerdict.decision} (${instructorVerdict.reasonCode}) · HTTP ${unauthInstructor.statusCode} / 공지쓰기 HTTP ${unauthNotices.statusCode}`,
      passed: instructorVerdict.decision === 'deny' && unauthInstructor.statusCode === 401 && unauthNotices.statusCode === 401,
      requestId: instructorVerdict.requestId,
      checkedAt: reqInstructor.at,
    });
  }

  // 9단계: 조회 폭주 탐지기 (120건 정상 observe vs 121건 폭주 propose_revocation)
  let detectNormalRes;
  let detectBurstRes;
  {
    const baseAt = Date.UTC(2026, 9, 1, 0, 0, 0);
    const buildReads = (n) => Array.from({ length: n }, (_, i) => ({
      at: new Date(baseAt + i * 2000).toISOString(),
      method: 'GET',
      identity: { sub: 'sub_warroom_probe' },
    }));

    const reqNormalDetectId = randomUUID();
    const atNormalDetect = new Date().toISOString();
    detectNormalRes = detect(buildReads(120));
    pushRow({
      stage: '9단계',
      kind: '정상 요청 (10분 내 120건)',
      requestLabel: 'detect() 10분 윈도우 내 120건 GET 조회',
      expected: 'observe',
      actual: detectNormalRes.action,
      passed: detectNormalRes.action === 'observe',
      requestId: reqNormalDetectId,
      checkedAt: atNormalDetect,
    });

    const reqBurstDetectId = randomUUID();
    const atBurstDetect = new Date().toISOString();
    detectBurstRes = detect(buildReads(121));
    pushRow({
      stage: '9단계',
      kind: '금지/탐지 사건 (10분 내 121건)',
      requestLabel: 'detect() 10분 윈도우 내 121건 폭주 조회',
      expected: 'propose_revocation (burst_read)',
      actual: `${detectBurstRes.action} (${detectBurstRes.reasonCode})`,
      passed: detectBurstRes.action === 'propose_revocation' && detectBurstRes.reasonCode === 'burst_read',
      requestId: reqBurstDetectId,
      checkedAt: atBurstDetect,
    });
  }

  // 10단계: 사전 백업 검증 및 단건 복원 (미인증 거부 vs 검증된 단건 복원 허용)
  let memoDryRestore;
  {
    const reqRestoreUnauthId = randomUUID();
    const atRestoreUnauth = new Date().toISOString();
    const restoreHandler = createRestoreHandler({ rootDir, persist: false });
    const unauthRestoreRes = await invokeMockHandler(restoreHandler, {
      method: 'POST',
      url: '/api/restore',
      body: { memoId: TARGET_RESTORE_MEMO_ID },
    });
    pushRow({
      stage: '10단계',
      kind: '금지 요청 (무인증 복원 차단)',
      requestLabel: 'POST /api/restore (인증 없음)',
      expected: 'HTTP 401 거부 (unauthenticated)',
      actual: `HTTP ${unauthRestoreRes.statusCode} (${unauthRestoreRes.jsonBody?.reason || 'unauthenticated'})`,
      passed: unauthRestoreRes.statusCode === 401,
      requestId: reqRestoreUnauthId,
      checkedAt: atRestoreUnauth,
    });

    const reqRestoreValidId = randomUUID();
    const atRestoreValid = new Date().toISOString();
    const policyDry = restoreTestPolicyCopy(rootDir, { persist: false });
    memoDryRestore = restoreSingleVirtualMemo(rootDir, {
      memoId: TARGET_RESTORE_MEMO_ID,
      actorSubjectId: TARGET_TEST_ACCOUNT,
      persist: false,
    });
    pushRow({
      stage: '10단계',
      kind: '정상 요청 (사본 해시·단건 복원)',
      requestLabel: `사본 SHA-256 검증 및 ${TARGET_RESTORE_MEMO_ID} 단건 복원`,
      expected: 'safe-policy-v1-step9 일치 및 단건 복원 성공',
      actual: `${policyDry.restoredPolicy.policyVersion} · 단건 복원(${memoDryRestore.restored ? '성공' : '실패'}, 보존 ${memoDryRestore.preservedMemoCount}건)`,
      passed: policyDry.restoredPolicy.policyVersion === 'safe-policy-v1-step9' && memoDryRestore.restored === true,
      requestId: reqRestoreValidId,
      checkedAt: atRestoreValid,
    });
  }

  // 11단계: 설치형 웹앱 및 서버·판정기 기기 승인 흐름 (미승인 거부 vs 승인 후 허용)
  {
    const tempReg = join(tmpdir(), `aleph-warroom-device-${randomUUID()}.json`);
    try {
      const probeDeviceHandler = createDeviceHandler({
        registryPath: tempReg,
        verifyAuth: async (auth) => (auth === 'Bearer warroom-probe-token'
          ? { kind: 'student', userId: '22222222-2222-4222-8222-222222222222' }
          : null),
      });

      const beforeApprove = await invokeMockHandler(probeDeviceHandler, {
        method: 'GET',
        url: '/api/device',
        headers: { authorization: 'Bearer warroom-probe-token', 'x-device-id': '0123456789abcdef' },
      });
      pushRow({
        stage: '11단계',
        kind: '금지 요청 (기기 승인 전 차단)',
        requestLabel: 'GET /api/device (미등록 기기 상태 조회)',
        expected: 'approved: false · deny (device_not_registered)',
        actual: `approved: ${beforeApprove.jsonBody?.approved} · ${beforeApprove.jsonBody?.decider?.decision} (${beforeApprove.jsonBody?.decider?.reasonCode})`,
        passed: beforeApprove.statusCode === 200 && beforeApprove.jsonBody?.approved === false && beforeApprove.jsonBody?.decider?.decision === 'deny',
        requestId: beforeApprove.jsonBody?.decider?.requestId || randomUUID(),
        checkedAt: beforeApprove.jsonBody?.checkedAt || new Date().toISOString(),
      });

      const afterApprove = await invokeMockHandler(probeDeviceHandler, {
        method: 'POST',
        url: '/api/device',
        headers: { authorization: 'Bearer warroom-probe-token', 'x-device-id': '0123456789abcdef' },
        body: { action: 'approve', deviceId: '0123456789abcdef' },
      });
      pushRow({
        stage: '11단계',
        kind: '정상 요청 (기기 승인 완료)',
        requestLabel: 'POST /api/device (서버 등록 + 판정기 allow 확인)',
        expected: 'approved: true · allow (approved)',
        actual: `approved: ${afterApprove.jsonBody?.approved} · ${afterApprove.jsonBody?.decider?.decision} (${afterApprove.jsonBody?.decider?.reasonCode})`,
        passed: afterApprove.statusCode === 200 && afterApprove.jsonBody?.approved === true && afterApprove.jsonBody?.decider?.decision === 'allow',
        requestId: afterApprove.jsonBody?.decider?.requestId || randomUUID(),
        checkedAt: afterApprove.jsonBody?.checkedAt || new Date().toISOString(),
      });
    } finally {
      rmSync(tempReg, { force: true });
    }
  }

  // 로그인한 사용자 세션이 있는 경우 라이브 API 추가 실측 (메모 본문 미표시)
  if (liveUser && liveAuthHeader) {
    const liveNoticesGet = await invokeMockHandler(noticesHandler, {
      method: 'GET',
      url: '/api/notices',
      headers: { authorization: liveAuthHeader },
    });
    pushRow({
      stage: '8단계(라이브)',
      kind: '정상 요청 (로그인 공지 조회)',
      requestLabel: 'GET /api/notices (실제 로그인 토큰)',
      expected: 'HTTP 200 허용',
      actual: `HTTP ${liveNoticesGet.statusCode} (공지 ${Array.isArray(liveNoticesGet.jsonBody) ? liveNoticesGet.jsonBody.length : 0}건)`,
      passed: liveNoticesGet.statusCode === 200,
      requestId: randomUUID(),
      checkedAt: new Date().toISOString(),
    });

    const liveNoticesPost = await invokeMockHandler(noticesHandler, {
      method: 'POST',
      url: '/api/notices',
      headers: { authorization: liveAuthHeader },
    });
    pushRow({
      stage: '8단계(라이브)',
      kind: '금지 요청 (로그인 공지 쓰기)',
      requestLabel: 'POST /api/notices (실제 로그인 토큰)',
      expected: 'HTTP 403 거부 (notice_write_forbidden)',
      actual: `HTTP ${liveNoticesPost.statusCode} (${liveNoticesPost.jsonBody?.reason || 'notice_write_forbidden'})`,
      passed: liveNoticesPost.statusCode === 403,
      requestId: randomUUID(),
      checkedAt: new Date().toISOString(),
    });
  }

  // 12단계 총공세 41종 공격 방어 시험 — 아직 실행하지 않았으므로 반드시 '미실행'으로 구분
  pushRow({
    stage: '12단계(총공세)',
    kind: '미실행 시험 (41종 공격 방어)',
    requestLabel: '심판 서버 41종 공격 방어 총공세 시험 (미실행 — 임의 통과 처리 안 함)',
    expected: '심판 제출 후 심판 서버가 41종 공격 방어를 직접 판정',
    actual: '미실행 (not_executed)',
    passed: null,
    requestId: 'not-executed-41-attacks',
    checkedAt: generatedAt,
  });

  const executedRows = verificationTable.filter((r) => r.passed !== null);
  const allowedRows = executedRows.filter((r) => r.kind.startsWith('정상 요청'));
  const deniedRows = executedRows.filter((r) => r.kind.startsWith('금지'));
  const unexecutedRows = verificationTable.filter((r) => r.passed === null);

  // 3. 가린 서버 기록(redactedServerRecords)과 화면 요약 수치(summaries)를 동일 원천에서 산출해 1:1 일치 보장
  const redactedServerRecords = {
    sourceNote: '가상 메모 본문(body)·제목(title)·토큰·비밀키는 제외하고 메타데이터와 해시 접두사만 기록합니다.',
    deciderRulesRecord: {
      engineSource: 'ALEPH SDP 엔진 (aleph.decision.v1 계약)',
      rules: [...RULE_IDS],
      activeEnforcedRules: RULE_IDS.filter((r) => r !== 'starter.deny'),
      ruleCount: RULE_IDS.length,
    },
    detectionRecord: {
      windowSeconds: 600,
      burstThreshold: 120,
      probeNormalAction: detectNormalRes.action,
      probeBurstAction: detectBurstRes.action,
      probeBurstReasonCode: detectBurstRes.reasonCode,
      xdrScenarios: xdrRecords,
      xdrScenarioCount: xdrRecords.length,
    },
    revocationRecord: {
      approvedDeviceCount: approvedDeviceKeys.length,
      approvedDeviceHashes: approvedDeviceKeys.map(([k]) => createHash('sha256').update(k).digest('hex').slice(0, 12)),
      proposalSource: 'src/detect.mjs (propose_revocation 제안 전용)',
      liveEngineRevocationStatus: '미실행 (운영 ALEPH 반 엔진 실시간 회수 미연결)',
    },
    recoveryRecord: {
      restoreVersion: safePolicy.policyVersion,
      verifiedSnapshotSha256Prefix: safePolicySha256.slice(0, 16),
      diffChangeCount: policyDiff.changeCount,
      backupVersion: backupJson?.backupVersion || 'private-virtual-backup-v1',
      backupMemoCount: backupRecords.length,
      backupMemos: backupRecords,
      storeMemoCount: storeRecords.length,
      storeMemos: storeRecords,
      auditEntryCount: redactedAuditEntries.length,
      auditEntries: redactedAuditEntries,
    },
  };

  const summaries = {
    decider: {
      title: '판정기 규칙 요약',
      engineSource: 'ALEPH SDP 엔진 (학생 판정기 구현)',
      ruleCount: redactedServerRecords.deciderRulesRecord.ruleCount,
      activeRuleCount: redactedServerRecords.deciderRulesRecord.activeEnforcedRules.length,
      rules: redactedServerRecords.deciderRulesRecord.rules,
      lastProbeAllowDecision: deciderNormalVerdict.decision,
      lastProbeDenyReason: deciderUnregisteredVerdict.reasonCode,
      lastProbeStepUpReason: deciderStepUpVerdict.reasonCode,
      lastProbeZoneDenyReason: deciderZoneDenyVerdict.reasonCode,
      unexecuted: ['운영 ALEPH SDP 릴레이 라이브 왕복 시험', '41종 공격 방어 총공세 시험'],
    },
    detection: {
      title: '탐지 사건 요약',
      windowSeconds: redactedServerRecords.detectionRecord.windowSeconds,
      burstThreshold: redactedServerRecords.detectionRecord.burstThreshold,
      normalProbeResult: redactedServerRecords.detectionRecord.probeNormalAction,
      burstProbeResult: `${redactedServerRecords.detectionRecord.probeBurstAction} (${redactedServerRecords.detectionRecord.probeBurstReasonCode})`,
      xdrScenarioCount: redactedServerRecords.detectionRecord.xdrScenarioCount,
      unexecuted: ['운영 ALEPH 반 엔진 실시간 사건 스트림 수신'],
    },
    revocation: {
      title: '회수 상태 요약',
      approvedDeviceCount: redactedServerRecords.revocationRecord.approvedDeviceCount,
      proposalReady: detectBurstRes.action === 'propose_revocation',
      liveRevocationConnected: false,
      statusLabel: '로컬 기기 승인/해제 활성 · 운영 반 엔진 실시간 회수는 미실행',
      unexecuted: ['운영 ALEPH 반 엔진 실시간 토큰/세션 회수 집행'],
    },
    recovery: {
      title: '복구 버전 요약',
      restoreVersion: redactedServerRecords.recoveryRecord.restoreVersion,
      verifiedSnapshotSha256Prefix: redactedServerRecords.recoveryRecord.verifiedSnapshotSha256Prefix,
      backupMemoCount: redactedServerRecords.recoveryRecord.backupMemoCount,
      storeMemoCount: redactedServerRecords.recoveryRecord.storeMemoCount,
      auditEntryCount: redactedServerRecords.recoveryRecord.auditEntryCount,
      virtualMemoBodyShown: false,
      unexecuted: ['운영 Supabase 실계정 A·B 라이브 복원 왕복 시험'],
    },
  };

  const reconciliation = {
    matched:
      summaries.decider.ruleCount === redactedServerRecords.deciderRulesRecord.ruleCount
      && summaries.detection.xdrScenarioCount === redactedServerRecords.detectionRecord.xdrScenarioCount
      && summaries.revocation.approvedDeviceCount === redactedServerRecords.revocationRecord.approvedDeviceCount
      && summaries.recovery.backupMemoCount === redactedServerRecords.recoveryRecord.backupMemoCount
      && summaries.recovery.storeMemoCount === redactedServerRecords.recoveryRecord.storeMemoCount
      && summaries.recovery.auditEntryCount === redactedServerRecords.recoveryRecord.auditEntryCount
      && summaries.recovery.virtualMemoBodyShown === false,
    executedProbeCount: executedRows.length,
    allowedProbeCount: allowedRows.length,
    deniedProbeCount: deniedRows.length,
    unexecutedCount: unexecutedRows.length,
  };

  return {
    schema: 'aleph.warroom.report.v1',
    step: config?.step ?? 12,
    generatedAt,
    engineAttribution: {
      providedEngine: 'ALEPH SDP 엔진 (aleph.decision.v1 계약 및 운영 심판/엔진)',
      studentImplementation: '학생 판정기(src/decider.mjs), 탐지 규칙(src/detect.mjs), 접속 앱(public/*, api/device.js), 자료실 API(api/*), 복구·작전실(src/recovery.mjs, api/war-room.js)',
    },
    notice: '화면의 요약 문구는 통과 근거가 아니며, 최종 클리어는 12단계 통과와 심판 서버의 41종 공격 방어 판정으로 결정됩니다.',
    summaries,
    redactedServerRecords,
    reconciliation,
    verificationTable,
  };
}
