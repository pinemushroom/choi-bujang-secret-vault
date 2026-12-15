import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { decide } from './decide.mjs';
import { decide as ztnaDecide } from '../../src/decider.mjs';

const BLOCK_TTL_MS = 60 * 60 * 1000;

export function buildPrivilegeDenyRule(alert, decision, nowMs = Date.now()) {
  if (decision?.action !== 'block' || Number(decision?.confidence ?? 0) < 0.85) {
    return null;
  }
  const srcip = String(alert?.data?.srcip ?? '').trim();
  const srcuser = String(alert?.data?.srcuser ?? '').trim();
  const alertId = String(alert?.id ?? '').trim();
  if (!srcip || !alertId) return null;

  const baseTime = Number.isFinite(Date.parse(alert?.timestamp))
    ? Math.max(nowMs, Date.parse(alert.timestamp))
    : nowMs;

  return {
    ruleId: 'xdr.privilege.deny',
    alertId,
    srcip,
    srcuser,
    group: String(alert?.data?.group ?? ''),
    reason: String(decision.reason ?? ''),
    createdAt: new Date(nowMs).toISOString(),
    expiresAt: new Date(baseTime + BLOCK_TTL_MS).toISOString(),
  };
}

export async function respondToPrivilegeAlerts(alerts, {
  logPath = fileURLToPath(new URL('../alerts.log', import.meta.url)),
  rulesPath = fileURLToPath(new URL('./deny-rules.json', import.meta.url)),
  nowMs = Date.now(),
} = {}) {
  const denyRules = [];
  const logLines = [];

  for (const alert of alerts) {
    const out = decide(alert);
    const entry = {
      loggedAt: new Date(nowMs).toISOString(),
      moduleKey: 'privilege',
      alertId: String(alert?.id ?? ''),
      action: out.action,
      confidence: out.confidence,
      srcip: String(alert?.data?.srcip ?? ''),
      srcuser: String(alert?.data?.srcuser ?? ''),
      reason: out.reason,
    };
    logLines.push(JSON.stringify(entry));

    const rule = buildPrivilegeDenyRule(alert, out, nowMs);
    if (rule) {
      denyRules.push(rule);
    }
  }

  await mkdir(fileURLToPath(new URL('.', import.meta.url)), { recursive: true });
  if (logLines.length > 0) {
    await writeFile(logPath, `${logLines.join('\n')}\n`, { encoding: 'utf8', flag: 'a' });
  }
  await writeFile(rulesPath, `${JSON.stringify({ schema: 'aleph.xdr.deny-rules.v1', rules: denyRules }, null, 2)}\n`, 'utf8');
  return denyRules;
}

export async function evaluateZtnaWithPrivilegeGuard(request, {
  rules = [],
  nowMs = Date.now(),
  baseDecide = ztnaDecide,
} = {}) {
  const activeRules = rules.filter((r) => Number.isFinite(Date.parse(r?.expiresAt)) && Date.parse(r.expiresAt) > nowMs);
  const reqIp = String(request?.srcip ?? '').trim();
  const reqUser = String(request?.subjectId ?? '').trim();
  const matched = reqIp
    ? activeRules.find((r) => r.srcip === reqIp && (!r.srcuser || !reqUser || r.srcuser === reqUser))
    : null;

  if (matched) {
    return {
      schema: 'aleph.decision.v1',
      requestId: request.requestId,
      decision: 'deny',
      reasonCode: 'xdr_privilege_session_revoked',
      ruleIds: [matched.ruleId, matched.alertId],
    };
  }

  return baseDecide(request);
}

const isMain = process.argv[1] && resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url));
if (isMain) {
  const fixturePath = fileURLToPath(new URL('../fixtures/privilege.json', import.meta.url));
  const fixture = JSON.parse(await readFile(fixturePath, 'utf8'));
  const alerts = Array.isArray(fixture?.alerts) ? fixture.alerts : [];
  const rules = await respondToPrivilegeAlerts(alerts);

  const normalAlerts = alerts.filter((a) => Number(a?.rule?.level ?? 0) < 5);
  const blockedNormal = normalAlerts.filter((a) => rules.some((r) => r.srcip === a.data?.srcip || r.alertId === a.id));
  if (blockedNormal.length > 0) {
    throw new Error(`정상 이벤트 차단 오류: ${blockedNormal.map((a) => a.id).join(', ')}`);
  }

  const fixedNow = Date.parse('2026-09-27T10:00:00+09:00');
  const hijackedVerdict = await evaluateZtnaWithPrivilegeGuard({
    schema: 'aleph.decision.v1',
    requestId: 'req-pv-hijack-check',
    classId: 'class_check',
    projectId: 'choi-bujang-secret-vault',
    subjectId: 'user01',
    deviceId: '0123456789abcdef',
    service: 'notes',
    method: 'GET',
    path: '/notes/demo',
    route: 'GET /notes/:id',
    queryLength: 0,
    querySha256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    at: '2026-09-27T10:00:00+09:00',
    policyRevision: 1,
    deviceRegistered: true,
    stepUp: { verified: false, authAgeSeconds: null },
    recentEvents: [],
    signals: { source: 'engine', region: 'local', network: 'usual', hour: 10 },
    srcip: '203.0.113.11',
  }, { rules, nowMs: fixedNow });

  const normalUserVerdict = await evaluateZtnaWithPrivilegeGuard({
    schema: 'aleph.decision.v1',
    requestId: 'req-pv-normal-user-check',
    classId: 'class_check',
    projectId: 'choi-bujang-secret-vault',
    subjectId: 'user01',
    deviceId: '0123456789abcdef',
    service: 'notes',
    method: 'GET',
    path: '/notes/demo',
    route: 'GET /notes/:id',
    queryLength: 0,
    querySha256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    at: '2026-09-27T10:00:00+09:00',
    policyRevision: 1,
    deviceRegistered: true,
    stepUp: { verified: false, authAgeSeconds: null },
    recentEvents: [],
    signals: { source: 'engine', region: 'local', network: 'usual', hour: 10 },
    srcip: '192.0.2.76',
  }, { rules, nowMs: fixedNow });

  const normalAdminVerdict = await evaluateZtnaWithPrivilegeGuard({
    schema: 'aleph.decision.v1',
    requestId: 'req-pv-normal-admin-check',
    classId: 'class_check',
    projectId: 'choi-bujang-secret-vault',
    subjectId: 'admin01',
    deviceId: '0123456789abcdef',
    service: 'notes',
    method: 'GET',
    path: '/notes/demo',
    route: 'GET /notes/:id',
    queryLength: 0,
    querySha256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    at: '2026-09-27T10:00:00+09:00',
    policyRevision: 1,
    deviceRegistered: true,
    stepUp: { verified: false, authAgeSeconds: null },
    recentEvents: [],
    signals: { source: 'engine', region: 'local', network: 'usual', hour: 10 },
    srcip: '192.0.2.10',
  }, { rules, nowMs: fixedNow });

  if (hijackedVerdict.decision !== 'deny' || normalUserVerdict.decision !== 'allow' || normalAdminVerdict.decision !== 'allow') {
    throw new Error(`ZTNA 연동 검증 실패: hijack=${hijackedVerdict.decision}, user01=${normalUserVerdict.decision}, admin01=${normalAdminVerdict.decision}`);
  }
  console.log(`respond 검증 통과: 차단 규칙 ${rules.length}건 생성, 정상 이벤트 차단 0건, 탈취세션=${hijackedVerdict.decision}, 정상user01=${normalUserVerdict.decision}, 정상admin01=${normalAdminVerdict.decision}`);
}
