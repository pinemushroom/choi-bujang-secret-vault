import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { decide } from './decide.mjs';
import { decide as ztnaDecide } from '../../src/decider.mjs';

const BLOCK_TTL_MS = 60 * 60 * 1000;

export function buildExfiltrationDenyRule(alert, decision, nowMs = Date.now()) {
  if (decision?.action !== 'block' || Number(decision?.confidence ?? 0) < 0.85) {
    return null;
  }
  const dstip = String(alert?.data?.dstip ?? '').trim();
  const srcip = String(alert?.data?.srcip ?? '').trim();
  const alertId = String(alert?.id ?? '').trim();
  if ((!dstip && !srcip) || !alertId) return null;

  const baseTime = Number.isFinite(Date.parse(alert?.timestamp))
    ? Math.max(nowMs, Date.parse(alert.timestamp))
    : nowMs;

  return {
    ruleId: 'xdr.exfiltration.deny',
    alertId,
    dstip,
    srcip,
    srcuser: String(alert?.data?.srcuser ?? ''),
    bytes: Number(alert?.data?.bytes ?? 0) || 0,
    reason: String(decision.reason ?? ''),
    createdAt: new Date(nowMs).toISOString(),
    expiresAt: new Date(baseTime + BLOCK_TTL_MS).toISOString(),
  };
}

export async function respondToExfiltrationAlerts(alerts, {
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
      moduleKey: 'exfiltration',
      alertId: String(alert?.id ?? ''),
      action: out.action,
      confidence: out.confidence,
      srcip: String(alert?.data?.srcip ?? ''),
      dstip: String(alert?.data?.dstip ?? ''),
      srcuser: String(alert?.data?.srcuser ?? ''),
      reason: out.reason,
    };
    logLines.push(JSON.stringify(entry));

    const rule = buildExfiltrationDenyRule(alert, out, nowMs);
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

export async function evaluateZtnaWithExfiltrationGuard(request, {
  rules = [],
  nowMs = Date.now(),
  baseDecide = ztnaDecide,
} = {}) {
  const activeRules = rules.filter((r) => Number.isFinite(Date.parse(r?.expiresAt)) && Date.parse(r.expiresAt) > nowMs);
  const reqDstIp = String(request?.dstip ?? '').trim();
  const reqSrcIp = String(request?.srcip ?? '').trim();
  const matched = activeRules.find(
    (r) => (reqDstIp && r.dstip && r.dstip === reqDstIp) || (reqSrcIp && r.srcip && r.srcip === reqSrcIp),
  );

  if (matched) {
    return {
      schema: 'aleph.decision.v1',
      requestId: request.requestId,
      decision: 'deny',
      reasonCode: 'xdr_exfiltration_blocked',
      ruleIds: [matched.ruleId, matched.alertId],
    };
  }

  return baseDecide(request);
}

const isMain = process.argv[1] && resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url));
if (isMain) {
  const fixturePath = fileURLToPath(new URL('../fixtures/exfiltration.json', import.meta.url));
  const fixture = JSON.parse(await readFile(fixturePath, 'utf8'));
  const alerts = Array.isArray(fixture?.alerts) ? fixture.alerts : [];
  const rules = await respondToExfiltrationAlerts(alerts);

  const normalAlerts = alerts.filter((a) => Number(a?.rule?.level ?? 0) < 5);
  const blockedNormal = normalAlerts.filter(
    (a) => rules.some((r) => r.dstip === a.data?.dstip || r.srcip === a.data?.srcip || r.alertId === a.id),
  );
  if (blockedNormal.length > 0) {
    throw new Error(`정상 이벤트 차단 오류: ${blockedNormal.map((a) => a.id).join(', ')}`);
  }

  const fixedNow = Date.parse('2026-09-27T10:00:00+09:00');
  const exfilDstVerdict = await evaluateZtnaWithExfiltrationGuard({
    schema: 'aleph.decision.v1',
    requestId: 'req-ex-dst-check',
    classId: 'class_check',
    projectId: 'choi-bujang-secret-vault',
    subjectId: 'user01',
    deviceId: '0123456789abcdef',
    service: 'notes',
    method: 'POST',
    path: '/notes/export',
    route: 'POST /notes/:id',
    queryLength: 0,
    querySha256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    at: '2026-09-27T10:00:00+09:00',
    policyRevision: 1,
    deviceRegistered: true,
    stepUp: { verified: false, authAgeSeconds: null },
    recentEvents: [],
    signals: { source: 'engine', region: 'local', network: 'usual', hour: 10 },
    srcip: '192.0.2.78',
    dstip: '203.0.113.50',
  }, { rules, nowMs: fixedNow });

  const normalVerdict = await evaluateZtnaWithExfiltrationGuard({
    schema: 'aleph.decision.v1',
    requestId: 'req-ex-normal-check',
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
    srcip: '192.0.2.78',
    dstip: '192.0.2.10',
  }, { rules, nowMs: fixedNow });

  if (exfilDstVerdict.decision !== 'deny' || normalVerdict.decision !== 'allow') {
    throw new Error(`ZTNA 연동 검증 실패: exfil=${exfilDstVerdict.decision}, normal=${normalVerdict.decision}`);
  }
  console.log(`respond 검증 통과: 차단 규칙 ${rules.length}건 생성, 정상 이벤트 차단 0건, 반출목적지=${exfilDstVerdict.decision}, 정상요청=${normalVerdict.decision}`);
}
