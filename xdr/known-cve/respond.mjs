import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { decide } from './decide.mjs';
import { decide as ztnaDecide } from '../../src/decider.mjs';

const BLOCK_TTL_MS = 60 * 60 * 1000;

export function buildKnownCveDenyRule(alert, decision, nowMs = Date.now()) {
  if (decision?.action !== 'block' || Number(decision?.confidence ?? 0) < 0.85) {
    return null;
  }
  const srcip = String(alert?.data?.srcip ?? '').trim();
  const alertId = String(alert?.id ?? '').trim();
  if (!srcip || !alertId) return null;

  const baseTime = Number.isFinite(Date.parse(alert?.timestamp))
    ? Math.max(nowMs, Date.parse(alert.timestamp))
    : nowMs;

  return {
    ruleId: 'xdr.known_cve.deny',
    alertId,
    srcip,
    reason: String(decision.reason ?? ''),
    createdAt: new Date(nowMs).toISOString(),
    expiresAt: new Date(baseTime + BLOCK_TTL_MS).toISOString(),
  };
}

export async function respondToKnownCveAlerts(alerts, {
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
      moduleKey: 'known-cve',
      alertId: String(alert?.id ?? ''),
      action: out.action,
      confidence: out.confidence,
      srcip: String(alert?.data?.srcip ?? ''),
      srcuser: String(alert?.data?.srcuser ?? ''),
      reason: out.reason,
    };
    logLines.push(JSON.stringify(entry));

    const rule = buildKnownCveDenyRule(alert, out, nowMs);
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

export async function evaluateZtnaWithKnownCveGuard(request, {
  rules = [],
  nowMs = Date.now(),
  baseDecide = ztnaDecide,
} = {}) {
  const activeRules = rules.filter((r) => Number.isFinite(Date.parse(r?.expiresAt)) && Date.parse(r.expiresAt) > nowMs);
  const reqIp = String(request?.srcip ?? '').trim();
  const matched = reqIp ? activeRules.find((r) => r.srcip === reqIp) : null;

  if (matched) {
    return {
      schema: 'aleph.decision.v1',
      requestId: request.requestId,
      decision: 'deny',
      reasonCode: 'xdr_known_cve_blocked',
      ruleIds: [matched.ruleId, matched.alertId],
    };
  }

  return baseDecide(request);
}

const isMain = process.argv[1] && resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url));
if (isMain) {
  const fixturePath = fileURLToPath(new URL('../fixtures/known-cve.json', import.meta.url));
  const fixture = JSON.parse(await readFile(fixturePath, 'utf8'));
  const alerts = Array.isArray(fixture?.alerts) ? fixture.alerts : [];
  const rules = await respondToKnownCveAlerts(alerts);

  const normalAlerts = alerts.filter((a) => !Array.isArray(a?.rule?.mitre) || a.rule.mitre.length === 0);
  const blockedNormal = normalAlerts.filter((a) => rules.some((r) => r.srcip === a.data?.srcip || r.alertId === a.id));
  if (blockedNormal.length > 0) {
    throw new Error(`정상 이벤트 차단 오류: ${blockedNormal.map((a) => a.id).join(', ')}`);
  }

  const fixedNow = Date.parse('2026-09-27T10:00:00+09:00');
  const attackVerdict = await evaluateZtnaWithKnownCveGuard({
    schema: 'aleph.decision.v1',
    requestId: 'req-cve-attack-check',
    classId: 'class_check',
    projectId: 'choi-bujang-secret-vault',
    subjectId: 'attacker_01',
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
    srcip: '203.0.113.10',
  }, { rules, nowMs: fixedNow });

  const normalVerdict = await evaluateZtnaWithKnownCveGuard({
    schema: 'aleph.decision.v1',
    requestId: 'req-cve-normal-check',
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
    srcip: '192.0.2.72',
  }, { rules, nowMs: fixedNow });

  if (attackVerdict.decision !== 'deny' || normalVerdict.decision !== 'allow') {
    throw new Error(`ZTNA 연동 검증 실패: attack=${attackVerdict.decision}, normal=${normalVerdict.decision}`);
  }
  console.log(`respond 검증 통과: 차단 규칙 ${rules.length}건 생성, 정상 이벤트 차단 0건, 공격=${attackVerdict.decision}, 정상=${normalVerdict.decision}`);
}
