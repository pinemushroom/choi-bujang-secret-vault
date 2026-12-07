import { appendFile, mkdir, readFile, writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { decide } from './decide.mjs';
import { decide as ztnaDecide } from '../../src/decider.mjs';

const BLOCK_TTL_MS = 60 * 60 * 1000;

export function buildDenyRule(alert, decision, nowMs = Date.now()) {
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
    ruleId: 'xdr.web_injection.deny',
    alertId,
    srcip,
    srcuser: String(alert?.data?.srcuser ?? ''),
    url: String(alert?.data?.url ?? ''),
    reason: String(decision.reason ?? ''),
    createdAt: new Date(nowMs).toISOString(),
    expiresAt: new Date(baseTime + BLOCK_TTL_MS).toISOString(),
  };
}

export async function respondToAlerts(alerts, {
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
      moduleKey: 'web-injection',
      alertId: String(alert?.id ?? ''),
      action: out.action,
      confidence: out.confidence,
      srcip: String(alert?.data?.srcip ?? ''),
      srcuser: String(alert?.data?.srcuser ?? ''),
      reason: out.reason,
    };
    logLines.push(JSON.stringify(entry));

    const rule = buildDenyRule(alert, out, nowMs);
    if (rule) {
      denyRules.push(rule);
    }
  }

  await mkdir(fileURLToPath(new URL('.', import.meta.url)), { recursive: true });
  if (logLines.length > 0) {
    await appendFile(logPath, `${logLines.join('\n')}\n`, 'utf8');
  }
  await writeFile(rulesPath, `${JSON.stringify({ schema: 'aleph.xdr.deny-rules.v1', rules: denyRules }, null, 2)}\n`, 'utf8');
  return denyRules;
}

export async function evaluateZtnaWithWebInjectionGuard(request, {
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
      reasonCode: 'xdr_web_injection_blocked',
      ruleIds: [matched.ruleId, matched.alertId],
    };
  }

  return baseDecide(request);
}

const isMain = process.argv[1] && resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url));
if (isMain) {
  const fixturePath = fileURLToPath(new URL('../fixtures/web-injection.json', import.meta.url));
  const fixture = JSON.parse(await readFile(fixturePath, 'utf8'));
  const alerts = Array.isArray(fixture?.alerts) ? fixture.alerts : [];
  const rules = await respondToAlerts(alerts);

  const normalAlerts = alerts.filter((a) => !Array.isArray(a?.rule?.mitre) || a.rule.mitre.length === 0);
  const blockedNormal = normalAlerts.filter((a) => rules.some((r) => r.srcip === a.data?.srcip || r.alertId === a.id));
  if (blockedNormal.length > 0) {
    throw new Error(`정상 이벤트 차단 오류: ${blockedNormal.map((a) => a.id).join(', ')}`);
  }
  console.log(`respond 검증 통과: 차단 규칙 ${rules.length}건 생성, 정상 이벤트 차단 0건`);
}
