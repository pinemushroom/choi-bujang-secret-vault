import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildWarRoomReport } from '../src/war-room.mjs';

const rootDir = resolve(import.meta.dirname, '..');

export function formatVerificationMarkdownTable(rows) {
  const header = [
    '| 단계 | 구분 | 요청 내용 | 기대 결과 | 실제 API/모듈 결과 | 요청 ID | 확인 시각 (UTC) |',
    '| :--- | :--- | :--- | :--- | :--- | :--- | :--- |',
  ];
  const body = rows.map((r) => `| ${r.stage} | ${r.kind} | ${r.requestLabel} | ${r.expected} | ${r.actual} | \`${r.requestId}\` | ${r.checkedAt} |`);
  return [...header, ...body].join('\n');
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const report = await buildWarRoomReport({ rootDir });
  process.stdout.write(`=== 12단계 탈환 작전실 실측 요약 (${report.generatedAt}) ===\n`);
  process.stdout.write(`- 출처 구분: ${report.engineAttribution.providedEngine} / ${report.engineAttribution.studentImplementation}\n`);
  process.stdout.write(`- 판정기 규칙: ${report.summaries.decider.ruleCount}개 (${report.summaries.decider.rules.join(', ')})\n`);
  process.stdout.write(`- 탐지 사건: ${report.summaries.detection.windowSeconds}초 내 ${report.summaries.detection.burstThreshold}건 초과 기준 -> ${report.summaries.detection.burstProbeResult} (XDR 기록 ${report.summaries.detection.xdrScenarioCount}건)\n`);
  process.stdout.write(`- 회수 상태: 승인 기기 ${report.summaries.revocation.approvedDeviceCount}대 · ${report.summaries.revocation.statusLabel}\n`);
  process.stdout.write(`- 복구 버전: ${report.summaries.recovery.restoreVersion} (SHA-256: ${report.summaries.recovery.verifiedSnapshotSha256Prefix}..., 백업 ${report.summaries.recovery.backupMemoCount}건, 저장소 ${report.summaries.recovery.storeMemoCount}건, 감사 기록 ${report.summaries.recovery.auditEntryCount}건, 메모 본문 미표시)\n`);
  process.stdout.write(`- 화면 수치-가린 서버 기록 일치: ${report.reconciliation.matched ? '일치' : '불일치'} (실측 ${report.reconciliation.executedProbeCount}건: 허용 ${report.reconciliation.allowedProbeCount}건 · 거부 ${report.reconciliation.deniedProbeCount}건 · 미실행 ${report.reconciliation.unexecutedCount}건)\n\n`);
  process.stdout.write(`${formatVerificationMarkdownTable(report.verificationTable)}\n`);
}
