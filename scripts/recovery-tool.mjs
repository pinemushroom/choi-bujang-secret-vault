import { copyFileSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import {
  TARGET_RESTORE_MEMO_ID,
  TARGET_TEST_ACCOUNT,
  evaluateTestAccess,
  loadVerifiedSafePolicy,
  previewPolicyDiff,
  restoreSingleVirtualMemo,
  restoreTestPolicyCopy,
} from '../src/recovery.mjs';

const rootDir = resolve(import.meta.dirname, '..');

const { snapshot, sha256 } = loadVerifiedSafePolicy(rootDir);
const tamperedCopy = JSON.parse(readFileSync(join(rootDir, 'recovery', 'simulated-compromised-policy.json'), 'utf8'));
const preview = previewPolicyDiff(rootDir, tamperedCopy);

process.stdout.write(`=== 복원 전 정책 비교 미리보기 ===\n`);
process.stdout.write(`복원 목표 버전: ${preview.restoreVersion} (SHA-256: ${sha256.slice(0, 16)}...)\n`);
process.stdout.write(`변경 예정 항목 수: ${preview.changeCount}건\n`);
for (const item of preview.changes) {
  process.stdout.write(`- ${item.field}: ${item.currentValue} -> ${item.restoredValue}\n`);
}

const beforeBtoA = evaluateTestAccess(tamperedCopy, {
  subjectId: TARGET_TEST_ACCOUNT,
  memoOwner: 'account_a',
  route: 'GET /api/memos/:id',
});

const tempDir = mkdtempSync(join(tmpdir(), 'aleph-step10-'));
try {
  const tempPolicy = join(tempDir, 'test-policy.json');
  const tempStore = join(tempDir, 'virtual-store.json');
  const tempAudit = join(tempDir, 'audit-log.jsonl');
  copyFileSync(join(rootDir, 'recovery', 'simulated-compromised-policy.json'), tempPolicy);
  copyFileSync(join(rootDir, 'recovery', 'virtual-memos-store.json'), tempStore);
  copyFileSync(join(rootDir, 'recovery', 'audit-log.jsonl'), tempAudit);

  const restored = restoreTestPolicyCopy(rootDir, {
    testPolicyPath: tempPolicy,
    auditPath: tempAudit,
    persist: true,
  });
  const afterBtoA = evaluateTestAccess(restored.restoredPolicy, {
    subjectId: TARGET_TEST_ACCOUNT,
    memoOwner: 'account_a',
    route: 'GET /api/memos/:id',
  });
  const afterAtoA = evaluateTestAccess(restored.restoredPolicy, {
    subjectId: 'account_a',
    memoOwner: 'account_a',
    route: 'GET /api/memos/:id',
  });
  const afterNotice = evaluateTestAccess(restored.restoredPolicy, {
    subjectId: TARGET_TEST_ACCOUNT,
    memoOwner: 'system',
    route: 'GET /notices',
  });

  const memoResult = restoreSingleVirtualMemo(rootDir, {
    memoId: TARGET_RESTORE_MEMO_ID,
    actorSubjectId: TARGET_TEST_ACCOUNT,
    storePath: tempStore,
    auditPath: tempAudit,
    persist: true,
  });

  const finalStore = JSON.parse(readFileSync(tempStore, 'utf8'));
  const finalAuditLines = readFileSync(tempAudit, 'utf8').trim().split(/\r?\n/u);

  if (beforeBtoA.decision !== 'allow' || afterBtoA.decision !== 'deny' || afterAtoA.decision !== 'allow' || afterNotice.decision !== 'allow') {
    throw new Error('정책 복원 후 접근 검증에 실패했습니다.');
  }
  if (finalStore.memos.length !== 3 || finalAuditLines.length < 3 || !memoResult.restored) {
    throw new Error('가상 메모 단건 복원 및 감사 이력 보존 검증에 실패했습니다.');
  }

  process.stdout.write(`=== 복원 후 검증 결과 ===\n`);
  process.stdout.write(`- 침공 모의 상태 B->A 접근: ${beforeBtoA.decision} -> 복원 후 B->A 접근: ${afterBtoA.decision} (${afterBtoA.reasonCode})\n`);
  process.stdout.write(`- 복원 후 A->A 정상 접근: ${afterAtoA.decision}, 공지 읽기 유지: ${afterNotice.decision}\n`);
  process.stdout.write(`- 단건 복원 완료: ${memoResult.resourceId} (소유자: ${memoResult.owner}, 해시: ${memoResult.contentSha256.slice(0, 16)}..., 보존 메모 ${memoResult.preservedMemoCount}건, 감사 이력 ${finalAuditLines.length}줄)\n`);
} finally {
  rmSync(tempDir, { recursive: true, force: true });
}
