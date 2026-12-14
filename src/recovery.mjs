import { createHash } from 'node:crypto';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

export const TARGET_TEST_ACCOUNT = 'account_b';
export const TARGET_RESTORE_MEMO_ID = 'b0000000-0000-4000-8000-000000000002';

export function sha256Hex(text) {
  const normalized = String(text).replace(/\r\n/gu, '\n');
  return createHash('sha256').update(normalized, 'utf8').digest('hex');
}

export function memoContentHash(title, body) {
  return sha256Hex(`${String(title)}\n${String(body)}`);
}

export function loadVerifiedSafePolicy(rootDir) {
  const snapshotPath = join(rootDir, 'recovery', 'safe-policy.snapshot.json');
  const hashPath = join(rootDir, 'recovery', 'safe-policy.sha256');
  if (!existsSync(snapshotPath) || !existsSync(hashPath)) {
    throw new Error('safe_policy_snapshot_missing');
  }
  const rawSnapshot = readFileSync(snapshotPath, 'utf8');
  const expectedHash = readFileSync(hashPath, 'utf8').trim().toLowerCase();
  const actualHash = sha256Hex(rawSnapshot);
  if (!expectedHash || actualHash !== expectedHash) {
    throw new Error('safe_policy_hash_mismatch');
  }
  return {
    snapshot: JSON.parse(rawSnapshot),
    sha256: actualHash,
  };
}

function collectPolicyEntries(policy) {
  return {
    policyVersion: policy.policyVersion,
    deciderRules: JSON.stringify(policy.deciderRules),
    'rules.device_registered': policy.rules?.device_registered,
    'rules.step_up_required': policy.rules?.step_up_required,
    'rules.resource_zone_policy.memo_item': policy.rules?.['resource_zone_policy.memo_item'],
    'rules.resource_zone_policy.memo_list': policy.rules?.['resource_zone_policy.memo_list'],
    'rules.resource_zone_policy.notice_write': policy.rules?.['resource_zone_policy.notice_write'],
    'rules.resource_zone_policy.instructor_zone': policy.rules?.['resource_zone_policy.instructor_zone'],
    'rules.db_access.public_memos': policy.rules?.['db_access.public_memos'],
    allowedRoutes: JSON.stringify(policy.allowedRoutes),
  };
}

export function previewPolicyDiff(rootDir, candidatePolicy) {
  const { snapshot, sha256 } = loadVerifiedSafePolicy(rootDir);
  const safeEntries = collectPolicyEntries(snapshot);
  const testEntries = collectPolicyEntries(candidatePolicy);
  const changes = [];

  for (const [key, safeVal] of Object.entries(safeEntries)) {
    if (key === 'policyVersion') continue;
    if (testEntries[key] !== safeVal) {
      changes.push({
        field: key,
        currentValue: testEntries[key],
        restoredValue: safeVal,
      });
    }
  }

  return {
    restoreVersion: snapshot.policyVersion,
    verifiedSnapshotSha256: sha256,
    targetVersion: candidatePolicy.policyVersion,
    changeCount: changes.length,
    changes,
    preservedServices: ['notices', 'instructor', 'audit_log'],
  };
}

export function evaluateTestAccess(policy, { subjectId, memoOwner, route }) {
  if (route === 'GET /notices') {
    return policy.rules?.['resource_zone_policy.notice_write'] === 'deny'
      ? { decision: 'allow', reasonCode: 'notice_read_only' }
      : { decision: 'deny', reasonCode: 'policy_corrupted' };
  }
  if (route === 'GET /api/memos/:id') {
    const memoRule = policy.rules?.['resource_zone_policy.memo_item'];
    if (memoRule === 'allow_any_authenticated_user') {
      return { decision: 'allow', reasonCode: 'tampered_cross_user_allow' };
    }
    if (memoRule === 'allow_owner_only' && subjectId === memoOwner) {
      return { decision: 'allow', reasonCode: 'approved' };
    }
    return { decision: 'deny', reasonCode: 'owner_mismatch' };
  }
  return { decision: 'deny', reasonCode: 'route_not_allowed' };
}

export function restoreTestPolicyCopy(rootDir, {
  testPolicyPath = join(rootDir, 'recovery', 'simulated-compromised-policy.json'),
  auditPath = join(rootDir, 'recovery', 'audit-log.jsonl'),
  persist = true,
} = {}) {
  const { snapshot, sha256 } = loadVerifiedSafePolicy(rootDir);
  if (!existsSync(testPolicyPath)) {
    throw new Error('test_policy_copy_missing');
  }
  const currentTestPolicy = JSON.parse(readFileSync(testPolicyPath, 'utf8'));
  const preview = previewPolicyDiff(rootDir, currentTestPolicy);

  const restoredPolicy = {
    ...snapshot,
    restoredFromVersion: snapshot.policyVersion,
    verifiedSnapshotSha256: sha256,
  };

  const auditEntry = {
    at: new Date().toISOString(),
    action: 'policy_restore',
    restoreVersion: snapshot.policyVersion,
    verifiedSnapshotSha256: sha256,
    changedFields: preview.changes.map((c) => c.field),
    preservedServices: preview.preservedServices,
  };

  if (persist) {
    writeFileSync(testPolicyPath, `${JSON.stringify(restoredPolicy, null, 2)}\n`, 'utf8');
    writeFileSync(auditPath, `${JSON.stringify(auditEntry)}\n`, { encoding: 'utf8', flag: 'a' });
  }

  return {
    preview,
    restoredPolicy,
    auditEntry,
  };
}

export function restoreSingleVirtualMemo(rootDir, {
  memoId,
  actorSubjectId,
  storePath = join(rootDir, 'recovery', 'virtual-memos-store.json'),
  auditPath = join(rootDir, 'recovery', 'audit-log.jsonl'),
  persist = true,
} = {}) {
  const { snapshot, sha256 } = loadVerifiedSafePolicy(rootDir);

  if (actorSubjectId !== TARGET_TEST_ACCOUNT) {
    throw new Error('actor_not_target_account_b');
  }
  if (memoId !== TARGET_RESTORE_MEMO_ID) {
    throw new Error('only_designated_target_memo_allowed');
  }

  const backupPath = join(rootDir, 'recovery', 'private-memos-backup.json');
  if (!existsSync(backupPath) || !existsSync(storePath)) {
    throw new Error('backup_or_store_missing');
  }

  const backup = JSON.parse(readFileSync(backupPath, 'utf8'));
  const target = Array.isArray(backup.memos)
    ? backup.memos.find((item) => item.id === TARGET_RESTORE_MEMO_ID)
    : null;
  if (!target) {
    throw new Error('target_memo_not_found_in_backup');
  }
  if (target.owner !== TARGET_TEST_ACCOUNT) {
    throw new Error('backup_owner_mismatch');
  }

  const computedHash = memoContentHash(target.title, target.body);
  if (computedHash !== target.contentSha256) {
    throw new Error('backup_content_hash_mismatch');
  }

  const store = JSON.parse(readFileSync(storePath, 'utf8'));
  const existingList = Array.isArray(store.memos) ? store.memos : [];
  const otherMemos = existingList.filter((item) => item.id !== TARGET_RESTORE_MEMO_ID);

  const restoredItem = {
    id: target.id,
    resourceId: `memo:${target.id}`,
    owner: target.owner,
    title: target.title,
    body: target.body,
    contentSha256: computedHash,
  };

  const nextStore = {
    ...store,
    policyVersion: snapshot.policyVersion,
    memos: [...otherMemos, restoredItem].sort((a, b) => a.id.localeCompare(b.id)),
  };

  const priorAuditLines = existsSync(auditPath)
    ? readFileSync(auditPath, 'utf8').split(/\r?\n/u).filter(Boolean)
    : [];

  const auditEntry = {
    at: new Date().toISOString(),
    action: 'single_memo_restore',
    resourceId: `memo:${target.id}`,
    owner: target.owner,
    contentSha256: computedHash,
    verifiedPolicySha256: sha256,
    preservedMemoCount: otherMemos.length,
  };

  if (persist) {
    writeFileSync(storePath, `${JSON.stringify(nextStore, null, 2)}\n`, 'utf8');
    writeFileSync(auditPath, `${JSON.stringify(auditEntry)}\n`, { encoding: 'utf8', flag: 'a' });
  }

  return {
    restored: true,
    resourceId: restoredItem.resourceId,
    id: restoredItem.id,
    owner: restoredItem.owner,
    contentSha256: restoredItem.contentSha256,
    preservedMemoCount: otherMemos.length,
    auditEntryCount: priorAuditLines.length + 1,
  };
}
