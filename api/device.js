import { createHash, randomUUID } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { decide } from '../src/decider.mjs';
import { createLoginVerifier } from '../src/verify-login.mjs';

const config = JSON.parse(readFileSync(new URL('../aleph.config.json', import.meta.url), 'utf8'));
const DEVICE_ID_RE = /^[0-9a-f]{16}$/u;
const EMPTY_QUERY_SHA256 = createHash('sha256').update('').digest('hex');
const DEFAULT_REGISTRY_PATH = resolve('/tmp', 'aleph-step11-approved-devices.json');

const FORBIDDEN_CLIENT_FIELDS = [
  'role',
  'decision',
  'deviceRegistered',
  'ruleIds',
  'approved',
  'subjectId',
];

let cachedVerifier = null;
function getVerifier() {
  if (!cachedVerifier) {
    cachedVerifier = createLoginVerifier({
      config,
      supabaseSecretKey: (process.env.SUPABASE_SECRET_KEY || '').trim(),
    });
  }
  return cachedVerifier;
}

const memoryRegistry = new Map();

function readDiskRegistry(registryPath) {
  try {
    if (!registryPath || !existsSync(registryPath)) return {};
    const parsed = JSON.parse(readFileSync(registryPath, 'utf8'));
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : {};
  } catch {
    return {};
  }
}

function writeDiskRegistry(registryPath, obj) {
  try {
    if (!registryPath) return;
    mkdirSync(dirname(registryPath), { recursive: true });
    writeFileSync(registryPath, `${JSON.stringify(obj, null, 2)}\n`, 'utf8');
  } catch {
    // 읽기 전용 환경에서는 메모리 레지스트리로 계속 동작합니다.
  }
}

function isRegisteredInStore(registryPath, key) {
  if (memoryRegistry.has(key)) return memoryRegistry.get(key) === true;
  const disk = readDiskRegistry(registryPath);
  const val = disk[key] === true;
  memoryRegistry.set(key, val);
  return val;
}

function setRegisteredInStore(registryPath, key, value) {
  const boolVal = value === true;
  memoryRegistry.set(key, boolVal);
  const disk = readDiskRegistry(registryPath);
  if (boolVal) {
    disk[key] = true;
  } else {
    delete disk[key];
  }
  writeDiskRegistry(registryPath, disk);
}

async function parseBody(req) {
  if (req.body && typeof req.body === 'object') return req.body;
  if (typeof req.body === 'string' && req.body.trim()) return JSON.parse(req.body);
  const chunks = [];
  for await (const chunk of req) chunks.push(chunk);
  const raw = Buffer.concat(chunks).toString('utf8').trim();
  return raw ? JSON.parse(raw) : {};
}

function deriveSubjectId(userId) {
  const issuer = config.identityProvider?.issuer || 'vault';
  const digest = createHash('sha256')
    .update(`aleph-subject-v1:${issuer}:${String(userId).toLowerCase()}`)
    .digest('hex')
    .slice(0, 24);
  return `sub_${digest}`;
}

function derivePublicDeviceId(subjectId, rawClientId, userAgent) {
  const cleaned = typeof rawClientId === 'string' ? rawClientId.trim().toLowerCase() : '';
  const seed = DEVICE_ID_RE.test(cleaned)
    ? `session:${cleaned}`
    : `ua:${String(userAgent || 'browser').slice(0, 160)}`;
  return createHash('sha256')
    .update(`aleph-device-v1:${subjectId}:${seed}`)
    .digest('hex')
    .slice(0, 16);
}

function buildDecisionRequest({ subjectId, deviceId, deviceRegistered, at }) {
  return {
    schema: 'aleph.decision.v1',
    requestId: randomUUID(),
    classId: 'class_vault',
    projectId: 'choi-bujang-secret-vault',
    subjectId,
    deviceId,
    service: 'vault',
    method: 'GET',
    path: `/notes/device-${deviceId}`,
    route: 'GET /notes/:id',
    queryLength: 0,
    querySha256: EMPTY_QUERY_SHA256,
    at,
    policyRevision: 1,
    deviceRegistered,
    stepUp: { verified: false, authAgeSeconds: null },
    recentEvents: [],
    signals: {
      source: 'none',
      region: 'unknown',
      network: 'unknown',
      hour: new Date(at).getUTCHours(),
    },
  };
}

export function createDeviceHandler({
  verifyAuth = null,
  deciderFn = decide,
  registryPath = DEFAULT_REGISTRY_PATH,
} = {}) {
  return async function handler(req, res) {
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Resource-Zone', 'device');

    if (req.method !== 'GET' && req.method !== 'POST') {
      res.setHeader('Allow', 'GET, POST');
      return res.status(405).json({ error: 'Method Not Allowed', reason: 'method_not_allowed' });
    }

    let verifiedUser = null;
    try {
      const verifier = verifyAuth || getVerifier();
      verifiedUser = await verifier(req.headers?.authorization || '');
    } catch {
      return res.status(500).json({ error: '인증 검증기 초기화에 실패했습니다.', reason: 'verifier_error' });
    }

    const rawUserId = typeof verifiedUser?.userId === 'string' ? verifiedUser.userId.trim() : '';
    if (!verifiedUser || !rawUserId) {
      return res.status(401).json({ error: '로그인이 필요합니다.', reason: 'unauthenticated' });
    }

    let payload = {};
    if (req.method === 'POST') {
      try {
        payload = await parseBody(req);
      } catch {
        return res.status(400).json({ error: '잘못된 JSON 요청입니다.', reason: 'invalid_json' });
      }
      if (payload && typeof payload === 'object') {
        for (const forbidden of FORBIDDEN_CLIENT_FIELDS) {
          if (Object.prototype.hasOwnProperty.call(payload, forbidden)) {
            return res.status(403).json({
              error: `클라이언트 요청의 ${forbidden} 필드는 허용되지 않습니다.`,
              reason: 'client_override_rejected',
            });
          }
        }
      }
    }

    const subjectId = deriveSubjectId(rawUserId);
    const rawHeaderDeviceId = req.headers?.['x-device-id'];
    const rawBodyDeviceId = payload?.deviceId;
    const rawClientDeviceId = typeof rawBodyDeviceId === 'string' && rawBodyDeviceId.trim()
      ? rawBodyDeviceId
      : rawHeaderDeviceId;

    if (rawClientDeviceId !== undefined && rawClientDeviceId !== null && String(rawClientDeviceId).trim() !== '') {
      if (!DEVICE_ID_RE.test(String(rawClientDeviceId).trim().toLowerCase())) {
        return res.status(400).json({
          error: '기기 식별자는 16자리 소문자 16진수여야 합니다.',
          reason: 'invalid_device_id',
        });
      }
    }

    const deviceId = derivePublicDeviceId(subjectId, rawClientDeviceId, req.headers?.['user-agent']);
    const storeKey = `${subjectId}:${deviceId}`;

    if (req.method === 'POST') {
      const action = typeof payload?.action === 'string' ? payload.action.trim().toLowerCase() : 'approve';
      if (action === 'approve') {
        setRegisteredInStore(registryPath, storeKey, true);
      } else if (action === 'revoke') {
        setRegisteredInStore(registryPath, storeKey, false);
      } else {
        return res.status(400).json({
          error: '지원하지 않는 기기 승인 요청 동작입니다.',
          reason: 'invalid_device_action',
        });
      }
    }

    const deviceRegistered = isRegisteredInStore(registryPath, storeKey);
    const checkedAt = new Date().toISOString();
    const decisionReq = buildDecisionRequest({
      subjectId,
      deviceId,
      deviceRegistered,
      at: checkedAt,
    });
    const verdict = await deciderFn(decisionReq);
    const approved = deviceRegistered === true && verdict?.decision === 'allow';

    return res.status(200).json({
      authenticated: true,
      approved,
      deviceRegistered,
      deviceId,
      checkedAt,
      storagePolicy: 'no_browser_storage',
      decider: {
        schema: verdict.schema,
        requestId: verdict.requestId,
        decision: verdict.decision,
        reasonCode: verdict.reasonCode,
        ruleIds: verdict.ruleIds,
      },
      message: approved
        ? '서버와 판정기가 등록 기기로 확인했습니다. 보호된 자료실을 열 수 있습니다.'
        : '미등록 기기입니다. 서버와 판정기의 기기 승인 확인 전까지 보호 자료를 표시하지 않습니다.',
    });
  };
}

export default createDeviceHandler();
