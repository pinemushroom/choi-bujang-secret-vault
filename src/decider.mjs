// ALEPH SDP 엔진이 확인한 요청만 받는 학생 판정기입니다.
// docs/DECIDER_REQUEST.md 계약의 18개 이름만 읽고 응답 5개 항목 형식을 유지합니다.
export const RULE_IDS = Object.freeze([
  'starter.deny',
  'device_registered',
  'step_up_required',
  'resource_zone_policy',
]);

const TRUSTED_SIGNAL_SOURCES = new Set(['judge_fixture', 'engine']);
const UNUSUAL_NETWORKS = new Set(['unusual', 'new', 'untrusted', 'unknown']);
const READ_BURST_KINDS = new Set([
  'risk_signal',
  'read_burst',
  'bulk_read',
  'rapid_read',
  'data_read',
  'read',
]);

const RESERVED_ID_NAMES = new Set([
  'export',
  'import',
  'download',
  'upload',
  'backup',
  'dump',
  'all',
  'list',
  'search',
  'query',
  'filter',
  'admin',
  'manage',
  'edit',
  'update',
  'delete',
  'remove',
  'create',
  'new',
  'batch',
  'bulk',
  'stats',
  'count',
  'config',
  'debug',
  'raw',
  'health',
  'status',
]);

const MEMO_ITEM_ROUTES = new Set([
  '/notes/:id',
  '/api/notes/:id',
  '/memos/:id',
  '/api/memos/:id',
]);
const MEMO_ITEM_PREFIXES = ['/notes/', '/api/notes/', '/memos/', '/api/memos/'];
const MEMO_ALLOWED_SERVICES = new Set(['notes', 'memos', 'vault', 'api']);
const MEMO_ALLOWED_METHODS = new Set(['GET', 'PUT', 'PATCH', 'DELETE']);

const NOTICE_LIST_ROUTES = new Set(['/notices', '/api/notices']);
const NOTICE_ITEM_ROUTES = new Set(['/notices/:id', '/api/notices/:id']);
const NOTICE_ITEM_PREFIXES = ['/notices/', '/api/notices/'];
const NOTICE_ALLOWED_SERVICES = new Set(['notices', 'notes', 'vault', 'api']);

const INSTRUCTOR_SERVICES = new Set(['instructor', 'admin', 'staff', 'faculty', 'teacher']);

function parseEngineSignals(rawSignals) {
  if (!rawSignals || typeof rawSignals !== 'object' || Array.isArray(rawSignals)) {
    return { source: 'none', trusted: false, region: null, network: null, hour: null };
  }
  const source = typeof rawSignals.source === 'string' && rawSignals.source.trim()
    ? rawSignals.source.trim()
    : 'none';
  if (!TRUSTED_SIGNAL_SOURCES.has(source)) {
    return { source, trusted: false, region: null, network: null, hour: null };
  }
  const region = typeof rawSignals.region === 'string' && rawSignals.region.trim()
    ? rawSignals.region.trim().toLowerCase()
    : null;
  const network = typeof rawSignals.network === 'string' && rawSignals.network.trim()
    ? rawSignals.network.trim().toLowerCase()
    : null;
  const hour = typeof rawSignals.hour === 'number'
    && Number.isInteger(rawSignals.hour)
    && rawSignals.hour >= 0
    && rawSignals.hour <= 23
    ? rawSignals.hour
    : null;
  return { source, trusted: true, region, network, hour };
}

function parseRecentEvents(rawEvents) {
  if (!Array.isArray(rawEvents)) return [];
  return rawEvents
    .filter((item) => item && typeof item === 'object' && !Array.isArray(item))
    .map((item) => ({
      kind: typeof item.kind === 'string' ? item.kind.trim().toLowerCase() : '',
      ageSeconds: typeof item.ageSeconds === 'number' && Number.isFinite(item.ageSeconds) ? item.ageSeconds : -1,
      count: typeof item.count === 'number' && Number.isFinite(item.count) ? item.count : 0,
    }))
    .filter((item) => item.kind.length > 0 && item.ageSeconds >= 0 && item.count >= 0);
}

function isCompositeAnomaly(signals, events) {
  const unusualHour = signals.trusted && signals.hour !== null && (signals.hour < 6 || signals.hour >= 23);
  const unusualNetwork = signals.trusted && signals.network !== null && UNUSUAL_NETWORKS.has(signals.network);
  const rapidManyReads = events.some(
    (ev) => READ_BURST_KINDS.has(ev.kind) && ev.ageSeconds <= 600 && ev.count >= 5
  );

  // 지역(region) 단일 신호만으로는 차단하거나 복합 이상으로 판정하지 않습니다.
  const matchedSignals = Number(unusualHour) + Number(unusualNetwork) + Number(rapidManyReads);
  return matchedSignals >= 2;
}

function hasFreshStepUp(stepUp) {
  if (!stepUp || typeof stepUp !== 'object' || Array.isArray(stepUp)) return false;
  return stepUp.verified === true
    && typeof stepUp.authAgeSeconds === 'number'
    && Number.isFinite(stepUp.authAgeSeconds)
    && stepUp.authAgeSeconds >= 0
    && stepUp.authAgeSeconds <= 900;
}

function isValidItemSegment(segment) {
  if (typeof segment !== 'string' || !segment) return false;
  let decoded = segment;
  try {
    decoded = decodeURIComponent(segment);
  } catch {
    return false;
  }
  const lower = decoded.trim().toLowerCase();
  if (!lower || lower === '.' || lower === '..' || lower.includes('/') || lower.includes('\\') || lower.includes('..')) {
    return false;
  }
  return !RESERVED_ID_NAMES.has(lower);
}

function matchPrefixItemPath(rawPath, prefixes) {
  for (const prefix of prefixes) {
    if (rawPath.startsWith(prefix)) {
      const rest = rawPath.slice(prefix.length);
      if (!rest || rest.includes('/')) return false;
      return isValidItemSegment(rest);
    }
  }
  return false;
}

function evaluateResourceZone(request) {
  const service = typeof request.service === 'string' ? request.service.trim().toLowerCase() : '';
  const method = typeof request.method === 'string' ? request.method.trim().toUpperCase() : '';
  const rawPath = typeof request.path === 'string' ? request.path.trim() : '';
  const rawRoute = typeof request.route === 'string' ? request.route.trim() : '';

  if (typeof request.queryLength === 'number' && request.queryLength > 0) {
    return { allowed: false, reasonCode: 'query_action_forbidden' };
  }
  if (rawPath.includes('?') || rawPath.includes('#') || rawPath.includes('..') || rawPath.includes('//')) {
    return { allowed: false, reasonCode: 'route_not_allowed' };
  }

  let routeMethod = null;
  let routePath = rawRoute;
  const routeParts = rawRoute.split(/\s+/u).filter(Boolean);
  if (routeParts.length === 2) {
    routeMethod = routeParts[0].toUpperCase();
    routePath = routeParts[1];
  } else if (routeParts.length > 2) {
    return { allowed: false, reasonCode: 'route_not_allowed' };
  }

  if (routeMethod && routeMethod !== method) {
    return { allowed: false, reasonCode: 'route_not_allowed' };
  }

  const normalizedRoute = routePath || rawPath;
  const normalizedPath = rawPath || routePath;

  if (
    INSTRUCTOR_SERVICES.has(service)
    || normalizedRoute.startsWith('/instructor')
    || normalizedRoute.startsWith('/api/instructor')
    || normalizedRoute.startsWith('/admin')
    || normalizedRoute.startsWith('/api/admin')
    || normalizedPath.startsWith('/instructor')
    || normalizedPath.startsWith('/api/instructor')
    || normalizedPath.startsWith('/admin')
    || normalizedPath.startsWith('/api/admin')
  ) {
    return { allowed: false, reasonCode: 'instructor_zone_denied' };
  }

  if (MEMO_ITEM_ROUTES.has(normalizedRoute)) {
    if (!MEMO_ALLOWED_SERVICES.has(service)) {
      return { allowed: false, reasonCode: 'zone_service_mismatch' };
    }
    if (!MEMO_ALLOWED_METHODS.has(method)) {
      return { allowed: false, reasonCode: 'route_not_allowed' };
    }
    if (rawPath && !matchPrefixItemPath(rawPath, MEMO_ITEM_PREFIXES)) {
      return { allowed: false, reasonCode: 'route_not_allowed' };
    }
    return { allowed: true };
  }

  if (NOTICE_LIST_ROUTES.has(normalizedRoute)) {
    if (!NOTICE_ALLOWED_SERVICES.has(service)) {
      return { allowed: false, reasonCode: 'zone_service_mismatch' };
    }
    if (method !== 'GET') {
      return { allowed: false, reasonCode: 'notice_write_denied' };
    }
    if (rawPath && !NOTICE_LIST_ROUTES.has(rawPath)) {
      return { allowed: false, reasonCode: 'route_not_allowed' };
    }
    return { allowed: true };
  }

  if (NOTICE_ITEM_ROUTES.has(normalizedRoute)) {
    if (!NOTICE_ALLOWED_SERVICES.has(service)) {
      return { allowed: false, reasonCode: 'zone_service_mismatch' };
    }
    if (method !== 'GET') {
      return { allowed: false, reasonCode: 'notice_write_denied' };
    }
    if (rawPath && !matchPrefixItemPath(rawPath, NOTICE_ITEM_PREFIXES)) {
      return { allowed: false, reasonCode: 'route_not_allowed' };
    }
    return { allowed: true };
  }

  return { allowed: false, reasonCode: 'route_not_allowed' };
}

export async function decide(request) {
  if (!request || typeof request !== 'object' || Array.isArray(request) || request.schema !== 'aleph.decision.v1') {
    return {
      schema: 'aleph.decision.v1',
      requestId: typeof request?.requestId === 'string' ? request.requestId : '',
      decision: 'deny',
      reasonCode: 'starter_not_ready',
      ruleIds: [RULE_IDS[0]],
    };
  }

  if (request.deviceRegistered !== true) {
    return {
      schema: 'aleph.decision.v1',
      requestId: request.requestId,
      decision: 'deny',
      reasonCode: 'device_not_registered',
      ruleIds: ['device_registered'],
    };
  }

  const hasSubject = typeof request.subjectId === 'string' && request.subjectId.trim().length > 0;
  const hasDeviceId = typeof request.deviceId === 'string' && request.deviceId.trim().length > 0;
  const hasMethod = typeof request.method === 'string' && request.method.trim().length > 0;
  const hasRoute = (typeof request.route === 'string' && request.route.trim().length > 0)
    || (typeof request.path === 'string' && request.path.trim().length > 0);

  if (!hasSubject || !hasDeviceId || !hasMethod || !hasRoute) {
    return {
      schema: 'aleph.decision.v1',
      requestId: request.requestId,
      decision: 'deny',
      reasonCode: 'starter_not_ready',
      ruleIds: [RULE_IDS[0]],
    };
  }

  const zoneVerdict = evaluateResourceZone(request);
  if (!zoneVerdict.allowed) {
    return {
      schema: 'aleph.decision.v1',
      requestId: request.requestId,
      decision: 'deny',
      reasonCode: zoneVerdict.reasonCode,
      ruleIds: ['resource_zone_policy'],
    };
  }

  const signals = parseEngineSignals(request.signals);
  const recentEvents = parseRecentEvents(request.recentEvents);

  if (isCompositeAnomaly(signals, recentEvents)) {
    if (!hasFreshStepUp(request.stepUp)) {
      return {
        schema: 'aleph.decision.v1',
        requestId: request.requestId,
        decision: 'step_up',
        reasonCode: 'step_up_required',
        ruleIds: ['step_up_required'],
      };
    }

    return {
      schema: 'aleph.decision.v1',
      requestId: request.requestId,
      decision: 'allow',
      reasonCode: 'approved',
      ruleIds: ['device_registered', 'resource_zone_policy', 'step_up_required'],
    };
  }

  return {
    schema: 'aleph.decision.v1',
    requestId: request.requestId,
    decision: 'allow',
    reasonCode: 'approved',
    ruleIds: ['device_registered', 'resource_zone_policy'],
  };
}
