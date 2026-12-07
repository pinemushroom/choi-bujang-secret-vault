import { readFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

function maskSecretLike(text) {
  return String(text ?? '')
    .replace(/(?:password|passwd|secret|token|apikey|api_key|key)\s*[:=]\s*\S+/giu, '[REDACTED]')
    .replace(/sb_(?:secret|publishable)_[A-Za-z0-9_-]+/gu, '[REDACTED]')
    .replace(/eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/gu, '[REDACTED]');
}

export async function readWebInjectionAlerts() {
  const fixturePath = fileURLToPath(new URL('../fixtures/web-injection.json', import.meta.url));
  const fixture = JSON.parse(await readFile(fixturePath, 'utf8'));
  const alerts = Array.isArray(fixture?.alerts) ? fixture.alerts : [];
  return alerts.map((alert) => ({
    timestamp: String(alert?.timestamp ?? ''),
    srcip: String(alert?.data?.srcip ?? ''),
    srcuser: String(alert?.data?.srcuser ?? ''),
    level: Number(alert?.rule?.level ?? 0),
    description: maskSecretLike(alert?.rule?.description ?? ''),
  }));
}

const isMain = process.argv[1] && resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url));
if (isMain) {
  const items = await readWebInjectionAlerts();
  for (const item of items) {
    console.log(JSON.stringify(item));
  }
}
