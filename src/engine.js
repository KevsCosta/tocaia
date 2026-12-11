// Motor: parse → regras → atribuição → incidentes → estatísticas.
import { parseLog } from './parsers.js';
import { RULES, SEVERITIES } from './rules.js';
import { TECHNIQUES, TACTICS, tacticOf, tacticOrder } from './mitre.js';

const SEV_WEIGHT = { critical: 40, high: 20, medium: 8, low: 3 };
const ATTRIBUTION_WINDOW = 12 * 3_600_000;
const EVIDENCE_LIMIT = 8;

export const worst = (sevs) => SEVERITIES.find((s) => sevs.includes(s)) ?? 'low';

function buildContext(events) {
  const byIp = new Map();
  for (const e of events) {
    if (!e.ip) continue;
    if (!byIp.has(e.ip)) byIp.set(e.ip, []);
    byIp.get(e.ip).push(e);
  }
  return { events, byIp };
}

/**
 * Alertas por usuário (sudo, useradd) não têm IP. Liga cada um ao último login SSH
 * aceito daquele usuário. Para useradd, olha quem rodou o sudo useradd logo antes.
 */
function attribute(alerts, events) {
  const logins = events.filter((e) => e.action === 'ssh_success');
  const sudos = events.filter((e) => e.action === 'sudo');
  const loginBefore = (user, ts) =>
    logins.filter((l) => l.user === user && l.ts <= ts && ts - l.ts <= ATTRIBUTION_WINDOW).at(-1);

  for (const a of alerts) {
    if (a.ip) continue;
    const ev = a.events[0];
    let actor = a.rule.id === 'local-account-created'
      ? sudos.filter((s) => /useradd|adduser/.test(s.command) && s.command.includes(a.user) && Math.abs(ev.ts - s.ts) <= 5 * 60_000).at(-1)?.user
      : a.user;
    const login = actor && loginBefore(actor, ev.ts);
    if (login) {
      a.ip = login.ip;
      a.attributedVia = `${login.user} logou de ${login.ip}`;
    }
  }
}

/** Agrupa alertas por IP. Vira incidente se cobre 2+ táticas ou tem algo crítico. */
function buildIncidents(alerts) {
  const byIp = Map.groupBy(alerts.filter((a) => a.ip), (a) => a.ip);
  const incidents = [];
  for (const [ip, list] of byIp) {
    const tactics = [...new Set(list.flatMap((a) => a.rule.mitre.map(tacticOf)))].sort((x, y) => tacticOrder(x) - tacticOrder(y));
    const severity = worst(list.map((a) => a.severity));
    if (tactics.length < 2 && severity !== 'critical') continue;
    const steps = [...list].sort((a, b) => a.first - b.first);
    incidents.push({
      ip,
      severity: tactics.length >= 3 ? 'critical' : severity,
      tactics,
      steps,
      first: steps[0].first,
      last: Math.max(...steps.map((s) => s.last)),
    });
  }
  incidents.sort((a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity) || b.tactics.length - a.tactics.length || a.first - b.first);
  incidents.forEach((inc, i) => { inc.id = `INC-${String(i + 1).padStart(3, '0')}`; });
  return incidents;
}

function niceBucket(spanMs) {
  const steps = [1, 5, 10, 15, 30, 60, 120, 360, 720, 1440].map((m) => m * 60_000);
  return steps.find((s) => spanMs / s <= 72) ?? steps.at(-1);
}

function timeline(events, alerts) {
  if (!events.length) return { bucketMs: 60_000, buckets: [] };
  const start = events[0].ts;
  const end = events.at(-1).ts;
  const bucketMs = niceBucket(end - start || 1);
  const origin = Math.floor(start / bucketMs) * bucketMs;
  const n = Math.floor((end - origin) / bucketMs) + 1;
  const buckets = Array.from({ length: n }, (_, i) => ({ ts: origin + i * bucketMs, events: 0, alerts: 0, worst: null }));
  for (const e of events) buckets[Math.floor((e.ts - origin) / bucketMs)].events++;
  for (const a of alerts) {
    for (const e of a.events) {
      const b = buckets[Math.floor((e.ts - origin) / bucketMs)];
      if (!b) continue;
      b.alerts++;
      b.worst = worst([b.worst, a.severity].filter(Boolean));
    }
  }
  return { bucketMs, buckets };
}

export function analyze(text, opts = {}) {
  const t0 = performance.now();
  const { events, lines, unparsed } = parseLog(text, opts);
  const ctx = buildContext(events);

  const alerts = [];
  for (const rule of RULES) {
    for (const f of rule.detect(ctx)) {
      const evs = [...f.events].sort((a, b) => a.ts - b.ts);
      alerts.push({
        id: `${rule.id}:${f.subject}`,
        rule,
        severity: f.severity ?? rule.severity,
        subject: f.subject,
        ip: f.ip ?? null,
        user: f.user ?? null,
        count: f.count,
        first: evs[0].ts,
        last: evs.at(-1).ts,
        details: f.details,
        events: evs,
        evidence: evs.slice(0, EVIDENCE_LIMIT),
      });
    }
  }
  attribute(alerts, events);
  alerts.sort((a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity) || a.first - b.first);

  const incidents = buildIncidents(alerts);

  const ips = new Map();
  for (const [ip, evs] of ctx.byIp) ips.set(ip, { ip, events: evs.length, alerts: 0, score: 0, sources: new Set(evs.map((e) => e.source)) });
  for (const a of alerts) {
    const row = a.ip && ips.get(a.ip);
    if (!row) continue;
    row.alerts++;
    row.score = Math.min(100, row.score + SEV_WEIGHT[a.severity]);
  }
  const topIps = [...ips.values()].filter((r) => r.alerts).sort((a, b) => b.score - a.score || b.events - a.events);

  const techniques = {};
  for (const a of alerts) for (const t of a.rule.mitre) techniques[t] = (techniques[t] ?? 0) + 1;

  return {
    lines,
    unparsed,
    events,
    alerts,
    incidents,
    topIps,
    techniques,
    stats: {
      events: events.length,
      auth: events.filter((e) => e.source === 'auth').length,
      web: events.filter((e) => e.source === 'web').length,
      ips: ctx.byIp.size,
      first: events[0]?.ts ?? null,
      last: events.at(-1)?.ts ?? null,
      bySeverity: Object.fromEntries(SEVERITIES.map((s) => [s, alerts.filter((a) => a.severity === s).length])),
      ms: performance.now() - t0,
    },
    timeline: timeline(events, alerts),
  };
}

export { TACTICS, TECHNIQUES };
