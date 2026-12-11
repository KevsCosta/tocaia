// Parsers de log. Cada linha vira um evento normalizado:
// { ts, source: 'auth' | 'web', ip, user, action, ..., raw, line }

const MONTHS = { Jan: 0, Feb: 1, Mar: 2, Apr: 3, May: 4, Jun: 5, Jul: 6, Aug: 7, Sep: 8, Oct: 9, Nov: 10, Dec: 11 };
const DAY = 86_400_000;

// ------------------------------------------------------------------ auth.log (sshd, sudo, useradd)

const SYSLOG = /^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})\s+(\S+)\s+(.*)$/;
const ISO = /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+(\S+)\s+(.*)$/;
const PROC = /^([\w.\-/]+?)(?:\[(\d+)\])?:\s*(.*)$/;

const AUTH_MESSAGES = [
  [/^Failed (?:password|publickey|keyboard-interactive\/pam) for (invalid user )?(\S+) from (\S+) port \d+/,
    (m) => ({ action: 'ssh_fail', user: m[2], ip: m[3], invalidUser: Boolean(m[1]) })],
  [/^Invalid user (\S*) from (\S+)/,
    (m) => ({ action: 'ssh_invalid_user', user: m[1], ip: m[2] })],
  [/^Accepted (password|publickey|keyboard-interactive\/pam) for (\S+) from (\S+) port \d+/,
    (m) => ({ action: 'ssh_success', method: m[1], user: m[2], ip: m[3] })],
  [/^\s*(\S+) : (?:(\d+) incorrect password attempts? ; )?TTY=\S+ ; PWD=\S+ ; USER=(\S+) ; COMMAND=(.*)$/,
    (m) => ({ action: m[2] ? 'sudo_fail' : 'sudo', user: m[1], targetUser: m[3], command: m[4] })],
  [/^new user: name=([^,]+)/,
    (m) => ({ action: 'user_created', newUser: m[1] })],
];

/** Syslog clássico não tem ano: usa o ano de referência, voltando um se a data cair no futuro. */
function syslogTime(mon, day, hh, mm, ss, now) {
  const ref = new Date(now);
  let year = ref.getFullYear();
  let t = new Date(year, MONTHS[mon], Number(day), Number(hh), Number(mm), Number(ss)).getTime();
  if (t > now + 2 * DAY) t = new Date(--year, MONTHS[mon], Number(day), Number(hh), Number(mm), Number(ss)).getTime();
  return t;
}

export function parseAuthLine(line, { now = Date.now() } = {}) {
  let ts, host, rest;
  let m = SYSLOG.exec(line);
  if (m && m[1] in MONTHS) {
    ts = syslogTime(m[1], m[2], m[3], m[4], m[5], now);
    [host, rest] = [m[6], m[7]];
  } else if ((m = ISO.exec(line))) {
    ts = Date.parse(m[1]);
    [host, rest] = [m[2], m[3]];
  } else {
    return null;
  }
  if (Number.isNaN(ts)) return null;
  const p = PROC.exec(rest);
  if (!p) return null;
  const proc = p[1];
  const msg = p[3];
  const base = { ts, source: 'auth', host, proc, ip: null, user: null, action: 'other', raw: line };
  for (const [re, build] of AUTH_MESSAGES) {
    const hit = re.exec(msg);
    if (hit) return { ...base, ...build(hit) };
  }
  return base;
}

// ------------------------------------------------------------------ access.log (Nginx / Apache combined)

const QUOTED = '"((?:[^"\\\\]|\\\\.)*)"';
const COMBINED = new RegExp(`^(\\S+) \\S+ (\\S+) \\[([^\\]]+)\\] ${QUOTED} (\\d{3}) (\\d+|-)(?: ${QUOTED} ${QUOTED})?`);
const CLF_TIME = /^(\d{2})\/([A-Z][a-z]{2})\/(\d{4}):(\d{2}):(\d{2}):(\d{2}) ([+-])(\d{2})(\d{2})$/;
const unescape = (s) => (s ?? '').replace(/\\(.)/g, '$1');

export function parseClfTime(s) {
  const m = CLF_TIME.exec(s);
  if (!m || !(m[2] in MONTHS)) return NaN;
  const utc = Date.UTC(Number(m[3]), MONTHS[m[2]], Number(m[1]), Number(m[4]), Number(m[5]), Number(m[6]));
  const offset = (Number(m[8]) * 60 + Number(m[9])) * 60_000 * (m[7] === '+' ? 1 : -1);
  return utc - offset;
}

/** Decodifica %XX até duas vezes (atacantes costumam codificar em dobro) e normaliza '+'. */
export function decodeTarget(target) {
  let out = target.replace(/\+/g, ' ');
  for (let i = 0; i < 2; i++) {
    try {
      const next = decodeURIComponent(out);
      if (next === out) break;
      out = next;
    } catch {
      break;
    }
  }
  return out;
}

export function parseWebLine(line) {
  const m = COMBINED.exec(line);
  if (!m) return null;
  const ts = parseClfTime(m[3]);
  if (Number.isNaN(ts)) return null;
  const request = unescape(m[4]);
  const req = /^([A-Z]{3,10}) (\S+)(?: (HTTP\/[\d.]+))?$/.exec(request);
  const target = req ? req[2] : request;
  return {
    ts,
    source: 'web',
    ip: m[1],
    user: m[2] === '-' ? null : m[2],
    action: 'http',
    method: req ? req[1] : null,
    target,
    decoded: decodeTarget(target),
    status: Number(m[5]),
    bytes: m[6] === '-' ? 0 : Number(m[6]),
    referer: unescape(m[7]),
    ua: unescape(m[8]),
    raw: line,
  };
}

// ------------------------------------------------------------------ arquivo inteiro

/**
 * Lê um log (ou vários concatenados) e detecta o formato linha a linha.
 * @returns {{ events: object[], lines: number, unparsed: number }}
 */
export function parseLog(text, opts = {}) {
  const events = [];
  let lines = 0;
  let unparsed = 0;
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trimEnd();
    if (!line) continue;
    lines++;
    const ev = parseWebLine(line) ?? parseAuthLine(line, opts);
    if (ev) {
      ev.line = lines;
      events.push(ev);
    } else {
      unparsed++;
    }
  }
  events.sort((a, b) => a.ts - b.ts);
  return { events, lines, unparsed };
}
