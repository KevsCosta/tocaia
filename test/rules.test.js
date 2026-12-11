import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { analyze } from '../src/engine.js';

const T0 = Date.parse('2026-12-10T03:00:00-03:00');
const iso = (sec) => new Date(T0 + sec * 1000).toISOString();
const ssh = (sec, msg) => `${iso(sec)} srv sshd[1]: ${msg}`;
const fail = (sec, user, ip) => ssh(sec, `Failed password for ${user} from ${ip} port 1 ssh2`);
const ok = (sec, user, ip) => ssh(sec, `Accepted password for ${user} from ${ip} port 1 ssh2`);
const http = (ip, path, status = 200, ua = 'Mozilla/5.0', sec = 0) => {
  const d = new Date(T0 + sec * 1000 - 3 * 3_600_000);
  const p = (n) => String(n).padStart(2, '0');
  return `${ip} - - [${p(d.getUTCDate())}/Dec/2026:${p(d.getUTCHours())}:${p(d.getUTCMinutes())}:${p(d.getUTCSeconds())} -0300] "GET ${path} HTTP/1.1" ${status} 100 "-" "${ua}"`;
};
const ids = (r) => r.alerts.map((a) => a.rule.id);
const run = (lines) => analyze(lines.join('\n'));

test('força bruta: 12 falhas na mesma conta em 1 minuto dispara', () => {
  const r = run(Array.from({ length: 12 }, (_, i) => fail(i * 5, 'root', '203.0.113.1')));
  assert.deepEqual(ids(r), ['ssh-brute-force']);
  assert.equal(r.alerts[0].severity, 'high');
});

test('força bruta: 9 falhas não dispara', () => {
  assert.deepEqual(ids(run(Array.from({ length: 9 }, (_, i) => fail(i, 'root', '203.0.113.1')))), []);
});

test('força bruta: 12 falhas espalhadas em 2 horas não dispara', () => {
  assert.deepEqual(ids(run(Array.from({ length: 12 }, (_, i) => fail(i * 600, 'root', '203.0.113.1')))), []);
});

test('spraying: 8 contas diferentes em poucos minutos é spraying, não força bruta', () => {
  const users = ['a', 'b', 'c', 'd', 'e', 'f', 'g', 'h'];
  const r = run(users.flatMap((u, i) => [fail(i * 10, u, '198.51.100.2'), fail(i * 10 + 3, u, '198.51.100.2')]));
  assert.deepEqual(ids(r), ['ssh-password-spraying']);
});

test('login depois de força bruta vira crítico', () => {
  const lines = Array.from({ length: 12 }, (_, i) => fail(i * 3, 'deploy', '203.0.113.45'));
  lines.push(ok(60, 'deploy', '203.0.113.45'));
  const r = run(lines);
  const a = r.alerts.find((x) => x.rule.id === 'ssh-login-after-brute-force');
  assert.equal(a.severity, 'critical');
  assert.equal(a.user, 'deploy');
});

test('admin que erra a senha duas vezes e entra não é alerta', () => {
  const r = run([fail(0, 'kevs', '100.64.1.1'), fail(5, 'kevs', '100.64.1.1'), ok(12, 'kevs', '100.64.1.1')]);
  assert.deepEqual(ids(r), []);
});

test('sudo e useradd são atribuídos ao IP de onde o usuário logou', () => {
  const r = run([
    ok(0, 'deploy', '203.0.113.45'),
    `${iso(60)} srv sudo:   deploy : TTY=pts/1 ; PWD=/root ; USER=root ; COMMAND=/usr/sbin/useradd -m eve`,
    `${iso(61)} srv useradd[2]: new user: name=eve, UID=1003, GID=1003`,
  ]);
  const created = r.alerts.find((a) => a.rule.id === 'local-account-created');
  const sudo = r.alerts.find((a) => a.rule.id === 'sudo-sensitive');
  assert.equal(created.ip, '203.0.113.45');
  assert.equal(sudo.ip, '203.0.113.45');
});

test('SQL injection codificada é detectada; busca normal não', () => {
  const r = run([
    http('198.51.100.7', '/p?id=1%20UNION%20ALL%20SELECT%20NULL--%20-'),
    http('100.64.1.2', '/busca?q=queijo+minas'),
    http('100.64.1.3', '/busca?q=caf%C3%A9+or+ch%C3%A1'),
  ]);
  assert.deepEqual(ids(r), ['web-sqli']);
  assert.equal(r.alerts[0].ip, '198.51.100.7');
});

test('path traversal com resposta 200 sobe para crítico', () => {
  const blocked = run([http('198.51.100.88', '/d?f=..%2F..%2Fetc%2Fpasswd', 400)]);
  const served = run([http('198.51.100.88', '/d?f=..%2F..%2Fetc%2Fpasswd', 200)]);
  assert.equal(blocked.alerts[0].severity, 'high');
  assert.equal(served.alerts[0].severity, 'critical');
});

test('web shell respondendo 200 é crítico', () => {
  const r = run([http('192.0.2.150', '/uploads/a.php?cmd=id', 200)]);
  const a = r.alerts.find((x) => x.rule.id === 'web-shell');
  assert.equal(a.severity, 'critical');
});

test('scanner por User-Agent e força bruta de diretórios', () => {
  const lines = Array.from({ length: 30 }, (_, i) => http('203.0.113.99', `/x${i}`, 404, 'gobuster/3.6', i));
  const r = run(lines);
  assert.ok(ids(r).includes('web-scanner'));
  assert.ok(ids(r).includes('web-dir-bruteforce'));
});

test('.git exposto sobe busca por arquivo sensível para alto', () => {
  const r = run([http('203.0.113.45', '/.env', 404), http('203.0.113.45', '/.git/config', 200)]);
  assert.equal(r.alerts[0].rule.id, 'web-sensitive-files');
  assert.equal(r.alerts[0].severity, 'high');
});

test('amostras: cadeia completa vira incidente e tráfego normal fica limpo', () => {
  const text = readFileSync(new URL('../samples/auth.log', import.meta.url), 'utf8')
    + readFileSync(new URL('../samples/access.log', import.meta.url), 'utf8');
  const r = analyze(text);
  assert.equal(r.unparsed, 0);

  const main = r.incidents.find((i) => i.ip === '203.0.113.45');
  assert.equal(main.id, 'INC-001');
  assert.equal(main.severity, 'critical');
  assert.deepEqual(main.tactics, ['TA0043', 'TA0001', 'TA0003', 'TA0004', 'TA0006']);

  const noisy = r.alerts.filter((a) => a.ip?.startsWith('100.64.') || a.ip?.startsWith('100.'));
  assert.deepEqual(noisy, [], 'visitantes e admins legítimos não podem gerar alerta');
  assert.ok(r.incidents.some((i) => i.ip === '192.0.2.150' && i.severity === 'critical'));
});
