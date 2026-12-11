import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parseAuthLine, parseWebLine, parseLog, decodeTarget, parseClfTime } from '../src/parsers.js';

const NOW = new Date(2026, 11, 11, 12, 0, 0).getTime(); // 11/dez/2026, horário local

test('sshd: senha errada para usuário existente', () => {
  const e = parseAuthLine('Dec 10 03:14:07 srv sshd[812]: Failed password for root from 203.0.113.5 port 51234 ssh2', { now: NOW });
  assert.equal(e.action, 'ssh_fail');
  assert.equal(e.user, 'root');
  assert.equal(e.ip, '203.0.113.5');
  assert.equal(e.invalidUser, false);
  assert.equal(e.host, 'srv');
  assert.equal(new Date(e.ts).getFullYear(), 2026);
});

test('sshd: senha errada para usuário inexistente', () => {
  const e = parseAuthLine('Dec 10 03:14:07 srv sshd[812]: Failed password for invalid user admin from 198.51.100.9 port 2222 ssh2', { now: NOW });
  assert.equal(e.action, 'ssh_fail');
  assert.equal(e.user, 'admin');
  assert.equal(e.invalidUser, true);
});

test('sshd: login aceito com timestamp RFC 3339', () => {
  const e = parseAuthLine('2026-12-10T03:21:07.120934-03:00 srv sshd[99]: Accepted password for deploy from 203.0.113.45 port 40000 ssh2');
  assert.equal(e.action, 'ssh_success');
  assert.equal(e.method, 'password');
  assert.equal(e.ts, Date.parse('2026-12-10T06:21:07.120Z'));
});

test('syslog sem ano: data no futuro volta um ano', () => {
  const e = parseAuthLine('Dec 30 10:00:00 srv sshd[1]: Invalid user x from 192.0.2.1 port 1', { now: new Date(2027, 0, 2).getTime() });
  assert.equal(new Date(e.ts).getFullYear(), 2026);
});

test('sudo: comando e falha de senha', () => {
  const ok = parseAuthLine('Dec 10 03:22:00 srv sudo:   deploy : TTY=pts/1 ; PWD=/home/deploy ; USER=root ; COMMAND=/bin/bash', { now: NOW });
  assert.deepEqual([ok.action, ok.user, ok.targetUser, ok.command], ['sudo', 'deploy', 'root', '/bin/bash']);
  const bad = parseAuthLine('Dec 10 03:22:00 srv sudo:   deploy : 3 incorrect password attempts ; TTY=pts/1 ; PWD=/tmp ; USER=root ; COMMAND=/bin/su', { now: NOW });
  assert.equal(bad.action, 'sudo_fail');
});

test('useradd: conta nova', () => {
  const e = parseAuthLine('Dec 10 03:24:00 srv useradd[7]: new user: name=sysbackup, UID=1002, GID=1002, home=/home/sysbackup', { now: NOW });
  assert.equal(e.action, 'user_created');
  assert.equal(e.newUser, 'sysbackup');
});

test('linha de auth desconhecida vira evento "other", lixo vira null', () => {
  assert.equal(parseAuthLine('Dec 10 03:24:00 srv CRON[7]: pam_unix(cron:session): session opened', { now: NOW }).action, 'other');
  assert.equal(parseAuthLine('isso não é log'), null);
});

test('web: formato combined com aspas escapadas no User-Agent', () => {
  const e = parseWebLine('203.0.113.9 - - [10/Dec/2026:03:14:07 -0300] "GET /a?id=1%27%20OR%20%271%27=%271 HTTP/1.1" 200 512 "-" "Mozilla \\"x\\" 1.0"');
  assert.equal(e.ip, '203.0.113.9');
  assert.equal(e.method, 'GET');
  assert.equal(e.status, 200);
  assert.equal(e.decoded, "/a?id=1' OR '1'='1");
  assert.equal(e.ua, 'Mozilla "x" 1.0');
  assert.equal(e.ts, Date.parse('2026-12-10T06:14:07Z'));
});

test('web: requisição malformada ainda é lida', () => {
  const e = parseWebLine('192.0.2.1 - - [10/Dec/2026:03:14:07 +0000] "\\x16\\x03\\x01" 400 157 "-" "-"');
  assert.equal(e.method, null);
  assert.equal(e.status, 400);
});

test('decodeTarget desfaz codificação dupla e não quebra com % inválido', () => {
  assert.equal(decodeTarget('/x?q=%253Cscript%253E'), '/x?q=<script>');
  assert.equal(decodeTarget('/x?q=100%'), '/x?q=100%');
});

test('parseClfTime respeita o fuso', () => {
  assert.equal(parseClfTime('01/Jan/2026:00:00:00 +0200'), Date.parse('2025-12-31T22:00:00Z'));
});

test('parseLog mistura formatos, ordena por tempo e conta o que não leu', () => {
  const text = [
    '203.0.113.9 - - [10/Dec/2026:05:00:00 -0300] "GET / HTTP/1.1" 200 1 "-" "x"',
    '2026-12-10T04:00:00-03:00 srv sshd[1]: Invalid user a from 192.0.2.1 port 1',
    'linha quebrada',
    '',
  ].join('\n');
  const r = parseLog(text);
  assert.equal(r.lines, 3);
  assert.equal(r.unparsed, 1);
  assert.deepEqual(r.events.map((e) => e.source), ['auth', 'web']);
});
