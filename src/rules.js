// Regras de detecção. Cada regra recebe o contexto (eventos já indexados)
// e devolve "achados": { subject, ip, user, count, events, details, severity? }.

const MIN = 60_000;

export const SEVERITIES = ['critical', 'high', 'medium', 'low'];
export const SEVERITY_LABEL = { critical: 'CRÍTICO', high: 'ALTO', medium: 'MÉDIO', low: 'BAIXO' };

// ------------------------------------------------------------------ utilitários

/** Maior quantidade de eventos (ordenados por ts) dentro de uma janela deslizante. */
export function peakInWindow(events, windowMs) {
  let best = 0;
  for (let i = 0, j = 0; i < events.length; i++) {
    while (events[i].ts - events[j].ts > windowMs) j++;
    best = Math.max(best, i - j + 1);
  }
  return best;
}

/** Maior número de usuários distintos tentados dentro de uma janela deslizante. */
function peakDistinctUsers(events, windowMs) {
  const counts = new Map();
  let best = 0;
  for (let i = 0, j = 0; i < events.length; i++) {
    counts.set(events[i].user, (counts.get(events[i].user) ?? 0) + 1);
    while (events[i].ts - events[j].ts > windowMs) {
      const u = events[j++].user;
      const left = counts.get(u) - 1;
      if (left) counts.set(u, left);
      else counts.delete(u);
    }
    best = Math.max(best, counts.size);
  }
  return best;
}

const distinct = (arr) => [...new Set(arr.filter(Boolean))];

function perIp(ctx, filter, build) {
  const out = [];
  for (const [ip, evs] of ctx.byIp) {
    const hits = evs.filter(filter);
    if (hits.length) {
      const f = build(hits, ip);
      if (f) out.push({ subject: ip, ip, count: hits.length, events: hits, ...f });
    }
  }
  return out;
}

const matchWeb = (re) => (ctx) =>
  perIp(ctx, (e) => e.source === 'web' && re.test(e.decoded), (hits) => {
    const ok = hits.filter((e) => e.status >= 200 && e.status < 300).length;
    return { details: `${hits.length} requisições suspeitas${ok ? `, ${ok} com resposta 2xx` : ''}`, ok };
  });

// ------------------------------------------------------------------ padrões

const SQLI = /(\bunion\b[\s\S]{0,40}\bselect\b|'\s*(or|and)\s*'?\w*'?\s*=\s*'?\w|\b(or|and)\s+\d+\s*=\s*\d+|\bsleep\s*\(\s*\d|\bbenchmark\s*\(|\bwaitfor\s+delay\b|information_schema|;\s*drop\s+table|\bextractvalue\s*\(|\bupdatexml\s*\()/i;
const XSS = /(<\s*script|javascript:|\bon(error|load|mouseover|focus)\s*=|<\s*svg[^>]*\bon\w+\s*=|<\s*img[^>]*\bon\w+\s*=|document\.cookie|\balert\s*\()/i;
const TRAVERSAL = /(\.\.[/\\]|\/etc\/(passwd|shadow|hosts)\b|\/proc\/self\/|c:\\windows\\|win\.ini|boot\.ini)/i;
const CMD_INJECTION = /([;|`]|\$\(|&&)\s*(cat|id|whoami|uname|wget|curl|nc|ncat|bash|sh|python3?|perl|chmod|rm)\b/i;
const SHELL_PARAM = /[?&](cmd|exec|command|execute|shell)=/i;
const WEBSHELL_PATH = /(\/(uploads?|images?|img|tmp|files|media)\/[^?#]*\.(php\d?|phtml|jsp|aspx?)(\?|$)|\/(shell|c99|r57|wso|b374k|cmd)\.php)/i;
const SCANNER_UA = /(sqlmap|nikto|nmap|masscan|zgrab|gobuster|dirbuster|\bdirb\b|wfuzz|ffuf|nuclei|acunetix|nessus|openvas|wpscan|feroxbuster|whatweb|hydra)/i;
const SENSITIVE = /(\/\.env\b|\/\.git\/|\/\.svn\/|\/\.htpasswd|\/\.aws\/|\/\.ssh\/|id_rsa|wp-config\.php|\/phpmyadmin|\/server-status|\/backup\.(zip|tar|tgz|gz|sql)|\.sql(\.gz)?$|\/\.ds_store)/i;
const SUDO_SENSITIVE = /(\/bin\/(ba|z|da)?sh\b|\bsu\b|\bpasswd\b|\/etc\/(shadow|sudoers)|\bvisudo\b|\buseradd\b|\busermod\b|chmod\s+[+u]?[0-7]*s|\bnc\b|\bncat\b)/i;

// ------------------------------------------------------------------ regras

export const RULES = [
  {
    id: 'ssh-brute-force',
    title: 'Força bruta em SSH',
    severity: 'high',
    mitre: ['T1110.001'],
    description: '10 ou mais falhas do mesmo IP em 5 minutos, martelando a mesma conta (10+ falhas nela).',
    detect: (ctx) => perIp(ctx, (e) => e.action === 'ssh_fail', (hits) => {
      const peak = peakInWindow(hits, 5 * MIN);
      const perUser = Map.groupBy(hits, (e) => e.user);
      const hammered = Math.max(...[...perUser.values()].map((v) => v.length));
      if (peak < 10 || hammered < 10) return null;
      const users = distinct(hits.map((e) => e.user));
      return { details: `${hits.length} falhas, pico de ${peak} em 5 min. Contas: ${users.slice(0, 5).join(', ')}${users.length > 5 ? '…' : ''}` };
    }),
  },
  {
    id: 'ssh-password-spraying',
    title: 'Password spraying em SSH',
    severity: 'high',
    mitre: ['T1110.003'],
    description: '6 ou mais contas diferentes tentadas pelo mesmo IP em 10 minutos.',
    detect: (ctx) => perIp(ctx, (e) => e.action === 'ssh_fail', (hits) => {
      const peak = peakDistinctUsers(hits, 10 * MIN);
      if (peak < 6) return null;
      return { details: `${distinct(hits.map((e) => e.user)).length} contas diferentes tentadas, pico de ${peak} em 10 min` };
    }),
  },
  {
    id: 'ssh-login-after-brute-force',
    title: 'Login aceito depois de força bruta',
    severity: 'critical',
    mitre: ['T1078', 'T1110.001'],
    description: 'Login SSH bem-sucedido de um IP que acumulou 5 ou mais falhas na hora anterior.',
    detect: (ctx) => perIp(ctx, (e) => e.action === 'ssh_success', (hits, ip) => {
      const fails = ctx.byIp.get(ip).filter((e) => e.action === 'ssh_fail');
      const bad = hits.filter((s) => fails.filter((f) => f.ts <= s.ts && s.ts - f.ts <= 60 * MIN).length >= 5);
      if (!bad.length) return null;
      const before = fails.filter((f) => f.ts <= bad[0].ts && bad[0].ts - f.ts <= 60 * MIN).length;
      return {
        events: bad,
        count: bad.length,
        user: bad[0].user,
        details: `Login de "${bad[0].user}" aceito depois de ${before} falhas. Conta provavelmente comprometida.`,
      };
    }),
  },
  {
    id: 'ssh-root-login',
    title: 'Login direto como root',
    severity: 'medium',
    mitre: ['T1078.003'],
    description: 'Login SSH aceito para o usuário root.',
    detect: (ctx) => perIp(ctx, (e) => e.action === 'ssh_success' && e.user === 'root', (hits) => ({
      user: 'root',
      details: `${hits.length} login(s) como root. Desative PermitRootLogin.`,
    })),
  },
  {
    id: 'sudo-sensitive',
    title: 'Sudo para shell ou comando sensível',
    severity: 'medium',
    mitre: ['T1548.003'],
    description: 'Sudo abrindo shell de root, mexendo em contas ou em arquivos de senha.',
    detect: (ctx) => {
      const byUser = Map.groupBy(ctx.events.filter((e) => e.action === 'sudo' && SUDO_SENSITIVE.test(e.command)), (e) => e.user);
      return [...byUser].map(([user, hits]) => ({
        subject: `${user}@${hits[0].host}`,
        user,
        count: hits.length,
        events: hits,
        details: `${hits.length} comando(s): ${distinct(hits.map((e) => e.command)).slice(0, 3).join(' · ')}`,
      }));
    },
  },
  {
    id: 'local-account-created',
    title: 'Conta local criada',
    severity: 'medium',
    mitre: ['T1136.001'],
    description: 'Novo usuário criado no sistema (useradd).',
    detect: (ctx) => ctx.events.filter((e) => e.action === 'user_created').map((e) => ({
      subject: `${e.newUser}@${e.host}`,
      user: e.newUser,
      count: 1,
      events: [e],
      details: `Usuário "${e.newUser}" criado em ${e.host}`,
    })),
  },
  {
    id: 'web-sqli',
    title: 'Tentativa de SQL injection',
    severity: 'high',
    mitre: ['T1190'],
    description: 'Payloads de SQL (UNION SELECT, OR 1=1, SLEEP, information_schema...) na URL.',
    detect: matchWeb(SQLI),
  },
  {
    id: 'web-xss',
    title: 'Tentativa de XSS',
    severity: 'medium',
    mitre: ['T1190'],
    description: 'Scripts e handlers de evento injetados na URL.',
    detect: matchWeb(XSS),
  },
  {
    id: 'web-path-traversal',
    title: 'Path traversal / leitura de arquivo',
    severity: 'high',
    mitre: ['T1190'],
    description: 'Sequências ../ ou caminhos de sistema (/etc/passwd) na URL. Crítico se respondeu 2xx.',
    detect: (ctx) => matchWeb(TRAVERSAL)(ctx).map((f) => (f.ok
      ? { ...f, severity: 'critical', details: `${f.details}. O servidor pode ter entregue o arquivo.` }
      : f)),
  },
  {
    id: 'web-command-injection',
    title: 'Injeção de comando',
    severity: 'critical',
    mitre: ['T1059.004', 'T1190'],
    description: 'Comandos de shell encadeados com ; | ` $( ) em parâmetros.',
    detect: (ctx) => perIp(ctx, (e) => e.source === 'web' && CMD_INJECTION.test(e.decoded), (hits) => ({
      details: `${hits.length} requisição(ões) com comando de shell: ${hits[0].decoded.slice(0, 80)}`,
    })),
  },
  {
    id: 'web-shell',
    title: 'Possível web shell',
    severity: 'high',
    mitre: ['T1505.003'],
    description: 'Script executável em pasta de upload, ou arquivo com nome de shell conhecido, recebendo parâmetro de comando.',
    detect: (ctx) => perIp(ctx, (e) => e.source === 'web' && WEBSHELL_PATH.test(e.decoded) && (SHELL_PARAM.test(e.decoded) || e.method === 'POST'), (hits) => {
      const ok = hits.filter((e) => e.status >= 200 && e.status < 300).length;
      return {
        severity: ok ? 'critical' : 'high',
        details: `${hits.length} acesso(s) a ${hits[0].decoded.split('?')[0]}${ok ? `, ${ok} respondidos com 2xx: shell ativo` : ''}`,
      };
    }),
  },
  {
    id: 'web-scanner',
    title: 'Scanner de vulnerabilidades',
    severity: 'low',
    mitre: ['T1595.002'],
    description: 'User-Agent de ferramenta de varredura (sqlmap, nikto, gobuster, nuclei...).',
    detect: (ctx) => perIp(ctx, (e) => e.source === 'web' && SCANNER_UA.test(e.ua), (hits) => {
      const tools = distinct(hits.map((e) => e.ua.match(SCANNER_UA)?.[1].toLowerCase()));
      return { severity: hits.length >= 50 ? 'medium' : 'low', details: `${hits.length} requisições com ${tools.join(', ')}` };
    }),
  },
  {
    id: 'web-dir-bruteforce',
    title: 'Força bruta de diretórios',
    severity: 'medium',
    mitre: ['T1595.003'],
    description: '25 ou mais respostas 404 para o mesmo IP em 2 minutos.',
    detect: (ctx) => perIp(ctx, (e) => e.source === 'web' && e.status === 404, (hits) => {
      const peak = peakInWindow(hits, 2 * MIN);
      if (peak < 25) return null;
      return { details: `${hits.length} respostas 404, pico de ${peak} em 2 min` };
    }),
  },
  {
    id: 'web-sensitive-files',
    title: 'Busca por arquivos sensíveis',
    severity: 'medium',
    mitre: ['T1595.003'],
    description: 'Pedidos de .env, .git, backups, chaves e painéis administrativos. Alto se algum respondeu 2xx.',
    detect: (ctx) => matchWeb(SENSITIVE)(ctx).map((f) => {
      const exposed = distinct(f.events.filter((e) => e.status >= 200 && e.status < 300).map((e) => e.decoded));
      return exposed.length
        ? { ...f, severity: 'high', details: `${f.details}. Expostos: ${exposed.slice(0, 3).join(', ')}` }
        : f;
    }),
  },
];
