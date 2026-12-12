// Interface. Regra de ouro: log é entrada hostil (traz <script>, aspas, payloads).
// Nada daqui usa innerHTML com dado de log: todo texto entra via textContent.
import { analyze } from './engine.js';
import { RULES, SEVERITIES, SEVERITY_LABEL } from './rules.js';
import { TACTICS, TECHNIQUES, techniqueUrl } from './mitre.js';
import { criarCampo } from './campo.js';
import { abrirLogin, logado, piscar, sair } from './login.js';

const $ = (sel) => document.querySelector(sel);
const SVG_NS = 'http://www.w3.org/2000/svg';

/** Cria elemento. Strings e números viram nós de texto (seguro). */
function h(tag, attrs = {}, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v == null || v === false) continue;
    if (k === 'class') el.className = v;
    else if (k === 'style') el.style.cssText = v;
    else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v === true ? '' : v);
  }
  for (const c of children.flat(Infinity)) {
    if (c == null || c === false) continue;
    el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return el;
}

function s(tag, attrs = {}, text) {
  const el = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, v);
  if (text != null) el.textContent = text;
  return el;
}

const fmtN = (n) => n.toLocaleString('pt-BR');
const fmtTime = (ts) => new Date(ts).toLocaleTimeString('pt-BR', { hour: '2-digit', minute: '2-digit', second: '2-digit' });
const fmtShort = (ts) => new Date(ts).toLocaleTimeString('pt-BR', { hour: '2-digit', minute: '2-digit' });
const fmtDate = (ts) => new Date(ts).toLocaleDateString('pt-BR', { day: '2-digit', month: '2-digit', year: 'numeric' });
const tacticName = (id) => TACTICS.find((t) => t.id === id)?.pt ?? id;
const sevNome = (sev) => SEVERITY_LABEL[sev].charAt(0) + SEVERITY_LABEL[sev].slice(1).toLowerCase();
const sevTag = (sev) => h('span', { class: `tag sev-${sev}` }, sevNome(sev));

const state = { result: null, filter: 'all', query: '', files: [] };
let campo = null;

// ------------------------------------------------------------------ status
function setStatus(rotulo, texto, mode = '') {
  const el = $('#status');
  el.className = `pill status ${mode}`;
  el.replaceChildren(h('span', { class: 'ping' }), h('b', {}, rotulo), h('span', { class: 'txt' }, texto));
  document.body.classList.toggle('ocupado', mode === 'ocupado');
  campo?.intensidade(mode === 'ocupado');
}

// ------------------------------------------------------------------ entrada
async function readFiles(fileList) {
  const files = [...fileList];
  if (!files.length) return;
  setStatus('lendo', `${files.length} arquivo(s)`, 'ocupado');
  const texts = await Promise.all(files.map((f) => f.text()));
  run(texts.join('\n'), files.map((f) => f.name));
}

async function loadSample() {
  setStatus('baixando', 'amostra de logs', 'ocupado');
  try {
    const texts = await Promise.all(['samples/auth.log', 'samples/access.log'].map(async (p) => {
      const r = await fetch(p);
      if (!r.ok) throw new Error(`${p}: HTTP ${r.status}`);
      return r.text();
    }));
    run(texts.join('\n'), ['auth.log (amostra)', 'access.log (amostra)']);
  } catch (err) {
    setStatus('erro', 'não consegui baixar a amostra; abra pelo servidor (npm run dev)', 'erro');
    console.error(err);
  }
}

function run(text, names) {
  setStatus('analisando', 'aplicando as regras', 'ocupado');
  // setTimeout (e não rAF) para pintar o status antes e funcionar também em aba de fundo
  setTimeout(() => {
    const result = analyze(text);
    state.result = result;
    state.files = names;
    state.filter = 'all';
    state.query = '';
    if (!result.events.length) {
      setStatus('erro', `nenhuma linha reconhecida em ${fmtN(result.lines)}; formatos: auth.log e access.log (combined)`, 'erro');
      return;
    }
    setStatus('ao vivo', `${fmtN(result.stats.events)} eventos · ${result.alerts.length} alertas · ${result.stats.ms < 1 ? "<1" : result.stats.ms.toFixed(0)} ms`);
    campo?.onda();
    piscar(document.querySelector('.brand .marca'));
    render();
  }, 30);
}

// ------------------------------------------------------------------ peças
/** Caixa de seção: ponto aceso, título e uma dica à direita. */
function caixa(id, titulo, dica, conteudo, { classe = '', perigo = false } = {}) {
  return h('section', { class: `caixa ${classe}`, 'aria-labelledby': id },
    h('div', { class: 'caixa-topo' },
      h('h2', { class: 'caixa-titulo', id }, h('span', { class: `led${perigo ? ' perigo' : ''}` }), titulo),
      dica && h('span', { class: 'dica' }, dica)),
    conteudo);
}

/** Número que sobe contando até o valor (ease-out), sem depender de rAF. */
function contar(el, valor, atraso = 0) {
  if (matchMedia('(prefers-reduced-motion: reduce)').matches || valor < 2) { el.textContent = fmtN(valor); return; }
  const dur = 750;
  el.textContent = '0';
  setTimeout(() => {
    const t0 = performance.now();
    const passo = () => {
      const p = Math.min(1, (performance.now() - t0) / dur);
      el.textContent = fmtN(Math.round(valor * (1 - (1 - p) ** 3)));
      if (p < 1) setTimeout(passo, 16);
    };
    passo();
  }, atraso);
}

// ------------------------------------------------------------------ resultados
function render() {
  const r = state.result;
  $('#empty').hidden = true;
  const out = $('#results');
  out.hidden = false;
  out.replaceChildren(
    kpis(r),
    timelinePanel(r),
    h('div', { class: 'grid-main' },
      h('div', { class: 'stack' }, incidentsPanel(r), alertsPanel(r)),
      h('div', { class: 'stack' }, originsPanel(r), matrixPanel(r)),
    ),
  );
  $('#btn-export').disabled = false;
  $('#btn-reset').disabled = false;
  window.scrollTo({ top: 0 });
}

function kpis(r) {
  const st = r.stats;
  const total = r.alerts.length || 1;
  const crit = st.bySeverity.critical;
  const kpi = (label, valor, sub, { extra, perigo, texto } = {}, i = 0) => {
    const v = h('p', { class: `kpi-value${perigo ? ' perigo' : ''}` }, texto ?? '0');
    if (texto == null) contar(v, valor, 120 + i * 70);
    return h('div', { class: 'kpi' }, h('p', { class: 'kpi-label' }, label), v, sub && h('p', { class: 'kpi-sub' }, sub), extra);
  };
  const bar = h('div', { class: 'sevbar', role: 'img', 'aria-label': SEVERITIES.map((sv) => `${st.bySeverity[sv]} ${sevNome(sv)}`).join(', ') },
    SEVERITIES.filter((sv) => st.bySeverity[sv]).map((sv, i) => h('span', { class: `sev-${sv}`, style: `flex:${st.bySeverity[sv] / total};background:var(--sev);--i:${i}`, title: `${st.bySeverity[sv]} ${sevNome(sv)}` })));
  const mesmoDia = fmtDate(st.first) === fmtDate(st.last);
  return h('section', { class: 'caixa kpis', 'aria-label': 'Resumo' },
    kpi('Eventos', st.events, `${fmtN(st.auth)} auth · ${fmtN(st.web)} web`, {}, 0),
    kpi('Alertas', r.alerts.length, crit ? `${crit} crítico${crit > 1 ? 's' : ''}` : 'nenhum crítico', { extra: bar }, 1),
    kpi('Incidentes', r.incidents.length, r.incidents.length ? 'cadeias correlacionadas' : 'nenhuma cadeia', { perigo: r.incidents.some((i) => i.severity === 'critical') }, 2),
    kpi('Origens', st.ips, `${r.topIps.length} com alerta`, {}, 3),
    kpi('Período', 0, mesmoDia ? fmtDate(st.first) : `${fmtDate(st.first)} → ${fmtDate(st.last)}`, { texto: `${fmtShort(st.first)}–${fmtShort(st.last)}` }, 4),
  );
}

function timelinePanel(r) {
  const { buckets, bucketMs } = r.timeline;
  const W = 1200, H = 140, top = 6, bottom = 1;
  const max = Math.max(...buckets.map((b) => b.events), 1);
  const bw = W / buckets.length;
  const svg = s('svg', { viewBox: `0 0 ${W} ${H}`, preserveAspectRatio: 'none', role: 'img', 'aria-label': `Eventos ao longo do tempo, em blocos de ${bucketMs / 60000} minutos` });
  svg.append(s('line', { x1: 0, y1: H - bottom, x2: W, y2: H - bottom, stroke: 'var(--linha-forte)' }));
  buckets.forEach((b, i) => {
    if (!b.events) return;
    const hgt = Math.max((b.events / max) * (H - top - bottom), 2);
    const g = s('g');
    g.append(s('title', {}, `${fmtShort(b.ts)} · ${fmtN(b.events)} eventos${b.alerts ? ` · ${b.alerts} em alertas` : ''}`));
    g.append(s('rect', {
      class: 'barra', x: i * bw + bw * 0.14, y: H - bottom - hgt, width: Math.max(bw * 0.72, 1), height: hgt, rx: Math.min(3, bw * 0.3),
      fill: b.worst ? `var(--${b.worst})` : 'var(--linha-forte)', style: `animation-delay:${180 + i * 9}ms`,
    }));
    svg.append(g);
  });
  const ticks = 6;
  const axis = h('div', { class: 'axis-row', 'aria-hidden': 'true' },
    Array.from({ length: ticks + 1 }, (_, i) => buckets[Math.round((i / ticks) * (buckets.length - 1))]).map((b) => h('span', {}, b ? fmtShort(b.ts) : '')));
  const presentes = SEVERITIES.filter((sv) => buckets.some((b) => b.worst === sv));
  const legenda = h('div', { class: 'legenda', 'aria-hidden': 'true' },
    h('span', {}, h('i'), 'sem alerta'), presentes.map((sv) => h('span', { class: `sev-${sv}` }, h('i'), sevNome(sv))));
  return caixa('tl-title', 'Linha do tempo', `blocos de ${bucketMs / 60000} min · cor = pior alerta no bloco`, [svg, axis, h('div', { style: 'margin-top:14px' }, legenda)], { classe: 'timeline' });
}

function incidentsPanel(r) {
  const body = r.incidents.length
    ? h('div', { class: 'incidents' }, r.incidents.map((inc) => h('article', { class: `incident sev-${inc.severity}` },
      h('header', { class: 'incident-head' },
        sevTag(inc.severity),
        h('span', { class: 'incident-id' }, inc.id),
        h('button', { class: 'ip-btn incident-ip', type: 'button', onclick: () => focusIp(inc.ip), title: 'Filtrar alertas deste IP' }, inc.ip),
        h('time', { class: 'incident-time' }, `${fmtTime(inc.first)} → ${fmtTime(inc.last)}`)),
      h('div', { class: 'chain', role: 'img', 'aria-label': `Táticas: ${inc.tactics.map(tacticName).join(', ')}` },
        TACTICS.map((t, i) => h('span', { class: inc.tactics.includes(t.id) ? 'hit' : '', style: `--i:${i}` }))),
      h('div', { class: 'chain-nomes', 'aria-hidden': 'true' },
        TACTICS.map((t) => h('span', { class: inc.tactics.includes(t.id) ? 'hit' : '' }, t.pt))),
      h('ol', { class: 'steps' }, inc.steps.map((a) => h('li', {},
        h('time', {}, fmtShort(a.first)),
        h('span', { class: `s-title sev-${a.severity}` }, a.rule.title),
        h('span', { class: 's-detail' }, a.attributedVia ? `${a.details} (via ${a.attributedVia})` : a.details)))),
    )))
    : h('p', { class: 'none' }, 'Nenhuma cadeia de ataque. Os alertas isolados estão abaixo.');
  return caixa('inc-title', 'Incidentes', 'alertas do mesmo IP em 2+ táticas, ou críticos', body, { perigo: r.incidents.length > 0 });
}

function alertsPanel(r) {
  const list = h('div', { class: 'alerts', id: 'alert-list' });
  const counts = Object.fromEntries(SEVERITIES.map((sv) => [sv, r.alerts.filter((a) => a.severity === sv).length]));
  const chips = [['all', 'Todos', r.alerts.length], ...SEVERITIES.filter((sv) => counts[sv]).map((sv) => [sv, sevNome(sv), counts[sv]])];
  const filters = h('div', { class: 'filters', role: 'group', 'aria-label': 'Filtrar por severidade' },
    chips.map(([key, label, n]) => h('button', { class: `chip${key === 'all' ? '' : ` sev-${key}`}`, type: 'button', 'aria-pressed': String(state.filter === key), 'data-f': key, onclick: () => { state.filter = key; syncAlerts(true); } },
      key !== 'all' && h('i'), label, h('b', {}, n))),
    h('input', { class: 'search', id: 'search', type: 'search', placeholder: 'IP, usuário, regra…', 'aria-label': 'Buscar nos alertas', value: state.query, oninput: (e) => { state.query = e.target.value; syncAlerts(); } }));
  queueMicrotask(syncAlerts);
  return caixa('al-title', 'Alertas', 'clique para ver a evidência', [filters, list]);
}

function alertItem(a) {
  const meta = [a.subject, a.ip && a.ip !== a.subject ? `→ ${a.ip}` : null, `${fmtTime(a.first)}${a.last !== a.first ? `–${fmtTime(a.last)}` : ''}`].filter(Boolean).join('  ·  ');
  const evidence = a.evidence.map((e) => e.raw).join('\n');
  return h('details', { class: 'alert' },
    h('summary', {},
      sevTag(a.severity),
      h('span', { class: 'a-title' }, a.rule.title),
      h('span', { class: 'a-count' }, `×${fmtN(a.count)}`),
      h('span', { class: 'a-meta' }, meta)),
    h('div', { class: 'alert-body' },
      h('p', {}, a.details),
      a.attributedVia && h('p', { class: 'more' }, `Atribuído: ${a.attributedVia}`),
      h('div', { class: 'mitre-links' }, a.rule.mitre.map((t) => h('a', { href: techniqueUrl(t), target: '_blank', rel: 'noopener', title: TECHNIQUES[t].name }, `${t} · ${TECHNIQUES[t].name}`))),
      h('pre', { class: 'evidence', tabindex: '0', 'aria-label': 'Linhas de log que geraram o alerta' }, evidence),
      a.events.length > a.evidence.length && h('p', { class: 'more' }, `+ ${fmtN(a.events.length - a.evidence.length)} linhas no export`)));
}

function syncAlerts(animar = false) {
  const r = state.result;
  const list = $('#alert-list');
  if (!r || !list) return;
  const q = state.query.trim().toLowerCase();
  const shown = r.alerts.filter((a) => (state.filter === 'all' || a.severity === state.filter)
    && (!q || [a.subject, a.ip, a.user, a.rule.title, a.rule.id, ...a.rule.mitre].some((v) => v?.toLowerCase().includes(q))));
  list.classList.remove('troca');
  if (animar === true) { void list.offsetWidth; list.classList.add('troca'); }
  list.replaceChildren(...(shown.length ? shown.map(alertItem) : [h('p', { class: 'none' }, 'Nenhum alerta com esse filtro.')]));
  document.querySelectorAll('.chip[data-f]').forEach((c) => c.setAttribute('aria-pressed', String(c.dataset.f === state.filter)));
  const search = $('#search');
  if (search && search.value !== state.query) search.value = state.query;
}

function focusIp(ip) {
  state.filter = 'all';
  state.query = ip;
  syncAlerts(true);
  $('#al-title').scrollIntoView({ behavior: 'smooth', block: 'start' });
}

function originsPanel(r) {
  const rows = r.topIps.slice(0, 12).map((o, i) => {
    const sev = o.score >= 60 ? 'critical' : o.score >= 30 ? 'high' : o.score >= 10 ? 'medium' : 'low';
    return h('tr', {},
      h('td', {}, h('button', { class: 'ip-btn', type: 'button', onclick: () => focusIp(o.ip), title: 'Filtrar alertas deste IP' }, o.ip)),
      h('td', { class: 'num' }, fmtN(o.events)),
      h('td', { class: 'num' }, o.alerts),
      h('td', { class: 'num' }, h('span', { class: `score sev-${sev}` }, h('i', {}, h('b', { style: `width:${o.score}%;--i:${i}` })), o.score)));
  });
  return caixa('or-title', 'Origens', 'risco de 0 a 100',
    rows.length
      ? h('table', {}, h('thead', {}, h('tr', {}, h('th', {}, 'IP'), h('th', { class: 'num' }, 'Eventos'), h('th', { class: 'num' }, 'Alertas'), h('th', { class: 'num' }, 'Risco'))), h('tbody', {}, rows))
      : h('p', { class: 'none' }, 'Nenhuma origem com alerta.'));
}

function matrixPanel(r) {
  return caixa('mx-title', 'MITRE ATT&CK', `${Object.keys(r.techniques).length} de ${Object.keys(TECHNIQUES).length} técnicas`,
    h('div', { class: 'matrix' }, TACTICS.map((t) => {
      const techs = Object.entries(TECHNIQUES).filter(([, v]) => v.tactic === t.id);
      const hit = techs.some(([id]) => r.techniques[id]);
      return h('div', { class: 'tactic' },
        h('h3', { class: hit ? 'hit' : '' }, `${t.id} · ${t.pt}`),
        techs.map(([id, v]) => h('a', { class: `tech${r.techniques[id] ? ' hit' : ''}`, href: techniqueUrl(id), target: '_blank', rel: 'noopener', title: v.name },
          h('span', {}, `${id} ${v.name.split(': ').at(-1)}`), h('span', {}, r.techniques[id] ? `×${r.techniques[id]}` : ''))));
    })));
}

// ------------------------------------------------------------------ export / reset
function exportJson() {
  const r = state.result;
  if (!r) return;
  const iso = (ts) => new Date(ts).toISOString();
  const alert = (a) => ({
    id: a.id, regra: a.rule.id, titulo: a.rule.title, severidade: a.severity, mitre: a.rule.mitre,
    origem: a.subject, ip: a.ip, usuario: a.user, atribuicao: a.attributedVia ?? null,
    quantidade: a.count, inicio: iso(a.first), fim: iso(a.last), detalhes: a.details,
    evidencias: a.events.map((e) => e.raw),
  });
  const report = {
    gerado_em: new Date().toISOString(),
    ferramenta: 'Trama 1.0',
    arquivos: state.files,
    resumo: { linhas: r.lines, nao_reconhecidas: r.unparsed, eventos: r.stats.events, origens: r.stats.ips, por_severidade: r.stats.bySeverity },
    incidentes: r.incidents.map((i) => ({ id: i.id, ip: i.ip, severidade: i.severity, taticas: i.tactics.map((t) => ({ id: t, nome: tacticName(t) })), inicio: iso(i.first), fim: iso(i.last), passos: i.steps.map((a) => a.id) })),
    alertas: r.alerts.map(alert),
  };
  const blob = new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' });
  const a = h('a', { href: URL.createObjectURL(blob), download: `trama-relatorio-${new Date().toISOString().slice(0, 16).replace(/[:T]/g, '')}.json` });
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}

function reset() {
  state.result = null;
  $('#results').hidden = true;
  $('#results').replaceChildren();
  $('#empty').hidden = false;
  $('#btn-export').disabled = true;
  $('#btn-reset').disabled = true;
  $('#file-input').value = '';
  setStatus('pronto', 'motor carregado');
}

// ------------------------------------------------------------------ tema
const ICONES = {
  // no escuro mostra o sol (vai para o claro); no claro, a lua
  dark: [['circle', { cx: 12, cy: 12, r: 4 }], ['path', { d: 'M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4' }]],
  light: [['path', { d: 'M20 14.5A8 8 0 0 1 9.5 4a8 8 0 1 0 10.5 10.5z' }]],
};

function pintarBotaoTema() {
  const tema = document.documentElement.dataset.theme === 'light' ? 'light' : 'dark';
  const svg = s('svg', { viewBox: '0 0 24 24', fill: 'none', stroke: 'currentColor', 'stroke-width': 1.8, 'stroke-linecap': 'round', 'aria-hidden': 'true' });
  ICONES[tema].forEach(([tag, attrs]) => svg.append(s(tag, attrs)));
  $('#btn-tema').replaceChildren(svg);
}

function trocarTema() {
  const novo = document.documentElement.dataset.theme === 'light' ? 'dark' : 'light';
  const aplicar = () => {
    document.documentElement.dataset.theme = novo;
    try { localStorage.setItem('trama-tema', novo); } catch { /* modo privado: só não lembra */ }
    pintarBotaoTema();
    campo?.tema();
  };
  // View Transitions: a tela antiga se dissolve na nova, quando o navegador suporta
  if (document.startViewTransition && !matchMedia('(prefers-reduced-motion: reduce)').matches) document.startViewTransition(aplicar);
  else aplicar();
}

// ------------------------------------------------------------------ início
function init() {
  $('#rule-list').replaceChildren(...RULES.map((r) => h('li', {},
    h('strong', {}, r.title),
    sevTag(r.severity),
    h('p', {}, r.description),
    h('span', { class: 'ids' }, r.mitre.join(' · ')))));
  $('#rules-count').textContent = `${RULES.length} regras · ${Object.keys(TECHNIQUES).length} técnicas`;

  campo = criarCampo($('#campo'));
  pintarBotaoTema();
  $('#btn-tema').addEventListener('click', trocarTema);

  $('#file-input').addEventListener('change', (e) => readFiles(e.target.files));
  $('#btn-pick').addEventListener('click', () => $('#file-input').click());
  $('#btn-sample').addEventListener('click', loadSample);
  $('#btn-sample-2').addEventListener('click', loadSample);
  $('#btn-export').addEventListener('click', exportJson);
  $('#btn-reset').addEventListener('click', reset);

  let depth = 0;
  window.addEventListener('dragenter', (e) => { e.preventDefault(); if (++depth === 1) document.body.classList.add('is-dragging'); });
  window.addEventListener('dragleave', () => { if (--depth === 0) document.body.classList.remove('is-dragging'); });
  window.addEventListener('dragover', (e) => e.preventDefault());
  window.addEventListener('drop', (e) => {
    e.preventDefault();
    depth = 0;
    document.body.classList.remove('is-dragging');
    readFiles(e.dataTransfer.files);
  });

  const comAmostra = new URLSearchParams(location.search).has('amostra');
  const aoEntrar = () => { if (comAmostra && !state.result) loadSample(); };
  $('#btn-sair').addEventListener('click', () => {
    sair();
    reset();
    abrirLogin({ tela: $('#login'), campo, aoEntrar });
  });
  if (logado()) aoEntrar();
  else abrirLogin({ tela: $('#login'), campo, aoEntrar });
}

init();
