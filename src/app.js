// Interface. Regra de ouro: log é entrada hostil (traz <script>, aspas, payloads).
// Nada daqui usa innerHTML com dado de log: todo texto entra via textContent.
import { analyze } from './engine.js';
import { RULES, SEVERITIES, SEVERITY_LABEL } from './rules.js';
import { TACTICS, TECHNIQUES, tacticOf, techniqueUrl } from './mitre.js';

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
const sevTag = (sev) => h('span', { class: `tag sev-${sev}` }, SEVERITY_LABEL[sev]);

const state = { result: null, filter: 'all', query: '', files: [] };

// ------------------------------------------------------------------ status
function setStatus(text, mode = '') {
  const el = $('#status');
  el.className = `status ${mode}`;
  el.replaceChildren(h('span', { class: 'dot' }), text);
}

// ------------------------------------------------------------------ entrada
async function readFiles(fileList) {
  const files = [...fileList];
  if (!files.length) return;
  setStatus(`LENDO ${files.length} ARQUIVO(S)…`, 'busy');
  const texts = await Promise.all(files.map((f) => f.text()));
  run(texts.join('\n'), files.map((f) => f.name));
}

async function loadSample() {
  setStatus('BAIXANDO AMOSTRA…', 'busy');
  try {
    const texts = await Promise.all(['samples/auth.log', 'samples/access.log'].map(async (p) => {
      const r = await fetch(p);
      if (!r.ok) throw new Error(`${p}: HTTP ${r.status}`);
      return r.text();
    }));
    run(texts.join('\n'), ['auth.log (amostra)', 'access.log (amostra)']);
  } catch (err) {
    setStatus('NÃO CONSEGUI BAIXAR A AMOSTRA. ABRA PELO SERVIDOR (npm run dev).', 'error');
    console.error(err);
  }
}

function run(text, names) {
  setStatus('ANALISANDO…', 'busy');
  // setTimeout (e não rAF) para pintar o status antes e funcionar também em aba de fundo
  setTimeout(() => {
    const result = analyze(text);
    state.result = result;
    state.files = names;
    state.filter = 'all';
    state.query = '';
    if (!result.events.length) {
      setStatus(`NENHUMA LINHA RECONHECIDA EM ${fmtN(result.lines)} LINHAS. FORMATO SUPORTADO: AUTH.LOG E ACCESS.LOG (COMBINED).`, 'error');
      return;
    }
    setStatus(`${fmtN(result.stats.events)} EVENTOS · ${result.alerts.length} ALERTAS · ${result.stats.ms.toFixed(0)} MS`);
    render();
  }, 30);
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
  const kpi = (label, value, sub, extra) => h('div', { class: 'panel kpi' }, h('p', { class: 'kpi-label' }, label), h('p', { class: 'kpi-value' }, value), sub && h('p', { class: 'kpi-sub' }, sub), extra);
  const bar = h('div', { class: 'sevbar', role: 'img', 'aria-label': SEVERITIES.map((sv) => `${st.bySeverity[sv]} ${SEVERITY_LABEL[sv]}`).join(', ') },
    SEVERITIES.filter((sv) => st.bySeverity[sv]).map((sv) => h('span', { style: `flex:${st.bySeverity[sv] / total};background:var(--${sv})`, title: `${st.bySeverity[sv]} ${SEVERITY_LABEL[sv]}` })));
  const crit = st.bySeverity.critical;
  return h('section', { class: 'kpis', 'aria-label': 'Resumo' },
    kpi('EVENTOS', fmtN(st.events), `${fmtN(st.auth)} AUTH · ${fmtN(st.web)} WEB`),
    kpi('ALERTAS', fmtN(r.alerts.length), crit ? `${crit} CRÍTICO(S)` : 'NENHUM CRÍTICO', bar),
    kpi('INCIDENTES', fmtN(r.incidents.length), r.incidents.length ? 'CADEIAS CORRELACIONADAS' : 'NENHUMA CADEIA'),
    kpi('ORIGENS', fmtN(st.ips), `${r.topIps.length} COM ALERTA`),
    kpi('PERÍODO', `${fmtShort(st.first)}–${fmtShort(st.last)}`, fmtDate(st.first) === fmtDate(st.last) ? fmtDate(st.first) : `${fmtDate(st.first)} → ${fmtDate(st.last)}`),
  );
}

function timelinePanel(r) {
  const { buckets, bucketMs } = r.timeline;
  const W = 1200, H = 130, top = 10, bottom = 2, left = 4;
  const max = Math.max(...buckets.map((b) => b.events), 1);
  const bw = (W - left) / buckets.length;
  const svg = s('svg', { viewBox: `0 0 ${W} ${H}`, preserveAspectRatio: 'none', role: 'img', 'aria-label': `Eventos ao longo do tempo, em blocos de ${bucketMs / 60000} minutos` });
  svg.append(s('line', { x1: 0, y1: H - bottom, x2: W, y2: H - bottom, stroke: 'var(--border)' }));
  buckets.forEach((b, i) => {
    const x = left + i * bw;
    const hgt = (b.events / max) * (H - top - bottom);
    const g = s('g');
    g.append(s('title', {}, `${fmtShort(b.ts)} · ${fmtN(b.events)} eventos${b.alerts ? ` · ${b.alerts} em alertas` : ''}`));
    g.append(s('rect', { x: x + 1, y: H - bottom - hgt, width: Math.max(bw - 2, 1), height: Math.max(hgt, b.events ? 1 : 0), fill: b.worst ? `var(--${b.worst})` : 'var(--border-hi)', opacity: b.worst ? 0.9 : 0.8 }));
    svg.append(g);
  });
  const ticks = 6;
  const axis = h('div', { class: 'axis-row', 'aria-hidden': 'true' },
    Array.from({ length: ticks + 1 }, (_, i) => buckets[Math.round((i / ticks) * (buckets.length - 1))]).map((b) => h('span', {}, b ? fmtShort(b.ts) : '')));
  return h('section', { class: 'panel timeline brackets', 'aria-labelledby': 'tl-title' },
    h('h2', { class: 'panel-title', id: 'tl-title' }, 'LINHA DO TEMPO', h('small', {}, `BLOCOS DE ${bucketMs / 60000} MIN · COR = PIOR ALERTA NO BLOCO`)),
    svg, axis);
}

function incidentsPanel(r) {
  const body = r.incidents.length
    ? h('div', { class: 'incidents' }, r.incidents.map((inc) => h('article', { class: `incident sev-${inc.severity}` },
      h('header', { class: 'incident-head' },
        sevTag(inc.severity),
        h('span', { class: 'incident-id' }, inc.id),
        h('button', { class: 'ip-btn incident-ip', type: 'button', onclick: () => focusIp(inc.ip), title: 'Filtrar alertas deste IP' }, inc.ip),
        h('time', { class: 'incident-time' }, `${fmtTime(inc.first)} → ${fmtTime(inc.last)}`)),
      h('div', { class: 'chain', 'aria-label': `Táticas: ${inc.tactics.map(tacticName).join(', ')}` },
        TACTICS.map((t) => h('span', { class: inc.tactics.includes(t.id) ? 'hit' : '' }, t.pt))),
      h('ol', { class: 'steps' }, inc.steps.map((a) => h('li', {},
        h('time', {}, fmtShort(a.first)),
        h('span', { class: `sev-${a.severity}` }, a.rule.title),
        h('span', { class: 's-detail' }, a.attributedVia ? `${a.details} (via ${a.attributedVia})` : a.details)))),
    )))
    : h('p', { class: 'none' }, 'NENHUMA CADEIA DE ATAQUE. ALERTAS ISOLADOS ESTÃO ABAIXO.');
  return h('section', { class: 'panel brackets', 'aria-labelledby': 'inc-title' },
    h('h2', { class: 'panel-title', id: 'inc-title' }, 'INCIDENTES', h('small', {}, 'ALERTAS DO MESMO IP EM 2+ TÁTICAS, OU CRÍTICOS')),
    body);
}

function alertsPanel(r) {
  const list = h('div', { class: 'alerts', id: 'alert-list' });
  const counts = Object.fromEntries(SEVERITIES.map((sv) => [sv, r.alerts.filter((a) => a.severity === sv).length]));
  const chips = [['all', `TODOS ${r.alerts.length}`], ...SEVERITIES.filter((sv) => counts[sv]).map((sv) => [sv, `${SEVERITY_LABEL[sv]} ${counts[sv]}`])];
  const filters = h('div', { class: 'filters', role: 'group', 'aria-label': 'Filtrar por severidade' },
    chips.map(([key, label]) => h('button', { class: 'chip', type: 'button', 'aria-pressed': String(state.filter === key), 'data-f': key, onclick: () => { state.filter = key; syncAlerts(); } }, label)),
    h('input', { class: 'search', id: 'search', type: 'search', placeholder: 'IP, USUÁRIO, REGRA…', 'aria-label': 'Buscar nos alertas', value: state.query, oninput: (e) => { state.query = e.target.value; syncAlerts(); } }));
  const panel = h('section', { class: 'panel', 'aria-labelledby': 'al-title' },
    h('h2', { class: 'panel-title', id: 'al-title' }, 'ALERTAS', h('small', {}, 'CLIQUE PARA VER A EVIDÊNCIA')),
    filters, list);
  queueMicrotask(syncAlerts);
  return panel;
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
      a.attributedVia && h('p', { class: 'mono more' }, `ATRIBUÍDO: ${a.attributedVia}`),
      h('div', { class: 'mitre-links' }, a.rule.mitre.map((t) => h('a', { href: techniqueUrl(t), target: '_blank', rel: 'noopener', title: TECHNIQUES[t].name }, `${t} · ${TECHNIQUES[t].name}`))),
      h('pre', { class: 'evidence', tabindex: '0', 'aria-label': 'Linhas de log que geraram o alerta' }, evidence),
      a.events.length > a.evidence.length && h('p', { class: 'more' }, `+ ${fmtN(a.events.length - a.evidence.length)} LINHAS NO EXPORT`)));
}

function syncAlerts() {
  const r = state.result;
  const list = $('#alert-list');
  if (!r || !list) return;
  const q = state.query.trim().toLowerCase();
  const shown = r.alerts.filter((a) => (state.filter === 'all' || a.severity === state.filter)
    && (!q || [a.subject, a.ip, a.user, a.rule.title, a.rule.id, ...a.rule.mitre].some((v) => v?.toLowerCase().includes(q))));
  list.replaceChildren(...(shown.length ? shown.map(alertItem) : [h('p', { class: 'none' }, 'NENHUM ALERTA COM ESSE FILTRO.')]));
  document.querySelectorAll('.chip[data-f]').forEach((c) => c.setAttribute('aria-pressed', String(c.dataset.f === state.filter)));
  const search = $('#search');
  if (search && search.value !== state.query) search.value = state.query;
}

function focusIp(ip) {
  state.filter = 'all';
  state.query = ip;
  syncAlerts();
  $('#al-title').scrollIntoView({ behavior: 'smooth', block: 'start' });
}

function originsPanel(r) {
  const rows = r.topIps.slice(0, 12).map((o) => {
    const sev = o.score >= 60 ? 'critical' : o.score >= 30 ? 'high' : o.score >= 10 ? 'medium' : 'low';
    return h('tr', {},
      h('td', {}, h('button', { class: 'ip-btn', type: 'button', onclick: () => focusIp(o.ip) }, o.ip)),
      h('td', { class: 'num' }, fmtN(o.events)),
      h('td', { class: 'num' }, o.alerts),
      h('td', { class: 'num' }, h('span', { class: `score sev-${sev}` }, h('i', {}, h('b', { style: `width:${o.score}%` })), o.score)));
  });
  return h('section', { class: 'panel', 'aria-labelledby': 'or-title' },
    h('h2', { class: 'panel-title', id: 'or-title' }, 'ORIGENS', h('small', {}, 'RISCO 0–100')),
    rows.length
      ? h('table', {}, h('thead', {}, h('tr', {}, h('th', {}, 'IP'), h('th', { class: 'num' }, 'EVENTOS'), h('th', { class: 'num' }, 'ALERTAS'), h('th', { class: 'num' }, 'RISCO'))), h('tbody', {}, rows))
      : h('p', { class: 'none' }, 'NENHUMA ORIGEM COM ALERTA.'));
}

function matrixPanel(r) {
  return h('section', { class: 'panel', 'aria-labelledby': 'mx-title' },
    h('h2', { class: 'panel-title', id: 'mx-title' }, 'MITRE ATT&CK', h('small', {}, `${Object.keys(r.techniques).length} DE ${Object.keys(TECHNIQUES).length} TÉCNICAS`)),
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
    ferramenta: 'Tocaia 1.0',
    arquivos: state.files,
    resumo: { linhas: r.lines, nao_reconhecidas: r.unparsed, eventos: r.stats.events, origens: r.stats.ips, por_severidade: r.stats.bySeverity },
    incidentes: r.incidents.map((i) => ({ id: i.id, ip: i.ip, severidade: i.severity, taticas: i.tactics.map((t) => ({ id: t, nome: tacticName(t) })), inicio: iso(i.first), fim: iso(i.last), passos: i.steps.map((a) => a.id) })),
    alertas: r.alerts.map(alert),
  };
  const blob = new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' });
  const a = h('a', { href: URL.createObjectURL(blob), download: `tocaia-relatorio-${new Date().toISOString().slice(0, 16).replace(/[:T]/g, '')}.json` });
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
  setStatus('MOTOR PRONTO');
}

// ------------------------------------------------------------------ início
function init() {
  $('#rule-list').replaceChildren(...RULES.map((r) => h('li', {},
    h('strong', {}, r.title),
    h('span', { class: `tag sev-${r.severity}`, style: 'padding:3px 8px' }, r.mitre.join(' · ')),
    h('p', {}, r.description))));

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

  if (new URLSearchParams(location.search).has('amostra')) loadSample();
}

init();
