// Fundo vivo: um campo de caracteres que ondula a partir de dois cantos opostos
// (topo-esquerda e base-direita) e se apaga antes do meio, deixando o centro
// limpo para o conteúdo. Desenhado em canvas, na cor do texto do tema.
//
// - calmo em repouso; `intensidade(true)` acelera e acende (análise rodando);
// - `onda()` solta um anel que corre a partir dos cantos (análise terminou);
// - pausa com a aba escondida; com "reduzir movimento" vira um quadro parado.

const RAMPA = '·:-=+*#';
const NIVEIS = 8;

/** Ruído estável por célula: decide variações sem sortear a cada quadro. */
function semente(x, y) {
  let n = (x * 73856093) ^ (y * 19349663);
  n = Math.imul(n ^ (n >>> 15), 2246822519);
  return ((n ^ (n >>> 13)) >>> 0) / 4294967296;
}

export function criarCampo(canvas) {
  const ctx = canvas.getContext('2d');
  if (!ctx) return { intensidade() {}, onda() {}, tema() {} };
  const parado = matchMedia('(prefers-reduced-motion: reduce)').matches;
  const cantos = [[0, 0], [1, 1]];

  let cols = 0, lins = 0, cw = 10, ch = 18, cor = '#888';
  let t = 0, ultimo = 0, ritmo = 0.6, fps = 12, anelEm = -99, timer = 0;
  let base = [];

  function medir() {
    const dpr = Math.min(devicePixelRatio || 1, 2);
    const w = canvas.clientWidth, hgt = canvas.clientHeight;
    canvas.width = Math.round(w * dpr);
    canvas.height = Math.round(hgt * dpr);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    const tam = 13;
    ctx.font = `${tam}px 'Plex Mono', ui-monospace, monospace`;
    ctx.textBaseline = 'top';
    cw = Math.ceil(ctx.measureText('M').width) + 3;
    ch = Math.round(tam * 1.45);
    cols = Math.ceil(w / cw);
    lins = Math.ceil(hgt / ch);
    // distância de cada célula ao canto mais próximo, já normalizada: só muda no resize
    const diag = Math.hypot(cols, lins * (ch / cw)) || 1;
    base = new Float32Array(cols * lins * 2);
    for (let l = 0; l < lins; l++) {
      for (let c = 0; c < cols; c++) {
        let d = Infinity;
        for (const [ox, oy] of cantos) d = Math.min(d, Math.hypot(c - ox * cols, (l - oy * lins) * (ch / cw)) / diag);
        base[(l * cols + c) * 2] = d;
        base[(l * cols + c) * 2 + 1] = semente(c, l);
      }
    }
    tema();
  }

  function tema() {
    cor = getComputedStyle(document.documentElement).getPropertyValue('--txt').trim() || cor;
    if (parado) desenhar();
  }

  function desenhar() {
    const w = canvas.clientWidth, hgt = canvas.clientHeight;
    ctx.clearRect(0, 0, w, hgt);
    const grupos = Array.from({ length: NIVEIS }, () => []);
    const desdeAnel = t - anelEm;
    for (let l = 0; l < lins; l++) {
      for (let c = 0; c < cols; c++) {
        const i = (l * cols + c) * 2;
        const d = base[i], r = base[i + 1];
        if (d > 0.7) continue;
        const queda = (1 - d / 0.7) ** 1.3;
        // duas ondas: uma radial saindo do canto e uma diagonal lenta por cima
        const radial = 0.5 + 0.5 * Math.cos(d * 30 - t * 1.7 + r * 0.9);
        const deriva = 0.5 + 0.5 * Math.sin(c * 0.07 - l * 0.11 + t * 0.45);
        let v = queda * (0.62 * radial + 0.38 * deriva);
        if (desdeAnel >= 0 && desdeAnel < 2.4) {
          const z = (d - desdeAnel * 0.3) / 0.03;
          v += Math.exp(-z * z) * (1 - desdeAnel / 2.4) * 0.55;
        }
        if (v < 0.16) continue;
        const k = Math.min(RAMPA.length - 1, Math.floor(((v - 0.16) / 0.6) * RAMPA.length));
        grupos[Math.min(NIVEIS - 1, Math.floor(v * NIVEIS))].push(c * cw, l * ch, k);
      }
    }
    ctx.fillStyle = cor;
    grupos.forEach((g, n) => {
      if (!g.length) return;
      ctx.globalAlpha = 0.14 + (n / (NIVEIS - 1)) * 0.5;
      for (let j = 0; j < g.length; j += 3) ctx.fillText(RAMPA[g[j + 2]], g[j], g[j + 1]);
    });
    ctx.globalAlpha = 1;
  }

  // setTimeout em vez de rAF: segue andando (devagar) em aba de fundo e não
  // depende de quadro pintado para avançar.
  function passo() {
    const agora = performance.now();
    if (!document.hidden) {
      t += Math.min(0.12, (agora - ultimo) / 1000) * ritmo;
      desenhar();
    }
    ultimo = agora;
    timer = setTimeout(passo, 1000 / fps);
  }

  medir();
  new ResizeObserver(medir).observe(canvas);
  if (parado) desenhar();
  else { ultimo = performance.now(); passo(); }

  return {
    intensidade(ativo) {
      ritmo = ativo ? 1.6 : 0.6;
      fps = ativo ? 24 : 12;
      clearTimeout(timer);
      if (!parado) passo();
    },
    onda() {
      anelEm = t;
      if (parado) return;
      ritmo = 1.2;
      setTimeout(() => { ritmo = 0.6; }, 2400);
    },
    tema,
  };
}
