// Tela de entrada. A Trama não tem servidor nem contas: o acesso é de
// demonstração (analista / trama) e a tela diz isso. A sessão vale até fechar
// a aba (sessionStorage).
//
// Abertura em quatro tempos (classes na tela, cumulativas):
//   cifra   - tela vazia; o escudo, ampliado no centro, se decifra bloco a
//             bloco de cima para baixo enquanto uma linha de luz desce;
//   tipo    - o escudo vai para a esquerda e o nome sai de trás dele,
//             decifrando da esquerda para a direita;
//   assenta - a marca desce para o lugar, o cartão nasce em volta dela e o
//             fundo acende; o olho pisca;
//   form    - o formulário sobe.
// Clique ou tecla pulam para o fim.

const USUARIO = 'analista';
const SENHA = 'trama';
const CHAVE = 'trama-sessao';
const GLIFOS = '#*+=-:%@01<>/';
const ESCUDO = 'M16 3.2 26.6 6.9v8.4c0 6.3-4.3 10.9-10.6 13.5C9.7 26.2 5.4 21.6 5.4 15.3V6.9Z';
const OLHO = 'M7 16.2Q16 5.6 25 16.2Q16 26.8 7 16.2Z';
const FASES = [['cifra', 0], ['tipo', 1500], ['assenta', 2750], ['form', 3450]];
const FIM = 4300;

export const logado = () => {
  try { return sessionStorage.getItem(CHAVE) === '1'; } catch { return false; }
};
export function sair() {
  try { sessionStorage.removeItem(CHAVE); } catch { /* sem storage: nada a limpar */ }
}

const parado = () => matchMedia('(prefers-reduced-motion: reduce)').matches;
const glifo = () => GLIFOS[Math.floor(Math.random() * GLIFOS.length)];

/** Pisca o olho da marca (uma ou mais vezes). */
export function piscar(svg, vezes = 1) {
  if (!svg || parado()) return;
  let feitas = 0;
  const uma = () => {
    svg.classList.remove('pisca');
    svg.getBoundingClientRect(); // reinicia a animação
    svg.classList.add('pisca');
    if (++feitas < vezes) setTimeout(uma, 280);
  };
  uma();
}

let relogio = 0;
function piscarSempre(svg) {
  clearTimeout(relogio);
  const proxima = () => {
    relogio = setTimeout(() => {
      piscar(svg, Math.random() < 0.25 ? 2 : 1);
      proxima();
    }, 2600 + Math.random() * 3400);
  };
  proxima();
}
const pararDePiscar = () => clearTimeout(relogio);

/** O escudo como imagem, com as cores do tema já resolvidas. */
function imagemDoEscudo() {
  const e = getComputedStyle(document.documentElement);
  const v = (n) => e.getPropertyValue(n).trim();
  const svg = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">
    <defs><linearGradient id="g" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="${v('--m-luz')}"/><stop offset="1" stop-color="${v('--m-sombra')}"/></linearGradient></defs>
    <path d="${ESCUDO}" fill="${v('--m-fundo')}" stroke="url(#g)" stroke-width="1.9" stroke-linejoin="round"/>
    <path d="${OLHO}" fill="url(#g)"/><ellipse cx="16" cy="16.2" rx="1.25" ry="3.7" fill="${v('--m-fundo')}"/></svg>`;
  const img = new Image();
  img.src = `data:image/svg+xml,${encodeURIComponent(svg)}`;
  return img.decode().then(() => img);
}

/**
 * Prepara a decifragem de um elemento: um canvas por cima dele mostra a arte
 * em blocos que começam como caracteres piscando e travam no desenho final,
 * com um flash. Não tem laço próprio: quem anima chama `desenhar(p)` com o
 * progresso (0 a 1), para tudo andar no mesmo relógio.
 */
function decifrar(alvo, pintar, { direcao, escala }) {
  const w = alvo.offsetWidth, h = alvo.offsetHeight;
  const dpr = Math.min(2, devicePixelRatio || 1) * escala;
  const arte = document.createElement('canvas');
  arte.width = Math.ceil(w * dpr);
  arte.height = Math.ceil(h * dpr);
  const actx = arte.getContext('2d');
  actx.scale(dpr, dpr);
  pintar(actx, w, h);
  const pixels = actx.getImageData(0, 0, arte.width, arte.height).data;

  const tela = document.createElement('canvas');
  tela.className = 'decifra';
  tela.width = arte.width;
  tela.height = arte.height;
  const ctx = tela.getContext('2d');
  ctx.scale(dpr, dpr);
  alvo.append(tela);
  alvo.classList.add('cifrado');

  const B = 4.5; // lado do bloco, em px da tela
  const cols = Math.ceil(w / B), lins = Math.ceil(h / B);
  const blocos = [];
  for (let l = 0; l < lins; l++) {
    for (let c = 0; c < cols; c++) {
      const px = Math.min(arte.width - 1, Math.floor((c + 0.5) * B * dpr));
      const py = Math.min(arte.height - 1, Math.floor((l + 0.5) * B * dpr));
      if (pixels[(py * arte.width + px) * 4 + 3] < 50) continue;
      const ordem = direcao === 'baixo' ? l / lins : c / cols;
      const trava = 0.16 + ordem * 0.62 + Math.random() * 0.2;
      blocos.push({ x: c * B, y: l * B, trava, surge: Math.max(0, trava - 0.32 - Math.random() * 0.15), g: glifo() });
    }
  }
  const acc = getComputedStyle(document.documentElement).getPropertyValue('--acc').trim();
  ctx.font = `500 ${B + 2}px 'Plex Mono', ui-monospace, monospace`;
  ctx.textAlign = 'center';
  ctx.textBaseline = 'middle';

  let vivo = true, troca = 0;
  const acabar = () => {
    if (!vivo) return;
    vivo = false;
    tela.remove();
    alvo.classList.remove('cifrado');
  };
  const desenhar = (p) => {
    if (!vivo || p < 0) return;
    if (p >= 1.08) return acabar();
    ctx.clearRect(0, 0, w, h);
    const agora = performance.now();
    if (agora - troca > 55) {
      troca = agora;
      for (const b of blocos) if (Math.random() < 0.6) b.g = glifo();
    }
    for (const b of blocos) {
      if (p < b.surge) continue;
      const desde = p - b.trava;
      if (desde < 0) {
        ctx.globalAlpha = 0.4 + Math.random() * 0.5;
        ctx.fillStyle = acc;
        ctx.fillText(b.g, b.x + B / 2, b.y + B / 2 + 0.5);
      } else {
        ctx.globalAlpha = Math.min(1, 0.35 + desde * 7);
        ctx.drawImage(arte, b.x * dpr, b.y * dpr, B * dpr, B * dpr, b.x, b.y, B, B);
        if (desde < 0.05) {
          ctx.globalAlpha = 0.85;
          ctx.fillStyle = acc;
          ctx.fillRect(b.x, b.y, B, B);
        }
      }
    }
    ctx.globalAlpha = 1;
  };
  return { desenhar, acabar };
}

/** Desenha o nome como o CSS desenha: mesma fonte, tracking e linha de base. */
function pintarNome(h1) {
  const e = getComputedStyle(h1);
  const tam = parseFloat(e.fontSize);
  const espaco = parseFloat(e.letterSpacing) || 0;
  const texto = h1.textContent.toUpperCase();
  return (ctx, w, h) => {
    ctx.font = `${e.fontWeight} ${tam}px ${e.fontFamily}`;
    ctx.fillStyle = e.color;
    ctx.textBaseline = 'alphabetic';
    const m = ctx.measureText(texto);
    const asc = m.fontBoundingBoxAscent ?? tam * 0.8;
    const desc = m.fontBoundingBoxDescent ?? tam * 0.2;
    const base = (h - (asc + desc)) / 2 + asc;
    let x = 0;
    for (const ch of texto) {
      ctx.fillText(ch, x, base);
      x += ctx.measureText(ch).width + espaco;
    }
  };
}

let cancelarAbertura = () => {};

function abertura(tela, { aoAssentar, aoFim }) {
  if (parado()) {
    aoAssentar();
    aoFim();
    return () => {};
  }
  const marca = tela.querySelector('.login-marca');
  const brasao = marca.querySelector('.lm-brasao');
  const nome = marca.querySelector('.login-nome');

  // Palco escuro já, sem transição: nada do cartão aparece (nem some aos
  // poucos) enquanto fontes e imagem carregam.
  tela.classList.add('medindo', 'abrindo');
  document.body.classList.add('abrindo-login');
  tela.getBoundingClientRect();
  tela.classList.remove('medindo');

  let encerrada = false, t0 = 0, salto = 0, amplia = 2;
  const feitas = new Set();
  const decifras = []; // { d, inicio, duracao }

  /** Mede a marca sem as transformações da abertura. */
  const medir = () => {
    tela.classList.add('medindo');
    tela.classList.remove('abrindo');
    const r = marca.getBoundingClientRect();
    amplia = Math.max(1.2, Math.min(2.1, (innerWidth * 0.86) / r.width));
    marca.style.setProperty('--amplia', amplia);
    marca.style.setProperty('--desce', `${innerHeight / 2 - (r.top + r.height / 2)}px`);
    marca.style.setProperty('--centro', `${(r.width - brasao.offsetWidth) / 2}px`);
    tela.classList.add('abrindo');
    marca.getBoundingClientRect(); // aplica sem transição
    tela.classList.remove('medindo');
  };

  let imagem = null;
  const entrarNaFase = (f, t, atrasada) => {
    feitas.add(f);
    tela.classList.add(`f-${f}`);
    // fase pulada (clique/tecla): sem decifragem, a arte já entra pronta
    if (f === 'cifra' && !atrasada) {
      decifras.push({ d: decifrar(brasao, (ctx, w, h) => ctx.drawImage(imagem, 0, 0, w, h), { direcao: 'baixo', escala: amplia }), inicio: t, duracao: 1400 });
    }
    if (f === 'tipo' && !atrasada) {
      decifras.push({ d: decifrar(nome, pintarNome(nome), { direcao: 'direita', escala: amplia }), inicio: t, duracao: 1100 });
    }
    if (f === 'assenta') {
      document.body.classList.remove('abrindo-login');
      aoAssentar();
    }
  };

  const terminar = () => {
    if (encerrada) return;
    encerrada = true;
    clearTimeout(seguranca);
    clearTimeout(vigia);
    decifras.forEach(({ d }) => d.acabar());
    removeEventListener('keydown', pular, true);
    tela.removeEventListener('pointerdown', pular);
    document.body.classList.remove('abrindo-login');
    tela.classList.remove('abrindo', 'medindo', ...FASES.map(([f]) => `f-${f}`));
  };

  // Próximo quadro: rAF quando o navegador pinta; se ele não entregar quadro
  // (aba em segundo plano, máquina ocupada), um timer segue o relógio.
  let pendente = false, vigia = 0;
  const rodar = () => {
    if (!pendente) return;
    pendente = false;
    clearTimeout(vigia);
    quadro(performance.now());
  };
  const agendar = () => {
    if (pendente) return;
    pendente = true;
    requestAnimationFrame(rodar);
    vigia = setTimeout(rodar, 120);
  };

  // Um relógio para tudo: fases e decifragens saem do mesmo t.
  let piscou = false;
  const quadro = (agora) => {
    if (encerrada) return;
    const t = agora - t0 + salto;
    for (const [f, quando] of FASES) if (t >= quando && !feitas.has(f)) entrarNaFase(f, t, t - quando > 300);
    for (const x of decifras) x.d.desenhar((t - x.inicio) / x.duracao);
    if (!piscou && t >= FASES[2][1] + 650) {
      piscou = true;
      piscar(brasao.querySelector('svg'), 2);
    }
    if (t >= FIM) {
      terminar();
      aoFim();
      return;
    }
    agendar();
  };

  // Pular: adianta o relógio para o formulário.
  const pular = () => {
    if (!t0) return;
    const t = performance.now() - t0 + salto;
    const alvo = FASES[3][1];
    if (t < alvo) salto += alvo - t;
    decifras.forEach(({ d }) => d.acabar());
  };
  addEventListener('keydown', pular, true);
  tela.addEventListener('pointerdown', pular);
  // Se algo travar (imagem, fonte, aba em segundo plano), o login não pode
  // ficar escondido.
  const seguranca = setTimeout(() => {
    if (encerrada) return;
    FASES.forEach(([f]) => tela.classList.add(`f-${f}`));
    aoAssentar();
    terminar();
    aoFim();
  }, 8000);

  Promise.all([imagemDoEscudo(), document.fonts.ready]).then(([img]) => {
    if (encerrada) return;
    imagem = img;
    medir();
    t0 = performance.now();
    quadro(t0);
  });
  return terminar;
}

export function abrirLogin({ tela, campo, aoEntrar }) {
  const form = tela.querySelector('form');
  const erro = tela.querySelector('.login-erro');
  const botao = form.querySelector('button[type=submit]');
  const svg = tela.querySelector('.login-marca svg');

  cancelarAbertura();
  pararDePiscar();
  document.body.classList.add('trancado');
  tela.hidden = false;
  tela.classList.remove('saindo');
  campo?.foco([0.5, 0.4]);
  cancelarAbertura = abertura(tela, {
    aoAssentar: () => campo?.onda(),
    aoFim: () => {
      form.usuario.focus({ preventScroll: true });
      piscarSempre(svg);
    },
  });

  const entrar = () => {
    cancelarAbertura();
    pararDePiscar();
    botao.disabled = true;
    botao.textContent = 'Entrando…';
    try { sessionStorage.setItem(CHAVE, '1'); } catch { /* modo privado: vale só nesta tela */ }
    campo?.foco([0.5, 0.4], { rapido: true });
    tela.classList.add('saindo');
    setTimeout(() => {
      tela.hidden = true;
      tela.classList.remove('saindo');
      botao.disabled = false;
      botao.textContent = 'Entrar';
      form.reset();
      erro.hidden = true;
      campo?.foco(null);
      document.body.classList.remove('trancado');
      document.body.classList.add('entrando');
      setTimeout(() => document.body.classList.remove('entrando'), 900);
      aoEntrar();
    }, parado() ? 0 : 700);
  };

  form.onsubmit = (e) => {
    e.preventDefault();
    if (form.usuario.value.trim().toLowerCase() === USUARIO && form.senha.value === SENHA) return entrar();
    erro.hidden = false;
    form.classList.remove('treme');
    void form.offsetWidth;
    form.classList.add('treme');
    form.senha.select();
  };
  tela.querySelector('#btn-demo').onclick = () => {
    form.usuario.value = USUARIO;
    form.senha.value = SENHA;
    entrar();
  };
}
