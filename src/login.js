// Tela de entrada. A Tocaia não tem servidor nem contas: o acesso é de
// demonstração (analista / tocaia) e a tela diz isso. A sessão vale até fechar
// a aba (sessionStorage).
//
// Abertura: a logo se monta em ASCII (cada caractere embaralha e assenta, da
// esquerda para a direita), o nome se decodifica e o formulário sobe em cascata.

const USUARIO = 'analista';
const SENHA = 'tocaia';
const CHAVE = 'tocaia-sessao';
const RUIDO = '·:-=+*#%@';

// A marca em ASCII: barras de log, e um olho espiando pela fresta do meio.
const LOGO = [
  '#########################',
  '                         ',
  "          .---.          ",
  '########  ( @ )  ########',
  "          '---'          ",
  '                         ',
  '#########################',
];
const OLHO = new Set(['.', '-', "'", '(', ')', '@']);

export const logado = () => {
  try { return sessionStorage.getItem(CHAVE) === '1'; } catch { return false; }
};
export function sair() {
  try { sessionStorage.removeItem(CHAVE); } catch { /* sem storage: nada a limpar */ }
}

const parado = () => matchMedia('(prefers-reduced-motion: reduce)').matches;
const sorteio = () => RUIDO[Math.floor(Math.random() * RUIDO.length)];

/** Monta a logo em spans e faz cada caractere embaralhar antes de assentar. */
function montarLogo(pre) {
  const celulas = [];
  pre.replaceChildren(...LOGO.flatMap((linha, l) => [
    ...[...linha].map((ch, c) => {
      const span = document.createElement('span');
      if (OLHO.has(ch)) span.className = 'olho';
      span.textContent = ch === ' ' ? ' ' : (parado() ? ch : sorteio());
      if (ch !== ' ') celulas.push({ span, ch, fim: 120 + c * 26 + Math.abs(l - 3) * 40 + Math.random() * 160 });
      return span;
    }),
    l < LOGO.length - 1 ? document.createTextNode('\n') : null,
  ].filter(Boolean)));
  if (parado()) return;
  const t0 = performance.now();
  const passo = () => {
    const t = performance.now() - t0;
    let faltam = 0;
    for (const cel of celulas) {
      if (t >= cel.fim) { cel.span.textContent = cel.ch; continue; }
      faltam++;
      if (Math.random() < 0.5) cel.span.textContent = sorteio();
    }
    if (faltam) setTimeout(passo, 45);
  };
  passo();
}

/** Escreve o texto "decodificando": letras aleatórias que vão assentando. */
function decodificar(el, texto, atraso = 0) {
  if (parado()) { el.textContent = texto; return; }
  el.textContent = '';
  setTimeout(() => {
    const t0 = performance.now();
    const passo = () => {
      const pronto = Math.floor((performance.now() - t0) / 55);
      el.textContent = [...texto].map((ch, i) => (i < pronto || ch === ' ' ? ch : sorteio())).join('');
      if (pronto < texto.length) setTimeout(passo, 40);
    };
    passo();
  }, atraso);
}

export function abrirLogin({ tela, campo, aoEntrar }) {
  const form = tela.querySelector('form');
  const erro = tela.querySelector('.login-erro');
  const botao = form.querySelector('button[type=submit]');
  document.body.classList.add('trancado');
  tela.hidden = false;
  tela.classList.remove('saindo');
  tela.classList.add('abrindo');
  montarLogo(tela.querySelector('.logo-ascii'));
  decodificar(tela.querySelector('.login-nome'), 'Tocaia', 650);
  campo?.intensidade(true);
  campo?.onda();
  setTimeout(() => campo?.intensidade(false), 1600);
  setTimeout(() => form.usuario.focus({ preventScroll: true }), 1100);

  const entrar = () => {
    botao.disabled = true;
    botao.textContent = 'Entrando…';
    try { sessionStorage.setItem(CHAVE, '1'); } catch { /* modo privado: vale só nesta tela */ }
    campo?.onda();
    tela.classList.add('saindo');
    setTimeout(() => {
      tela.hidden = true;
      tela.classList.remove('abrindo', 'saindo');
      botao.disabled = false;
      botao.textContent = 'Entrar';
      form.reset();
      erro.hidden = true;
      document.body.classList.remove('trancado');
      document.body.classList.add('entrando');
      setTimeout(() => document.body.classList.remove('entrando'), 900);
      aoEntrar();
    }, parado() ? 0 : 520);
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
