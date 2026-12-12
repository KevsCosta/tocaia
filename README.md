# Trama

> *trama: os fios que se cruzam para formar o tecido. Também: conspiração, enredo.*
>
> Um ataque deixa fios soltos espalhados pelos logs. A Trama junta os fios e mostra o enredo.

**Mini SIEM que roda no navegador.** Você solta um `auth.log` ou um `access.log`, e a Trama detecta os ataques, liga os pontos entre eles e mapeia cada passo no [MITRE ATT&CK](https://attack.mitre.org/). Sem servidor, sem upload e sem dependência nenhuma.

[![testes](https://github.com/KevsCosta/trama/actions/workflows/testes.yml/badge.svg)](https://github.com/KevsCosta/trama/actions/workflows/testes.yml)
[![demo](https://img.shields.io/badge/demo-kevscosta.github.io%2Ftrama-2cc5d8?labelColor=17181a)](https://kevscosta.github.io/trama/?amostra)
![zero dependências](https://img.shields.io/badge/depend%C3%AAncias-0-2cc5d8?labelColor=17181a)

<img src="docs/painel.png" alt="Painel da Trama analisando as amostras: 5.468 eventos, 18 alertas, 4 incidentes, linha do tempo colorida pela severidade, incidente INC-001 com a cadeia de táticas e ranking de origens por risco" width="100%">

**[Abrir a demo com os logs de amostra →](https://kevscosta.github.io/trama/?amostra)**

## O que ela faz

Um SIEM de verdade (Splunk, Wazuh, Elastic) junta logs de várias fontes, roda regras de detecção e correlaciona os alertas em incidentes. A Trama faz esse mesmo ciclo em escala de bolso:

```
auth.log ───┐
            ├──► parse ──► 14 regras ──► atribuição ──► correlação ──► alertas + incidentes
access.log ─┘
```

1. **Parse:** cada linha vira um evento normalizado, com o formato detectado linha a linha.
2. **Regras:** limiares em janela deslizante e padrões de payload.
3. **Atribuição:** alertas sem IP (como `sudo` e `useradd`) são ligados ao IP do último login daquele usuário.
4. **Correlação:** alertas do mesmo IP que cobrem 2 ou mais táticas, ou que são críticos, viram um incidente.

Com as amostras, a Trama reconstrói esta história sozinha:

| Hora  | O que aconteceu | Técnica |
| ----- | --------------- | ------- |
| 01:40 | `203.0.113.45` varre o site com WhatWeb e gobuster e encontra o `.git/config` exposto | T1595.002, T1595.003 |
| 03:02 | O mesmo IP faz 140 tentativas de senha no SSH contra `root` e `deploy` | T1110.001 |
| 03:11 | O login de `deploy` é aceito. **A conta caiu.** | T1078 |
| 03:12 | `deploy` roda `sudo /bin/bash` e vira root | T1548.003 |
| 03:13 | Cria a conta `sysbackup` para voltar depois | T1136.001 |

Nenhuma dessas linhas, sozinha, diz "incidente". Quem diz é a correlação: os alertas de `sudo` e `useradd` não trazem IP, então a Trama procura o último login daquele usuário e descobre que ele veio de `203.0.113.45`. Isso junta 7 alertas de dois arquivos diferentes no **INC-001**, que passa por 5 táticas do ATT&CK.

## Regras

| Regra | Dispara quando | Severidade | ATT&CK |
| ----- | -------------- | ---------- | ------ |
| Força bruta em SSH | 10+ falhas do mesmo IP em 5 min, com 10+ na mesma conta | alta | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) |
| Password spraying | 6+ contas diferentes do mesmo IP em 10 min | alta | [T1110.003](https://attack.mitre.org/techniques/T1110/003/) |
| Login depois de força bruta | Login aceito de IP com 5+ falhas na hora anterior | **crítica** | [T1078](https://attack.mitre.org/techniques/T1078/) |
| Login direto como root | `Accepted ... for root` | média | [T1078.003](https://attack.mitre.org/techniques/T1078/003/) |
| Sudo sensível | `sudo` abrindo shell, mexendo em contas ou em `/etc/shadow` | média | [T1548.003](https://attack.mitre.org/techniques/T1548/003/) |
| Conta local criada | `useradd: new user` | média | [T1136.001](https://attack.mitre.org/techniques/T1136/001/) |
| SQL injection | `UNION SELECT`, `OR 1=1`, `SLEEP()`, `information_schema`... | alta | [T1190](https://attack.mitre.org/techniques/T1190/) |
| XSS | `<script>`, `onerror=`, `javascript:` | média | T1190 |
| Path traversal | `../`, `/etc/passwd`, `/proc/self/` | alta, **crítica se respondeu 2xx** | T1190 |
| Injeção de comando | `; cat`, `\| wget`, `$(id)` em parâmetros | **crítica** | [T1059.004](https://attack.mitre.org/techniques/T1059/004/) |
| Web shell | `.php` em pasta de upload recebendo `cmd=` | alta, **crítica se 2xx** | [T1505.003](https://attack.mitre.org/techniques/T1505/003/) |
| Scanner | User-Agent de sqlmap, nikto, gobuster, nuclei... | baixa, média com 50+ | [T1595.002](https://attack.mitre.org/techniques/T1595/002/) |
| Força bruta de diretórios | 25+ respostas 404 em 2 min | média | [T1595.003](https://attack.mitre.org/techniques/T1595/003/) |
| Arquivos sensíveis | `.env`, `.git/`, backups, chaves; **alta se algum respondeu 2xx** | média | T1595.003 |

### Decisões que importam

- **Janela deslizante, não contagem total.** 12 senhas erradas em um minuto é ataque. As mesmas 12 espalhadas em duas horas é gente esquecida. As regras olham o *pico* dentro da janela, e os testes cobrem os dois casos.
- **Força bruta ≠ spraying.** Testar 10 contas com poucas senhas cada é outra técnica (T1110.003), e misturar as duas gera alerta duplicado. A regra de força bruta exige que uma mesma conta tenha sido martelada.
- **O status HTTP muda a severidade.** Um `../../etc/passwd` que levou 400 é tentativa. Se levou **200**, o arquivo provavelmente saiu. Mesma regra, severidade diferente.
- **Decodificação dupla.** Atacantes codificam o payload duas vezes (`%253Cscript`) para passar por filtros ingênuos. A Trama decodifica até duas vezes antes de aplicar as regras.
- **Log é entrada hostil.** A evidência mostrada na tela contém os próprios payloads (`<img src=x onerror=...>`). Se a interface usasse `innerHTML`, o SIEM sofreria XSS do log que está analisando. Todo dado de log entra na página via `textContent`.

<img src="docs/evidencia.png" alt="Alerta de XSS aberto mostrando as linhas de log originais com os payloads exibidos como texto" width="100%">

## A interface

- **Tela de entrada com abertura:** o escudo se decifra bloco a bloco, de caracteres para desenho, enquanto uma linha de luz desce; o nome sai de trás dele e decifra também; a marca assenta, o cartão nasce em volta dela e o olho pisca. Um clique pula a abertura. O acesso é de demonstração (`analista` / `trama`), e a própria tela avisa: a Trama não tem servidor nem contas, então o login não protege nada, só abre a sessão da aba.
- **Marca:** um escudo com um olho de pupila em fenda, que pisca de vez em quando e quando uma análise termina.
- **Fundo vivo:** um campo de caracteres em canvas. No painel, ondula a partir dos cantos, fica mais rápido enquanto a análise roda e solta uma onda quando ela termina; na entrada, solta anéis do centro e uma faixa de varredura. Pausa com a aba escondida e para de vez com "reduzir movimento".
- **Tema claro e escuro:** segue o sistema na primeira visita e lembra a escolha depois.
- **Profundidade por camadas:** fundo, cartão, área interna e poço, cada um um tom acima do outro, em vez de tudo do mesmo preto separado só por borda.

<img src="docs/login.png" alt="Tela de entrada da Trama: o escudo com olho turquesa ao lado do nome TRAMA, o formulário de acesso de demonstração e o campo de caracteres ao fundo" width="100%">

## Formatos aceitos

- **`auth.log` / `secure`:** syslog clássico (`Dec 10 03:14:07`) ou RFC 3339 (`2026-12-10T03:14:07.123-03:00`, padrão do rsyslog nas distros atuais). Lê `sshd`, `sudo` e `useradd`. O syslog clássico não tem ano, então a Trama assume o ano atual e volta um se a data cair no futuro.
- **`access.log`:** formato *combined* do Nginx e do Apache, com aspas escapadas e fuso horário respeitado.

Dá para soltar vários arquivos de uma vez: a correlação funciona entre eles.

## Rodando

```bash
git clone https://github.com/KevsCosta/trama.git && cd trama
npm run dev       # serve em http://localhost:8080 (ou qualquer servidor estático)
npm test          # 25 testes, node:test, sem instalar nada
npm run amostras  # regenera samples/ (determinístico)
```

Precisa de servidor porque o código usa ES modules. Abrir o `index.html` direto do disco não funciona.

## Estrutura

```
src/parsers.js   linhas → eventos normalizados (auth e web)
src/rules.js     as 14 regras, janelas deslizantes, padrões
src/engine.js    roda as regras, atribui, correlaciona, monta estatísticas
src/mitre.js     recorte do ATT&CK usado pelas regras
src/app.js       interface (DOM puro, sem framework)
src/login.js     tela de entrada, abertura e marca
src/campo.js     fundo vivo em canvas
test/            parsers, limites de cada regra e o cenário completo das amostras
tools/           gerador das amostras
```

## Limites honestos

- É um analisador de arquivo, não um coletor: não fica escutando logs em tempo real.
- As regras são assinaturas e limiares. Pegam o barulhento e o descuidado, mas um atacante paciente, abaixo dos limiares, passa.
- Os IPs das amostras são das faixas reservadas para documentação (RFC 5737) e CGNAT (RFC 6598). Nenhum é real.

## Próximos passos

- [ ] Regras em formato [Sigma](https://github.com/SigmaHQ/sigma) carregadas de arquivo
- [ ] Logs do Windows (EVTX: 4625, 4624, 4720)
- [ ] Web Worker para arquivos com milhões de linhas
- [ ] Enriquecimento de IP (ASN e país) opcional, com consentimento

---

<sub>MITRE ATT&CK® é marca registrada da The MITRE Corporation. Fontes IBM Plex Sans e IBM Plex Mono sob a SIL Open Font License.</sub>
