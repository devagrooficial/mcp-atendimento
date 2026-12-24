"""Visual das telas do login: HTML, CSS e JavaScript próprios, sem nada de fora.

Nada aqui decide segurança; só desenha. O CSS e o JS são servidos pelo próprio conector
(`/entrar/estilo.css` e `/entrar/entrar.js`), então a CSP aceita só 'self': sem estilo ou
script no meio da página, sem fonte, imagem ou biblioteca de outro site. Todo texto que vem de
fora (nome do aplicativo, site de retorno) passa por `html.escape`.
"""

from __future__ import annotations

import hashlib
import html
from collections.abc import Sequence

from mcp_atendimento import marca

CAMINHO_CSS = "/entrar/estilo.css"
CAMINHO_JS = "/entrar/entrar.js"
CAMINHO_MARCA = "/entrar/marca"
SEGUNDOS_PARA_VOLTAR = 2

CSS = """
@font-face {
  font-family: "Plus Jakarta Sans"; font-style: normal; font-weight: 400 800;
  font-display: swap; src: url("/entrar/marca/jakarta.woff2") format("woff2");
}
@font-face {
  font-family: "JetBrains Mono"; font-style: normal; font-weight: 400 600;
  font-display: swap; src: url("/entrar/marca/jetbrains-mono.woff2") format("woff2");
}
:root {
  color-scheme: dark;
  --fonte: "Plus Jakarta Sans", system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
  --mono: "JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  --fundo: #0a0a0a; --cartao: #111111; --cartao-alto: #171717; --texto: #f5f5f5;
  --suave: #a3a3a3; --linha: rgba(255, 255, 255, .09); --campo-borda: #6b6b6b;
  --campo: #0c0c0c; --acento: #10e5a0; --acento-texto: #10e5a0; --sobre-acento: #03150f;
  --brilho: rgba(16, 229, 160, .45); --halo: rgba(16, 229, 160, .17);
  --grade: rgba(255, 255, 255, .04); --foco: #10e5a0;
  --borda-viva: linear-gradient(160deg, rgba(16, 229, 160, .7), rgba(255, 255, 255, .08) 35%,
    rgba(255, 255, 255, .03) 70%, rgba(20, 160, 210, .45));
  --sombra: 0 50px 120px -40px rgba(16, 229, 160, .35), 0 20px 50px -20px rgba(0, 0, 0, .8);
  --ok-fundo: rgba(16, 229, 160, .07); --ok-texto: #b4f5dc; --ok-borda: rgba(16, 229, 160, .45);
  --erro-fundo: rgba(255, 99, 99, .09); --erro-texto: #ffc2c2;
  --erro-borda: rgba(255, 110, 110, .55);
  --aviso-fundo: rgba(245, 185, 66, .07); --aviso-texto: #fde3b0;
  --aviso-borda: rgba(245, 185, 66, .45); --aviso-icone: #f5b942;
  --nao-fundo: rgba(255, 255, 255, .03); --nao-texto: #d4d4d4;
}
@media (prefers-color-scheme: light) {
  :root {
    color-scheme: light;
    --fundo: #f3f5f4; --cartao: #ffffff; --cartao-alto: #ffffff; --texto: #0a0a0a;
    --suave: #525252; --linha: rgba(0, 0, 0, .09); --campo-borda: #858a87; --campo: #ffffff;
    --acento-texto: #047857; --brilho: rgba(16, 229, 160, .35); --halo: rgba(16, 229, 160, .2);
    --grade: rgba(0, 0, 0, .045); --foco: #047857;
    --borda-viva: linear-gradient(160deg, rgba(16, 185, 129, .65), rgba(0, 0, 0, .07) 35%,
      rgba(0, 0, 0, .04) 70%, rgba(20, 160, 210, .4));
    --sombra: 0 40px 90px -40px rgba(4, 120, 87, .35), 0 10px 30px -12px rgba(0, 0, 0, .12);
    --ok-fundo: #ecfdf5; --ok-texto: #065f46; --ok-borda: #34d399;
    --erro-fundo: #fef0ef; --erro-texto: #8a1c1c; --erro-borda: #e0685c;
    --aviso-fundo: #fff8e6; --aviso-texto: #5a3800; --aviso-borda: #e3b04b;
    --aviso-icone: #b7791f; --nao-fundo: #f5f6f5; --nao-texto: #333333;
  }
}
* { box-sizing: border-box; }
html { -webkit-text-size-adjust: 100%; }
body {
  margin: 0; min-height: 100vh; display: flex; flex-direction: column; align-items: center;
  padding: 2.25rem 1rem 2rem; background: var(--fundo); color: var(--texto);
  font: 1rem/1.55 var(--fonte); -webkit-font-smoothing: antialiased;
  position: relative; isolation: isolate; overflow-x: hidden;
}
body::before {
  content: ""; position: fixed; inset: 0; z-index: -2; pointer-events: none;
  background-image: linear-gradient(var(--grade) 1px, transparent 1px),
    linear-gradient(90deg, var(--grade) 1px, transparent 1px);
  background-size: 64px 64px;
  -webkit-mask-image: radial-gradient(ellipse 75% 60% at 50% 0%, #000 20%, transparent 75%);
  mask-image: radial-gradient(ellipse 75% 60% at 50% 0%, #000 20%, transparent 75%);
}
body::after {
  content: ""; position: fixed; top: -240px; left: 50%; z-index: -1; pointer-events: none;
  width: min(900px, 130vw); height: 520px; transform: translateX(-50%); border-radius: 50%;
  background: radial-gradient(closest-side, var(--halo), transparent);
}
.topo { display: flex; flex-direction: column; align-items: center; gap: .9rem;
  margin-bottom: 1.5rem; }
.logo img { display: block; height: 30px; width: auto; }
@media (prefers-color-scheme: dark) {
  .logo img { filter: drop-shadow(0 0 14px rgba(16, 229, 160, .25)); }
}
.selo {
  display: inline-flex; align-items: center; gap: .55rem; padding: .35rem .85rem;
  border-radius: 999px; font-size: .82rem; font-weight: 600; letter-spacing: .01em;
  color: var(--suave); background: var(--nao-fundo); border: 1px solid var(--linha);
}
.selo .ponto { width: 7px; height: 7px; border-radius: 50%; background: var(--acento);
  box-shadow: 0 0 10px var(--acento); animation: pisca 2s infinite; }
.cartao {
  position: relative; width: 100%; max-width: 31rem; padding: 1.9rem 1.9rem 2.1rem;
  background: linear-gradient(180deg, var(--cartao-alto), var(--cartao));
  border-radius: 20px; box-shadow: var(--sombra);
  animation: sobe .7s cubic-bezier(.2, .7, .2, 1) both;
}
.cartao::before {
  content: ""; position: absolute; inset: 0; border-radius: inherit; padding: 1px;
  pointer-events: none; background: var(--borda-viva);
  -webkit-mask: linear-gradient(#000 0 0) content-box, linear-gradient(#000 0 0);
  -webkit-mask-composite: xor; mask-composite: exclude;
}
.cartao > h1:first-child { margin-top: .25rem; }
h1 { font-size: 1.7rem; line-height: 1.15; letter-spacing: -.035em; font-weight: 700;
  margin: 1.5rem 0 .4rem; }
h2 { font-size: 1rem; letter-spacing: -.01em; margin: 0 0 .6rem; }
p { margin: .5rem 0; }
strong { font-weight: 700; }
.suave { color: var(--suave); font-size: .93rem; }
.passos {
  display: flex; list-style: none; margin: 0; padding: 0; gap: .25rem;
  font-size: .85rem; font-weight: 600; color: var(--suave);
}
.passos li { flex: 1; display: flex; flex-direction: column; align-items: center; gap: .4rem;
  text-align: center; position: relative; }
.passos li + li::before {
  content: ""; position: absolute; top: .95rem; right: 50%; width: 100%; height: 2px;
  background: var(--linha); z-index: 0;
}
.passos li.feito + li::before, .passos li.atual::before {
  background: linear-gradient(90deg, var(--acento), #0bb98a);
  box-shadow: 0 0 10px var(--brilho);
}
.passos .n {
  position: relative; z-index: 1; width: 1.95rem; height: 1.95rem; border-radius: 50%;
  display: grid; place-items: center; font-weight: 700; font-size: .85rem;
  background: var(--cartao); border: 2px solid var(--campo-borda); color: var(--suave);
}
.passos .feito .n { background: linear-gradient(180deg, #19f0aa, #0bb98a);
  border-color: transparent;
  color: var(--sobre-acento); box-shadow: 0 0 14px var(--brilho); }
.passos .atual .n { border-color: var(--acento); color: var(--texto);
  box-shadow: 0 0 0 4px rgba(16, 229, 160, .14), 0 0 16px var(--brilho); }
.passos .atual { color: var(--texto); }
.passos svg { width: 1rem; height: 1rem; }
.bloco { border: 1px solid var(--linha); border-radius: 14px; padding: 1rem 1.1rem;
  margin: 1.1rem 0; background: var(--nao-fundo); }
.bloco.aviso { background: var(--aviso-fundo); border-color: var(--aviso-borda);
  color: var(--aviso-texto); }
.bloco.aviso .linha-icone svg { color: var(--aviso-icone); }
.bloco.aviso .suave { color: inherit; opacity: .88; }
.bloco.pode { border-color: var(--ok-borda); background: var(--ok-fundo); color: var(--ok-texto); }
.bloco.pode svg { color: var(--acento-texto); }
.bloco.nao { background: var(--nao-fundo); color: var(--nao-texto); }
.destino { font: 500 .95rem/1.5 var(--mono); word-break: break-all; }
.lista { list-style: none; margin: 0; padding: 0; display: grid; gap: .45rem;
  grid-template-columns: repeat(auto-fit, minmax(10rem, 1fr)); }
.lista li, .linha-icone { display: flex; gap: .55rem; align-items: flex-start; }
.lista svg, .linha-icone svg, .erro svg { width: 1.2rem; height: 1.2rem; flex: none;
  margin-top: .17rem; }
.erro { display: flex; gap: .6rem; align-items: flex-start; margin: 1.1rem 0; padding: .85rem 1rem;
  background: var(--erro-fundo); color: var(--erro-texto); border: 1px solid var(--erro-borda);
  border-radius: 14px; font-weight: 600; }
label { display: block; margin-top: 1.1rem; font-weight: 600; font-size: .93rem; }
input[type=email], input[type=password], input[type=text] {
  width: 100%; margin-top: .35rem; padding: .8rem .9rem; font: inherit; color: var(--texto);
  background: var(--campo); border: 1px solid var(--campo-borda); border-radius: 10px;
  transition: border-color .2s ease, box-shadow .2s ease;
}
input[type=email]:hover, input[type=password]:hover, input[type=text]:hover {
  border-color: var(--suave); }
input:focus { outline: none; border-color: var(--acento);
  box-shadow: 0 0 22px -6px var(--brilho); }
input.caixas {
  width: calc(15.1ch + 2px); height: 3.7rem; padding: 0 0 0 1.3ch; margin-top: .45rem;
  max-width: 100%; border-radius: 12px; font: 500 2rem/1 var(--mono); letter-spacing: 1.3ch;
  background-image: repeating-linear-gradient(90deg, transparent 0 calc(2.3ch - 1px),
    var(--linha) calc(2.3ch - 1px) 2.3ch);
  background-origin: padding-box; background-clip: padding-box;
  background-repeat: no-repeat; background-position: .65ch 0;
  background-size: calc(13.8ch - 1px) 100%;
}
a:focus-visible, button:focus-visible, input:focus-visible {
  outline: 2px solid var(--foco); outline-offset: 3px;
}
.botoes { display: flex; gap: .75rem; margin-top: 1.6rem; flex-wrap: wrap; }
.botao, button {
  display: inline-flex; align-items: center; justify-content: center; gap: .55rem;
  min-height: 3rem; padding: .75rem 1.4rem; font: 600 .97rem/1 var(--fonte); cursor: pointer;
  color: var(--texto); background: var(--nao-fundo); border: 1px solid var(--campo-borda);
  border-radius: 10px; text-decoration: none;
  transition: box-shadow .25s ease, transform .25s ease, border-color .25s ease,
    background .25s ease;
}
.botao:hover, button:hover { border-color: var(--acento); background: rgba(16, 229, 160, .06);
  box-shadow: 0 0 24px -6px var(--brilho); }
.botao.principal, button.principal {
  flex: 1 1 auto; color: var(--sobre-acento); border-color: transparent;
  background: linear-gradient(180deg, #19f0aa, #0bb98a);
  box-shadow: 0 0 18px -2px rgba(16, 229, 160, .35), inset 0 1px 0 rgba(255, 255, 255, .35);
}
.botao.principal:hover, button.principal:hover { transform: translateY(-1px);
  background: linear-gradient(180deg, #19f0aa, #0bb98a);
  box-shadow: 0 0 34px 2px var(--brilho), inset 0 1px 0 rgba(255, 255, 255, .45); }
button.link { min-height: 0; padding: .3rem 0; margin-top: .2rem; border: 0; background: none;
  box-shadow: none; font-weight: 600; font-size: .9rem; color: var(--acento-texto);
  text-decoration: underline; text-underline-offset: 3px; }
button.link:hover { background: none; box-shadow: none; }
button.carregando { cursor: progress; opacity: .9; }
button.carregando::before {
  content: ""; width: 1rem; height: 1rem; border-radius: 50%;
  border: 2.5px solid currentColor; border-right-color: transparent;
  animation: gira .8s linear infinite;
}
.rodape { display: flex; align-items: center; gap: .45rem; margin-top: 1.6rem;
  font-size: .8rem; color: var(--suave); }
.rodape svg { width: .95rem; height: .95rem; color: var(--acento-texto); }
.resultado { text-align: center; }
.resultado h1 { margin-top: .75rem; }
.resultado .grande { width: 5.25rem; height: 5.25rem; margin: 1.5rem auto .25rem; display: block; }
.resultado.ok .grande { color: var(--acento-texto);
  filter: drop-shadow(0 0 18px var(--brilho)); }
.resultado.recusado .grande { color: var(--erro-borda); }
.resultado .botoes { justify-content: center; }
.resultado dl { display: inline-grid; grid-template-columns: auto auto; gap: .35rem 1.1rem;
  text-align: left; margin: 1rem 0; padding: .9rem 1.1rem; border-radius: 12px;
  background: var(--nao-fundo); border: 1px solid var(--linha); }
.resultado dt { color: var(--suave); }
.resultado dd { margin: 0; font-weight: 700; word-break: break-word; }
.barra { height: 4px; background: var(--linha); border-radius: 1rem; overflow: hidden;
  margin: 1rem auto 0; max-width: 16rem; }
.barra span { display: block; height: 100%; width: 100%; transform-origin: left;
  background: linear-gradient(90deg, #0bb98a, var(--acento)); box-shadow: 0 0 12px var(--brilho);
  animation: enche 2s linear forwards; }
.circulo { stroke-dasharray: 160; stroke-dashoffset: 160;
  animation: desenha .5s ease-out forwards; }
.visto { stroke-dasharray: 40; stroke-dashoffset: 40;
  animation: desenha .35s .4s ease-out forwards; }
.resultado.ok .grande { animation: surge .45s ease-out; }
@keyframes desenha { to { stroke-dashoffset: 0; } }
@keyframes enche { from { transform: scaleX(0); } to { transform: scaleX(1); } }
@keyframes surge { from { transform: scale(.7); opacity: 0; } to { transform: scale(1);
  opacity: 1; } }
@keyframes gira { to { transform: rotate(360deg); } }
@keyframes pisca { 50% { opacity: .35; } }
@keyframes sobe { from { opacity: 0; transform: translateY(18px); } to { opacity: 1;
  transform: none; } }
@media (prefers-reduced-motion: reduce) {
  .circulo, .visto { animation: none; stroke-dashoffset: 0; }
  .resultado.ok .grande, .cartao, .selo .ponto { animation: none; }
  .barra { display: none; }
  button.carregando::before { animation: none; border-right-color: currentColor; }
  .botao, button, input { transition: none; }
}
@media (max-width: 30rem) {
  body { padding: 1.5rem .75rem 1.5rem; }
  .topo { margin-bottom: 1.1rem; }
  .cartao { padding: 1.4rem 1.15rem 1.6rem; border-radius: 16px; }
  h1 { font-size: 1.5rem; }
  .botoes > * { flex: 1 1 100%; }
}
"""

JS = """
(function () {
  "use strict";
  document.querySelectorAll("form").forEach(function (form) {
    form.addEventListener("submit", function (evento) {
      var botao = evento.submitter;
      if (!botao || !botao.dataset.carregando) { return; }
      if (form.dataset.enviando === "1") { evento.preventDefault(); return; }
      form.dataset.enviando = "1";
      botao.dataset.original = botao.textContent;
      botao.textContent = botao.dataset.carregando;
      botao.classList.add("carregando");
      botao.setAttribute("aria-busy", "true");
    });
  });
  window.addEventListener("pageshow", function (evento) {
    if (!evento.persisted) { return; }
    document.querySelectorAll("form").forEach(function (form) {
      form.dataset.enviando = "0";
      form.querySelectorAll("button.carregando").forEach(function (botao) {
        botao.textContent = botao.dataset.original || botao.textContent;
        botao.classList.remove("carregando");
        botao.removeAttribute("aria-busy");
      });
    });
  });
  var codigo = document.getElementById("codigo");
  var troca = document.getElementById("troca-codigo");
  var dica = document.getElementById("dica-codigo");
  if (codigo && troca && dica) {
    troca.hidden = false;
    troca.addEventListener("click", function () {
      var recuperacao = codigo.classList.contains("caixas");
      codigo.classList.toggle("caixas", !recuperacao);
      codigo.setAttribute("inputmode", recuperacao ? "text" : "numeric");
      codigo.setAttribute("autocomplete", recuperacao ? "off" : "one-time-code");
      codigo.value = "";
      codigo.focus();
      troca.textContent = recuperacao
        ? "Voltar para o código do celular"
        : "Perdi o celular: usar código de recuperação";
      dica.textContent = recuperacao
        ? "Digite um dos códigos de recuperação que você guardou. Cada um vale uma vez."
        : "Os 6 números que aparecem no app de códigos do celular.";
    });
  }
})();
"""

_VERSAO_CSS = hashlib.sha256(CSS.encode()).hexdigest()[:10]
_VERSAO_JS = hashlib.sha256(JS.encode()).hexdigest()[:10]

_ICONES = {
    "certo": (
        '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" '
        'stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">'
        '<path d="M5 12.5l4.5 4.5L19 7.5"/></svg>'
    ),
    "x": (
        '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" '
        'stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">'
        '<path d="M6 6l12 12M18 6L6 18"/></svg>'
    ),
    "alerta": (
        '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" '
        'stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">'
        '<path d="M12 3.5l9.5 16.5h-19z"/><path d="M12 10v4.5M12 17.4v.1"/></svg>'
    ),
    "cadeado": (
        '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" '
        'stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">'
        '<rect x="4.5" y="10.5" width="15" height="10" rx="2.5"/>'
        '<path d="M8 10.5V7.5a4 4 0 0 1 8 0v3"/></svg>'
    ),
    "ok_grande": (
        '<svg class="grande" viewBox="0 0 64 64" fill="none" stroke="currentColor" '
        'stroke-width="4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">'
        '<circle class="circulo" cx="32" cy="32" r="26"/>'
        '<path class="visto" d="M20 33l8.5 8.5L44 24"/></svg>'
    ),
    "recusado_grande": (
        '<svg class="grande" viewBox="0 0 64 64" fill="none" stroke="currentColor" '
        'stroke-width="4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">'
        '<circle cx="32" cy="32" r="26"/><path d="M22 22l20 20M42 22L22 42"/></svg>'
    ),
}

_e = html.escape


def _passos(atual: int) -> str:
    nomes = ("Entrar", "Confirmar", "Conectado")
    itens = []
    for i, nome in enumerate(nomes, start=1):
        feito = i < atual or (i == 3 and atual == 3)
        classe = "feito" if feito else ("atual" if i == atual else "")
        marca = ' aria-current="step"' if i == atual else ""
        numero = _ICONES["certo"] if feito else str(i)
        itens.append(f'<li class="{classe}"{marca}><span class="n">{numero}</span>{nome}</li>')
    return f'<ol class="passos" aria-label="Passos da conexão">{"".join(itens)}</ol>'


def pagina(titulo: str, corpo: str, passo: int | None = None, atualizar: str | None = None) -> str:
    """A página inteira. `atualizar` é o endereço para onde seguir sozinho em alguns segundos."""
    refresh = (
        f'<meta http-equiv="refresh" content="{SEGUNDOS_PARA_VOLTAR};url={_e(atualizar)}">'
        if atualizar
        else ""
    )
    passos = _passos(passo) if passo else ""
    return (
        '<!doctype html><html lang="pt-BR"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        '<meta name="color-scheme" content="dark light">'
        '<meta name="referrer" content="no-referrer">'
        f"{refresh}<title>{_e(titulo)} · Conector de dados</title>"
        f"{marca.icone(CAMINHO_MARCA)}"
        f'<link rel="stylesheet" href="{CAMINHO_CSS}?v={_VERSAO_CSS}">'
        f'<script src="{CAMINHO_JS}?v={_VERSAO_JS}" defer></script></head>'
        f'<body><header class="topo">{marca.logo(CAMINHO_MARCA)}'
        '<span class="selo"><span class="ponto" aria-hidden="true"></span>Conector de dados'
        "</span></header>"
        f'<main class="cartao">{passos}{corpo}</main>'
        f'<footer class="rodape">{_ICONES["cadeado"]}<span>Acesso só para leitura · '
        "sysAlmeida</span></footer></body></html>"
    )


def _bloco_destino(nome_app: str, destino: str) -> str:
    return (
        '<div class="bloco aviso" role="note">'
        f'<p class="linha-icone">{_ICONES["alerta"]}<span>O aplicativo <strong>{_e(nome_app)}'
        "</strong> pediu esta conexão.</span></p>"
        f'<p>Depois você volta para o site: <strong class="destino">{_e(destino)}</strong></p>'
        '<p class="suave">O nome do aplicativo é informado por ele mesmo e não é verificado. '
        "Só continue se foi você que acabou de pedir esta conexão e se o site acima é o "
        "esperado.</p></div>"
    )


def html_erro(mensagem: str) -> str:
    corpo = (
        "<h1>Não foi possível continuar</h1>"
        f'<div class="erro" role="alert">{_ICONES["x"]}<span>{_e(mensagem)}</span></div>'
        '<p class="suave">Volte ao aplicativo (por exemplo, o Claude) e comece a conexão de '
        "novo.</p>"
    )
    return pagina("Não foi possível continuar", corpo)


def html_login(
    *,
    caminho: str,
    pedido: str,
    csrf: str,
    nome_app: str,
    destino: str,
    email: str,
    erro: str | None,
    restantes: int | None,
) -> str:
    aviso = ""
    if erro:
        extra = "" if restantes is None else f" Você ainda tem {restantes} tentativa(s)."
        aviso = (
            f'<div class="erro" role="alert">{_ICONES["x"]}<span>{_e(erro + extra)}</span></div>'
        )
    corpo = (
        "<h1>Entrar para conectar</h1>"
        '<p class="suave">Use o mesmo e-mail e a mesma senha do seu acesso ao sistema.</p>'
        f"{_bloco_destino(nome_app, destino)}"
        f"{aviso}"
        f'<form method="post" action="{_e(caminho)}" autocomplete="on">'
        f'<input type="hidden" name="pedido" value="{_e(pedido)}">'
        f'<input type="hidden" name="csrf" value="{_e(csrf)}">'
        '<label for="email">E-mail</label>'
        '<input id="email" name="email" type="email" required maxlength="254" '
        f'autocomplete="username" autofocus value="{_e(email)}">'
        '<label for="senha">Senha</label>'
        '<input id="senha" name="senha" type="password" required maxlength="256" '
        'autocomplete="current-password">'
        '<label for="codigo">Código do celular</label>'
        '<input id="codigo" class="caixas" name="codigo" type="text" required maxlength="64" '
        'inputmode="numeric" autocomplete="one-time-code" aria-describedby="dica-codigo" '
        'spellcheck="false" autocapitalize="off">'
        '<p class="suave" id="dica-codigo">Os 6 números que aparecem no app de códigos do '
        "celular.</p>"
        '<button type="button" class="link" id="troca-codigo" hidden>'
        "Perdi o celular: usar código de recuperação</button>"
        '<div class="botoes">'
        '<button class="principal" type="submit" name="acao" value="entrar" '
        'data-carregando="Entrando…">Entrar</button>'
        '<button type="submit" name="acao" value="negar" formnovalidate>Negar</button>'
        "</div></form>"
        '<p class="suave">Na próxima tela você vê o que o aplicativo vai poder ver, antes de '
        "autorizar.</p>"
    )
    return pagina("Entrar", corpo, passo=1)


def html_confirmar(
    *,
    caminho: str,
    pedido: str,
    csrf: str,
    nome_app: str,
    destino: str,
    nome_pessoa: str,
    papel: str,
    areas: Sequence[str],
) -> str:
    if areas:
        itens = "".join(f"<li>{_ICONES['certo']}<span>{_e(a)}</span></li>" for a in areas)
        pode = (
            '<section class="bloco pode"><h2>O que o aplicativo vai poder ver</h2>'
            f'<ul class="lista">{itens}</ul></section>'
        )
        autorizar = (
            '<button class="principal" type="submit" name="acao" value="autorizar" '
            'data-carregando="Conectando…">Autorizar</button>'
        )
    else:
        pode = (
            '<section class="bloco"><h2>O que o aplicativo vai poder ver</h2>'
            "<p>Nenhuma área está liberada para o seu papel. Peça ao dono do sistema para "
            "liberar.</p></section>"
        )
        autorizar = ""
    corpo = (
        "<h1>Confirme a conexão</h1>"
        f"<p>Você entrou como <strong>{_e(nome_pessoa)}</strong> (papel: "
        f"<strong>{_e(papel)}</strong>).</p>"
        f"{_bloco_destino(nome_app, destino)}"
        f"{pode}"
        '<section class="bloco nao"><p class="linha-icone">'
        f"{_ICONES['x']}<span><strong>Não pode:</strong> mudar ou apagar nada. "
        "O acesso é só para ler.</span></p></section>"
        f'<form method="post" action="{_e(caminho)}">'
        f'<input type="hidden" name="pedido" value="{_e(pedido)}">'
        f'<input type="hidden" name="csrf" value="{_e(csrf)}">'
        f'<div class="botoes">{autorizar}'
        '<button type="submit" name="acao" value="negar" formnovalidate>Negar</button>'
        "</div></form>"
    )
    return pagina("Confirmar", corpo, passo=2)


def html_conectado(*, nome_app: str, papel: str, destino: str) -> str:
    corpo = (
        '<div class="resultado ok" role="status">'
        f"{_ICONES['ok_grande']}<h1>Conectado ✓</h1>"
        "<p>Você já pode voltar ao Claude.</p>"
        f"<dl><dt>Aplicativo</dt><dd>{_e(nome_app)}</dd><dt>Seu papel</dt><dd>{_e(papel)}</dd></dl>"
        f'<p class="suave">Você volta sozinho em {SEGUNDOS_PARA_VOLTAR} segundos.</p>'
        '<div class="barra" aria-hidden="true"><span></span></div>'
        f'<div class="botoes"><a class="botao principal" id="seguir" href="{_e(destino)}">'
        "Voltar agora</a></div></div>"
    )
    return pagina("Conectado", corpo, passo=3, atualizar=destino)


def html_recusado(*, destino: str) -> str:
    corpo = (
        '<div class="resultado recusado" role="status">'
        f"{_ICONES['recusado_grande']}<h1>Conexão recusada</h1>"
        "<p>Nada foi liberado. O aplicativo não consegue ver os seus dados.</p>"
        f'<p class="suave">Você volta sozinho em {SEGUNDOS_PARA_VOLTAR} segundos.</p>'
        f'<div class="botoes"><a class="botao principal" id="seguir" href="{_e(destino)}">'
        "Voltar ao aplicativo</a></div></div>"
    )
    return pagina("Conexão recusada", corpo, atualizar=destino)
