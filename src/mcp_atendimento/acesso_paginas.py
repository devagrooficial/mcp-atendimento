"""Páginas de quem recebeu um link do dono (`/acesso`) e da troca de senha (`/conta/senha`).

Mesmo visual e mesmas regras do painel: nada vem de fora, sem script e sem estilo dentro da página.
O QR code é um SVG montado aqui mesmo. A chave e os códigos de recuperação aparecem uma vez só.
"""

from __future__ import annotations

import html

from mcp_atendimento import painel_paginas as paginas
from mcp_atendimento.usuarios import (
    MINUTOS_DO_LINK,
    SENHA_MAXIMA,
    SENHA_MINIMA,
    PreparoTotp,
    qr_svg,
)

CAMINHO = "/acesso"
CAMINHO_SENHA = "/conta/senha"
SELO = "Sua conta"

_e = html.escape


def _pagina(titulo: str, corpo: str) -> str:
    return paginas._pagina(titulo, corpo, simples=True, selo=SELO)


def _ocultos(csrf: str, token: str, acao: str) -> str:
    return (
        f'<input type="hidden" name="csrf" value="{_e(csrf)}">'
        f'<input type="hidden" name="t" value="{_e(token)}">'
        f'<input type="hidden" name="acao" value="{_e(acao)}">'
    )


def _aviso(erro: str) -> str:
    return f'<p class="aviso-erro" role="alert">{_e(erro)}</p>' if erro else ""


def _campos_senha_nova() -> str:
    return (
        '<label for="senha">Senha nova'
        f'<input id="senha" name="senha" type="password" required minlength="{SENHA_MINIMA}" '
        f'maxlength="{SENHA_MAXIMA}" autocomplete="new-password"></label>'
        '<label for="senha2">Repita a senha nova'
        f'<input id="senha2" name="senha2" type="password" required minlength="{SENHA_MINIMA}" '
        f'maxlength="{SENHA_MAXIMA}" autocomplete="new-password"></label>'
        f'<p class="ajuda">De {SENHA_MINIMA} a {SENHA_MAXIMA} letras, números ou sinais. '
        "Use uma senha só deste sistema.</p>"
    )


def _campo_codigo() -> str:
    return (
        '<label for="codigo">Código do celular'
        '<input id="codigo" name="codigo" type="text" required maxlength="64" '
        'inputmode="numeric" autocomplete="one-time-code"></label>'
    )


def pagina_link_invalido() -> str:
    corpo = (
        "<h1>Este link não vale mais</h1>"
        f"<p>O link vale {MINUTOS_DO_LINK} minutos e só pode ser usado uma vez. Ele também deixa "
        "de valer depois de 3 erros ou quando o dono gera outro.</p>"
        "<p>Peça um link novo ao dono do sistema.</p>"
    )
    return _pagina("Link inválido", corpo)


def pagina_mensagem(titulo: str, mensagem: str) -> str:
    return _pagina(titulo, f"<h1>{_e(titulo)}</h1><p>{_e(mensagem)}</p>")


def pagina_criar_senha(csrf: str, token: str, email: str, *, erro: str = "") -> str:
    corpo = (
        "<h1>Criar a sua senha</h1>"
        f"<p>Este é o primeiro acesso de <strong>{_e(email)}</strong>. Primeiro crie a senha; "
        "no passo seguinte você liga o código do celular.</p>"
        f"{_aviso(erro)}"
        f'<form method="post" action="{CAMINHO}">{_ocultos(csrf, token, "senha")}'
        f"{_campos_senha_nova()}"
        '<button class="principal" type="submit">Continuar</button></form>'
    )
    return _pagina("Criar a sua senha", corpo)


def pagina_senha_atual(csrf: str, token: str, email: str, *, erro: str = "") -> str:
    corpo = (
        "<h1>Novo código do celular</h1>"
        f"<p>Para trocar o celular de <strong>{_e(email)}</strong>, confirme a sua senha.</p>"
        f"{_aviso(erro)}"
        f'<form method="post" action="{CAMINHO}">{_ocultos(csrf, token, "conferir")}'
        '<label for="senha">Senha atual'
        f'<input id="senha" name="senha" type="password" required maxlength="{SENHA_MAXIMA}" '
        'autocomplete="current-password"></label>'
        '<button class="principal" type="submit">Continuar</button></form>'
    )
    return _pagina("Novo código do celular", corpo)


def pagina_qr(csrf: str, token: str, preparo: PreparoTotp, *, erro: str = "") -> str:
    codigos = "".join(f"<li><code>{_e(c)}</code></li>" for c in preparo.codigos_recuperacao)
    corpo = (
        "<h1>Ligar o código do celular</h1>"
        "<p>Abra um app de códigos no celular (Google Authenticator, Microsoft Authenticator, "
        "1Password, Authy) e aponte a câmera para o quadrado abaixo.</p>"
        f"{_aviso(erro)}"
        f'<div class="qr-caixa" role="img" aria-label="QR code para o app de códigos">'
        f"{qr_svg(preparo.endereco_otpauth)}</div>"
        '<details><summary>Não consigo usar a câmera</summary><p class="ajuda">No app, escolha '
        f'digitar a chave e use esta:</p><p><code class="chave">{_e(preparo.segredo)}</code></p>'
        "</details>"
        "<h2>Códigos de recuperação</h2>"
        '<p class="ajuda">Servem se você perder o celular. Cada um vale uma vez. Guarde agora em '
        "lugar seguro: eles não aparecem de novo.</p>"
        f'<ol class="codigos">{codigos}</ol>'
        f'<form method="post" action="{CAMINHO}">{_ocultos(csrf, token, "codigo")}'
        f"{_campo_codigo()}"
        '<p class="ajuda">Digite os 6 números que o app mostra agora.</p>'
        '<button class="principal" type="submit">Confirmar</button></form>'
    )
    return _pagina("Ligar o código do celular", corpo)


def pagina_codigo(csrf: str, token: str, *, erro: str = "") -> str:
    """O QR code já foi mostrado: só pede o código de novo, ou oferece gerar outro QR code."""
    corpo = (
        "<h1>Confirmar o código do celular</h1>"
        f"{_aviso(erro)}"
        f'<form method="post" action="{CAMINHO}">{_ocultos(csrf, token, "codigo")}'
        f"{_campo_codigo()}"
        '<p class="ajuda">Digite os 6 números que o app mostra agora. Confira se a hora do '
        "celular está certa.</p>"
        '<button class="principal" type="submit">Confirmar</button></form>'
        f'<form method="post" action="{CAMINHO}">{_ocultos(csrf, token, "refazer")}'
        '<p class="ajuda">Não leu o QR code? Gere outro. O anterior e os códigos de recuperação '
        "anteriores deixam de valer.</p>"
        '<button type="submit">Mostrar outro QR code</button></form>'
    )
    return _pagina("Confirmar o código", corpo)


def pagina_senha_do_link(csrf: str, token: str, email: str, *, erro: str = "") -> str:
    corpo = (
        "<h1>Criar uma senha nova</h1>"
        f"<p>Senha nova para <strong>{_e(email)}</strong>. Por segurança, o link só vale junto "
        "com o código do seu celular.</p>"
        f"{_aviso(erro)}"
        f'<form method="post" action="{CAMINHO}">{_ocultos(csrf, token, "trocar")}'
        f"{_campos_senha_nova()}{_campo_codigo()}"
        '<p class="ajuda">São os 6 números do app de códigos. Sem o celular, use um código de '
        "recuperação.</p>"
        '<button class="principal" type="submit">Salvar a senha nova</button></form>'
    )
    return _pagina("Criar uma senha nova", corpo)


def pagina_pronto(titulo: str, mensagem: str, *, dono: bool = False) -> str:
    painel = (
        f'<p><a class="botao" href="{paginas.CAMINHO}">Abrir o painel do dono</a></p>'
        if dono
        else ""
    )
    corpo = (
        f"<h1>{_e(titulo)}</h1><p>{_e(mensagem)}</p>"
        "<p>Para usar, adicione o conector no Claude e entre com o seu e-mail, a sua senha e o "
        f"código do celular.</p>{painel}"
    )
    return _pagina(titulo, corpo)


def pagina_trocar_senha(csrf: str, *, email: str = "", erro: str = "") -> str:
    corpo = (
        "<h1>Trocar a senha</h1>"
        "<p>Informe quem você é e escolha a senha nova. Depois de trocar, você entra de novo "
        "nos aplicativos conectados.</p>"
        f"{_aviso(erro)}"
        f'<form method="post" action="{CAMINHO_SENHA}">'
        f'<input type="hidden" name="csrf" value="{_e(csrf)}">'
        '<label for="email">E-mail'
        f'<input id="email" name="email" type="email" required maxlength="254" '
        f'autocomplete="username" value="{_e(email)}"></label>'
        '<label for="atual">Senha atual'
        '<input id="atual" name="atual" type="password" required maxlength="256" '
        'autocomplete="current-password"></label>'
        f"{_campo_codigo()}{_campos_senha_nova()}"
        '<button class="principal" type="submit">Trocar a senha</button></form>'
        '<p class="ajuda">Esqueceu a senha atual? Peça ao dono do sistema um link de nova '
        "senha.</p>"
    )
    return _pagina("Trocar a senha", corpo)
