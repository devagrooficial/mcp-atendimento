"""Tela Pessoas do painel do dono: quem tem acesso, cadastro e links de uso único.

Senha, chave do 2FA e códigos nunca aparecem aqui. O link gerado aparece uma vez só, para o dono
copiar e entregar à pessoa; o conector não envia e-mail.
"""

from __future__ import annotations

import html
from collections.abc import Sequence

from mcp_atendimento import painel_paginas as paginas
from mcp_atendimento.sistema import DESCRICOES
from mcp_atendimento.usuarios import MINUTOS_DO_LINK, Usuario

CAMINHO = paginas.CAMINHO + "/pessoas"
ACOES = {
    "senha": ("Gerar link de nova senha", "Gerar link de nova senha"),
    "totp": ("Refazer código do celular", "Gerar link para refazer o código do celular"),
    "desativar": ("Desativar", "Desativar esta pessoa"),
    "reativar": ("Reativar", "Reativar esta pessoa"),
}
FEITOS = {
    "desativar": "Pessoa desativada. Os acessos dela caíram na hora.",
    "reativar": "Pessoa reativada.",
}

_e = html.escape


def _csrf(token: str) -> str:
    return f'<input type="hidden" name="csrf" value="{_e(token)}">'


def _campo_codigo(ident: str = "codigo") -> str:
    return (
        f'<label for="{_e(ident)}">Seu código do celular'
        f'<input id="{_e(ident)}" name="codigo" type="text" required maxlength="64" '
        'inputmode="numeric" autocomplete="one-time-code"></label>'
        '<p class="ajuda">Os 6 números do seu app de códigos, para confirmar que é você. '
        "Cada código vale uma vez: espere o próximo se acabou de usar um.</p>"
    )


def _topo(sistema: str, email: str) -> str:
    return paginas.topo(
        "Pessoas",
        f"{sistema} · {email}",
        f'<a class="botao" href="{paginas.CAMINHO}">Voltar ao painel</a>',
    )


def _situacao(pessoa: Usuario) -> str:
    if not pessoa.ativo:
        return '<span class="etiqueta etiqueta-recusada">Desativada</span>'
    if not pessoa.totp_ativo:
        return '<span class="etiqueta etiqueta-erro">Falta o primeiro acesso</span>'
    return '<span class="etiqueta etiqueta-ok">Ativa</span>'


def _acoes(pessoa: Usuario, eu: int) -> str:
    def link(acao: str, perigo: bool = False) -> str:
        classe = "botao botao-perigo" if perigo else "botao"
        return (
            f'<a class="{classe}" href="{CAMINHO}/acao?id={pessoa.id}&amp;acao={acao}">'
            f'{_e(ACOES[acao][0])}<span class="oculto-visual"> de {_e(pessoa.nome)}</span></a>'
        )

    if not pessoa.ativo:
        return link("reativar")
    partes = [link("senha"), link("totp")]
    if pessoa.id != eu:
        partes.append(link("desativar", perigo=True))
    return "".join(partes)


def _tabela(pessoas: Sequence[Usuario], eu: int) -> str:
    if not pessoas:
        return '<p class="ajuda">Nenhuma pessoa encontrada.</p>'
    linhas = "".join(
        "<tr>"
        f'<td data-rotulo="Nome">{_e(p.nome)}{" (você)" if p.id == eu else ""}</td>'
        f'<td data-rotulo="E-mail">{_e(p.email)}</td>'
        f'<td data-rotulo="Papel">{_e(p.papel)}</td>'
        f'<td data-rotulo="Situação">{_situacao(p)}</td>'
        f'<td data-rotulo="Código do celular">{"Ligado" if p.totp_ativo else "Desligado"}</td>'
        f'<td data-rotulo=""><div class="acoes-linha">{_acoes(p, eu)}</div></td></tr>'
        for p in pessoas
    )
    return (
        '<div class="tabela-rolagem"><table class="empilhar"><thead><tr><th>Nome</th>'
        "<th>E-mail</th><th>Papel</th><th>Situação</th><th>Código do celular</th>"
        '<th><span class="oculto-visual">Ações</span></th></tr></thead>'
        f"<tbody>{linhas}</tbody></table></div>"
    )


def _formulario_nova(csrf: str, papeis: Sequence[str], valores: dict[str, str], erro: str) -> str:
    aviso = f'<p class="aviso-erro" role="alert">{_e(erro)}</p>' if erro else ""
    opcoes = "".join(
        f'<option value="{_e(p)}"{" selected" if valores.get("papel") == p else ""}>{_e(p)}'
        "</option>"
        for p in papeis
    )
    explicados = "".join(
        f"<li><strong>{_e(p)}</strong>: {_e(DESCRICOES[p])}.</li>"
        for p in papeis
        if p in DESCRICOES
    )
    return (
        '<section aria-labelledby="h-nova"><h2 id="h-nova">Cadastrar pessoa</h2>'
        '<p class="ajuda">A pessoa nasce sem senha. Você recebe um link para entregar a ela; '
        f"o link vale {MINUTOS_DO_LINK} minutos e uma vez só. É ela quem cria a própria senha e "
        "liga o código do celular.</p>"
        f"{aviso}"
        f'<form class="pessoa-nova" method="post" action="{CAMINHO}/nova">{_csrf(csrf)}'
        '<label for="nome">Nome'
        f'<input id="nome" name="nome" type="text" required maxlength="120" '
        f'autocomplete="off" value="{_e(valores.get("nome", ""))}"></label>'
        '<label for="email">E-mail'
        f'<input id="email" name="email" type="email" required maxlength="254" '
        f'autocomplete="off" value="{_e(valores.get("email", ""))}"></label>'
        f'<label for="papel">Papel<select id="papel" name="papel" required>{opcoes}</select>'
        "</label>"
        f'<ul class="ajuda papeis">{explicados}</ul>'
        f"{_campo_codigo()}"
        '<button class="principal" type="submit">Cadastrar e gerar o link</button></form>'
        "</section>"
    )


def pagina_pessoas(
    pessoas: Sequence[Usuario],
    *,
    eu: int,
    papeis: Sequence[str],
    sistema: str,
    email: str,
    csrf: str,
    busca: str = "",
    feito: str = "",
    erro: str = "",
    valores: dict[str, str] | None = None,
) -> str:
    termo = busca.strip().lower()
    vistas = (
        [p for p in pessoas if termo in p.nome.lower() or termo in p.email] if termo else pessoas
    )
    aviso = (
        f'<p class="aviso-info" role="status">{_e(FEITOS[feito])}</p>' if feito in FEITOS else ""
    )
    corpo = (
        f"{aviso}"
        '<section aria-labelledby="h-pessoas"><h2 id="h-pessoas">Quem tem acesso</h2>'
        '<p class="ajuda">Ninguém é apagado: quem sai é desativado e perde o acesso na hora. '
        "Senhas e códigos nunca aparecem aqui.</p>"
        f'<form class="exportar" method="get" action="{CAMINHO}">'
        '<label for="busca">Buscar por nome ou e-mail'
        f'<input id="busca" name="busca" type="text" maxlength="100" value="{_e(busca)}">'
        '</label><button type="submit">Buscar</button></form>'
        f"{_tabela(vistas, eu)}</section>"
        f"{_formulario_nova(csrf, papeis, valores or {}, erro)}"
    )
    return paginas._pagina("Pessoas", corpo, topo=_topo(sistema, email))


def pagina_confirmar(
    pessoa: Usuario, acao: str, csrf: str, *, sistema: str, email: str, erro: str = ""
) -> str:
    explicacoes = {
        "senha": (
            "Você recebe um link para entregar à pessoa. Com ele e o código do celular dela, "
            "ela cria uma senha nova. Se ela ainda não fez o primeiro acesso, o link serve "
            "para criar a senha e ligar o código do celular."
        ),
        "totp": (
            "Para quem trocou ou perdeu o celular. Você recebe um link para entregar à pessoa. "
            "Com ele e a senha atual, ela liga o código no celular novo. Os códigos de "
            "recuperação antigos deixam de valer."
        ),
        "desativar": (
            "A pessoa perde o acesso agora e os aplicativos dela são desconectados. Nada é "
            "apagado, e você pode reativar depois."
        ),
        "reativar": "A pessoa volta a entrar com a senha e o código do celular que já tinha.",
    }
    aviso = f'<p class="aviso-erro" role="alert">{_e(erro)}</p>' if erro else ""
    classe = "botao-perigo" if acao == "desativar" else "principal"
    corpo = (
        f"<h1>{_e(ACOES[acao][1])}</h1>"
        f"<p><strong>{_e(pessoa.nome)}</strong> ({_e(pessoa.email)}, papel {_e(pessoa.papel)})"
        f"</p><p>{_e(explicacoes[acao])}</p>{aviso}"
        f'<form method="post" action="{CAMINHO}/acao">{_csrf(csrf)}'
        f'<input type="hidden" name="id" value="{pessoa.id}">'
        f'<input type="hidden" name="acao" value="{_e(acao)}">'
        f"{_campo_codigo()}"
        f'<div class="botoes"><button class="{classe}" type="submit">Confirmar</button>'
        f'<a class="botao" href="{CAMINHO}">Voltar</a></div></form>'
    )
    return paginas._pagina(ACOES[acao][1], corpo, simples=True)


def pagina_link(pessoa: Usuario, endereco: str, tipo: str, *, nova: bool = False) -> str:
    serve = {
        "primeiro_acesso": "criar a senha e ligar o código do celular",
        "senha": "criar uma senha nova (vai pedir o código do celular dela)",
        "totp": "ligar o código num celular novo (vai pedir a senha atual dela)",
    }[tipo]
    titulo = "Pessoa cadastrada" if nova else "Link gerado"
    corpo = (
        f"<h1>{titulo}</h1>"
        f"<p>Entregue este link a <strong>{_e(pessoa.nome)}</strong> ({_e(pessoa.email)}). "
        f"Ele serve para {serve}.</p>"
        f'<p><code class="link-unico">{_e(endereco)}</code></p>'
        f'<p class="ajuda">Vale {MINUTOS_DO_LINK} minutos e uma vez só. Ele aparece só agora: '
        "copie antes de sair desta página. Mande por um canal seu de confiança; o conector não "
        "envia e-mail. Se vencer, gere outro.</p>"
        f'<p><a class="botao" href="{CAMINHO}">Voltar para Pessoas</a></p>'
    )
    return paginas._pagina(titulo, corpo, simples=True)
