"""Telas da ligação com o WhatsApp, do horário, de quem está esperando e das regras.

A credencial só entra: nenhuma tela mostra de volta o que foi digitado, nem quando dá erro. Nome e
telefone de cliente aparecem só em 'Quem está esperando', para o dono.
"""

from __future__ import annotations

import html
from collections.abc import Mapping, Sequence
from datetime import datetime

from mcp_atendimento import painel_paginas as paginas
from mcp_atendimento.calculos import DIAS, Atendimento, avisos_do_alcance, duracao
from mcp_atendimento.cofre import (
    MAX_CAMPO,
    MAX_GUARDA,
    MAX_TEXTO,
    MAX_TITULO,
    MIN_GUARDA,
    Ligacao,
    Regra,
)
from mcp_atendimento.conversas import Achado, Esperando
from mcp_atendimento.ligacao import TipoDeLigacao
from mcp_atendimento.numeros import Alcance
from mcp_atendimento.painel_pessoas import _campo_codigo

CAMINHO_LIGACAO = paginas.CAMINHO + "/ligacao"
CAMINHO_ESPERANDO = paginas.CAMINHO + "/esperando"
CAMINHO_ATENDIMENTO = paginas.CAMINHO + "/atendimento"
CAMINHO_REGRAS = paginas.CAMINHO + "/regras"
FEITOS = {
    "ligar": "WhatsApp ligado. A credencial foi conferida e guardada cifrada.",
    "desligar": "WhatsApp desligado. A credencial foi apagada do conector.",
    "horario": "Horário e prazo salvos.",
    "apagar": "Contato apagado, com todas as datas de mensagens dele.",
    "salvar": "Regra salva. O Claude já pode usar.",
    "retirar": "Regra retirada. O Claude não vê mais.",
}

_e = html.escape
_csrf = paginas._csrf


def _avisos(erro: str, feito: str) -> str:
    texto = f'<p class="aviso-erro" role="alert">{_e(erro)}</p>' if erro else ""
    if feito in FEITOS:
        texto += f'<p class="aviso-info" role="status">{_e(FEITOS[feito])}</p>'
    return texto


def _topo(titulo: str, sistema: str, email: str) -> str:
    voltar = f'<a class="botao" href="{paginas.CAMINHO}">Voltar ao painel</a>'
    return paginas.topo(titulo, f"{sistema} · {email}", voltar)


def _formulario_ligacao(tipo: TipoDeLigacao, csrf: str, trocar: bool) -> str:
    campos = ""
    for campo in tipo.campos:
        nome = _e(f"{tipo.codigo}__{campo.nome}")
        tipo_html = "password" if campo.segredo else "text"
        ajuda = f'<p class="ajuda">{_e(campo.ajuda)}</p>' if campo.ajuda else ""
        campos += (
            f'<label for="{nome}">{_e(campo.rotulo)}'
            f'<input id="{nome}" name="{nome}" type="{tipo_html}" required '
            f'maxlength="{MAX_CAMPO}" autocomplete="off"></label>{ajuda}'
        )
    return (
        f"<h3>{_e(tipo.nome)}</h3>"
        f'<form class="pessoa-nova" method="post" action="{CAMINHO_LIGACAO}">'
        f'{_csrf(csrf)}<input type="hidden" name="acao" value="ligar">'
        f'<input type="hidden" name="tipo" value="{_e(tipo.codigo)}">{campos}'
        f"{_campo_codigo(f'codigo-{tipo.codigo}')}"
        f'<button class="principal" type="submit">'
        f"{'Trocar a credencial' if trocar else 'Conferir e ligar'}</button></form>"
    )


def _situacao(ligacao: Ligacao | None, tipos: Mapping[str, TipoDeLigacao]) -> str:
    if ligacao is None:
        return (
            '<p><span class="etiqueta etiqueta-erro">Desligado</span></p>'
            '<p class="ajuda">Enquanto não houver ligação, o Claude responde que não há '
            "WhatsApp ligado.</p>"
        )
    tipo = tipos.get(ligacao.tipo)
    nome = tipo.nome if tipo else ligacao.tipo
    return (
        '<p><span class="etiqueta etiqueta-ok">Ligado</span> '
        f"<strong>{_e(nome)}</strong> desde {_e(paginas._a_data_hora(ligacao.ligado_em))}.</p>"
        '<p class="ajuda">A credencial fica cifrada e nunca aparece aqui.</p>'
    )


def _desligar(csrf: str) -> str:
    return (
        '<section aria-labelledby="h-desligar"><details><summary id="h-desligar">'
        'Desligar o WhatsApp</summary><p class="ajuda">A credencial é apagada do conector e o '
        "Claude deixa de "
        "responder sobre o atendimento. O WhatsApp da empresa continua igual. As datas já "
        "guardadas somem no fim do prazo de guarda. Cancele o token também no painel da "
        "Meta.</p>"
        f'<form class="pessoa-nova" method="post" action="{CAMINHO_LIGACAO}">{_csrf(csrf)}'
        '<input type="hidden" name="acao" value="desligar">'
        '<label for="codigo-desligar">Seu código do celular'
        '<input id="codigo-desligar" name="codigo" type="text" required maxlength="64" '
        'inputmode="numeric" autocomplete="one-time-code"></label>'
        '<button class="botao-perigo" type="submit">Desligar</button></form></details></section>'
    )


def _para_a_meta(endereco: str, codigo: str) -> str:
    return (
        '<section aria-labelledby="h-meta"><h2 id="h-meta">O que colar no painel da Meta</h2>'
        '<p class="ajuda">Em WhatsApp, Configuração, Webhook. Assine o campo messages e, para '
        "saber quem já foi respondido, smb_message_echoes ou standby. A Meta só chama endereço "
        "https público: em localhost, só a demonstração funciona.</p>"
        f'<p>Endereço: <code class="quebra">{_e(endereco)}</code></p>'
        "<details><summary>Mostrar o código de verificação</summary>"
        f'<p><code class="quebra">{_e(codigo)}</code></p></details></section>'
    )


def pagina_ligacao(
    ligacao: Ligacao | None,
    tipos: Mapping[str, TipoDeLigacao],
    *,
    sistema: str,
    email: str,
    csrf: str,
    endereco: str,
    codigo: str = "",
    erro: str = "",
    feito: str = "",
) -> str:
    formularios = "".join(_formulario_ligacao(t, csrf, ligacao is not None) for t in tipos.values())
    corpo = (
        f"{_avisos(erro, feito)}"
        '<section aria-labelledby="h-situacao"><h2 id="h-situacao">Situação</h2>'
        f"{_situacao(ligacao, tipos)}</section>"
        f"{_para_a_meta(endereco, codigo) if ligacao and codigo else ''}"
        '<section aria-labelledby="h-ligar"><h2 id="h-ligar">'
        f"{'Trocar a credencial' if ligacao else 'Ligar o WhatsApp'}</h2>"
        '<p class="ajuda">O conector confere a credencial antes de guardar. Ele recebe só o aviso '
        "de cada mensagem, joga fora o texto na chegada e nunca envia nada.</p>"
        f"{formularios}</section>{_desligar(csrf) if ligacao else ''}"
    )
    return paginas._pagina(
        "Ligação com o WhatsApp", corpo, topo=_topo("Ligação com o WhatsApp", sistema, email)
    )


# --- horário e prazo de guarda ---


def pagina_atendimento(
    a: Atendimento,
    *,
    sistema: str,
    email: str,
    csrf: str,
    erro: str = "",
    feito: str = "",
    valores: Mapping[str, str] | None = None,
) -> str:
    if valores is None:
        valores = {
            "guarda": str(a.dias_de_guarda),
            "abre": f"{a.abre:%H:%M}" if a.abre else "",
            "fecha": f"{a.fecha:%H:%M}" if a.fecha else "",
            **{f"dia_{d}": "1" for d in a.dias},
        }
    dias = "".join(
        f'<label class="opcao"><input type="checkbox" name="dia_{n}" value="1"'
        f"{' checked' if valores.get(f'dia_{n}') else ''}> {_e(nome.capitalize())}</label>"
        for n, nome in enumerate(DIAS)
    )
    corpo = (
        f"{_avisos(erro, feito)}"
        f'<form class="ficha" method="post" action="{CAMINHO_ATENDIMENTO}">{_csrf(csrf)}'
        '<section aria-labelledby="h-horario"><h2 id="h-horario">Horário de atendimento</h2>'
        '<p class="ajuda">Com ele, o tempo de resposta também é contado sem a noite e os dias '
        "fechados. Feriado conta como dia comum. Deixe tudo vazio para não informar.</p>"
        f'<fieldset class="opcoes"><legend>Dias em que atende</legend>{dias}</fieldset>'
        '<label for="abre">Abre às<input id="abre" name="abre" type="time" '
        f'value="{_e(valores.get("abre", ""))}"></label>'
        '<label for="fecha">Fecha às<input id="fecha" name="fecha" type="time" '
        f'value="{_e(valores.get("fecha", ""))}"></label></section>'
        '<section aria-labelledby="h-guarda"><h2 id="h-guarda">Prazo de guarda</h2>'
        '<p class="ajuda">Depois desse prazo, as datas das mensagens e os contatos são apagados '
        "de vez. Diminuir o prazo tira na hora o que ficou de fora, sem volta.</p>"
        '<label for="guarda">Guardar por quantos dias<input id="guarda" name="guarda" '
        f'type="number" min="{MIN_GUARDA}" max="{MAX_GUARDA}" required '
        f'value="{_e(valores.get("guarda", ""))}"></label>{_campo_codigo()}'
        '<div class="botoes"><button class="principal" type="submit">Salvar</button></div>'
        "</section></form>"
    )
    return paginas._pagina("Horário e prazo", corpo, topo=_topo("Horário e prazo", sistema, email))


# --- quem está esperando ---


def _telefone(numeros: str) -> str:
    if len(numeros) in (12, 13) and numeros.startswith("55"):
        return f"+55 {numeros[2:4]} {numeros[4:-4]}-{numeros[-4:]}"
    return f"+{numeros}" if numeros else "Não informado pela Meta"


def _tabela(lista: Sequence[Esperando], total: int, agora: datetime) -> str:
    linhas = "".join(
        f'<tr><td data-rotulo="Marcador">Cliente {e.contato}</td>'
        f'<td data-rotulo="Nome">{_e(e.nome) or "Sem nome"}</td>'
        f'<td data-rotulo="Telefone">{_e(_telefone(e.telefone))}</td>'
        f'<td data-rotulo="Esperando há">'
        f"{_e(duracao((agora - e.desde).total_seconds())['texto'])}</td>"
        f'<td data-rotulo="Mensagens">{e.mensagens}</td></tr>'
        for e in lista
    )
    resto = (
        f'<p class="ajuda">Mostrando os {len(lista)} que esperam há mais tempo, de {total}.</p>'
        if total > len(lista)
        else ""
    )
    return (
        '<div class="tabela-rolagem"><table class="empilhar"><thead><tr>'
        "<th>Marcador</th><th>Nome</th>"
        "<th>Telefone</th><th>Esperando há</th><th>Mensagens</th></tr></thead>"
        f"<tbody>{linhas}</tbody></table></div>{resto}"
    )


def _recebimento(alcance: Alcance) -> str:
    def quando(valor: datetime | None) -> str:
        return "nenhuma" if valor is None else _e(paginas._a_data_hora(valor))

    texto = (
        f'<p class="ajuda">Última mensagem recebida: {quando(alcance.ultima_recebida)}. '
        f"Última resposta da empresa: {quando(alcance.ultima_resposta)}.</p>"
    )
    return texto + "".join(
        f'<p class="aviso-info">{_e(aviso)}</p>' for aviso in avisos_do_alcance(alcance)
    )


def _formulario_apagar(achados: Sequence[Achado], havia_mais: bool, csrf: str) -> str:
    opcoes = "".join(
        f'<label class="opcao"><input type="radio" name="contato" value="{a.contato}" required> '
        f"<span>Cliente {a.contato}: {_e(a.nome) or 'Sem nome'}, {_e(_telefone(a.telefone))}, "
        f"última mensagem em {_e(paginas._a_data_hora(a.ultima))}</span></label>"
        for a in achados
    )
    mais = (
        '<p class="ajuda">Há mais contatos com esse nome. Procure pelo telefone.</p>'
        if havia_mais
        else ""
    )
    return (
        f'<form class="ficha" method="post" action="{CAMINHO_ESPERANDO}">{_csrf(csrf)}'
        '<input type="hidden" name="acao" value="apagar">'
        f'<fieldset class="opcoes"><legend>Quem é a pessoa?</legend>{opcoes}</fieldset>{mais}'
        f"{_campo_codigo()}"
        '<div class="botoes"><button class="botao-perigo" type="submit">Apagar contato</button>'
        f'<a class="botao" href="{CAMINHO_ESPERANDO}">Cancelar</a></div></form>'
    )


def _apagar(achados: Sequence[Achado], havia_mais: bool, csrf: str) -> str:
    return (
        '<section aria-labelledby="h-apagar"><h2 id="h-apagar">Apagar um contato</h2>'
        '<p class="ajuda">Para quando a pessoa pedir. Apaga nome, telefone e todas as datas dela '
        "no conector, sem volta. As conversas no WhatsApp da empresa não mudam. Se ela escrever "
        "de novo, volta a aparecer.</p>"
        + (
            _formulario_apagar(achados, havia_mais, csrf)
            if achados
            else f'<form class="ficha" method="post" action="{CAMINHO_ESPERANDO}">{_csrf(csrf)}'
            '<input type="hidden" name="acao" value="procurar">'
            '<label for="quem">Telefone com DDD, nome ou marcador (Cliente 12)'
            '<input id="quem" name="quem" type="text" required maxlength="80" autocomplete="off">'
            '</label><div class="botoes"><button type="submit">Procurar</button></div></form>'
        )
        + "</section>"
    )


def pagina_esperando(
    lista: Sequence[Esperando],
    total: int,
    alcance: Alcance | None,
    *,
    agora: datetime,
    sistema: str,
    email: str,
    csrf: str,
    erro: str = "",
    feito: str = "",
    achados: Sequence[Achado] = (),
    havia_mais: bool = False,
) -> str:
    """`alcance` None = nenhum WhatsApp ligado."""
    if alcance is None:
        miolo = '<p class="ajuda">Nenhum WhatsApp está ligado ao conector.</p>'
    elif alcance.ultima_resposta is None:
        miolo = _recebimento(alcance) + (
            '<p class="ajuda">A ligação ainda não trouxe nenhuma resposta enviada pela empresa. '
            "Sem isso não dá para saber quem já foi respondido.</p>"
        )
    elif not lista:
        miolo = _recebimento(alcance) + (
            '<p class="ajuda">Ninguém está esperando resposta agora.</p>'
        )
    else:
        miolo = _recebimento(alcance) + _tabela(lista, total, agora)
    lista_html = (
        '<section aria-labelledby="h-lista"><h2 id="h-lista">Sem resposta</h2>'
        '<p class="ajuda">Só você vê esta lista: o Claude recebe apenas o marcador. Para '
        f"responder, use o WhatsApp da empresa.</p>{miolo}</section>"
    )
    apagar = _apagar(achados, havia_mais, csrf)
    # Com a pessoa procurada na tela, ela vem primeiro.
    corpo = _avisos(erro, feito) + (apagar + lista_html if achados else lista_html + apagar)
    return paginas._pagina(
        "Quem está esperando", corpo, topo=_topo("Quem está esperando", sistema, email)
    )


# --- regras da empresa ---


def _formulario_regra(csrf: str, ident: int | None, valores: Mapping[str, str]) -> str:
    escondido = "" if ident is None else f'<input type="hidden" name="id" value="{ident}">'
    cancelar = "" if ident is None else f'<a class="botao" href="{CAMINHO_REGRAS}">Cancelar</a>'
    return (
        '<section aria-labelledby="h-escrever"><h2 id="h-escrever">'
        f"{'Escrever regra' if ident is None else 'Mudar regra'}</h2>"
        '<p class="ajuda">Exemplo: "Fechamos para almoço das 12h às 13h: espera nesse horário é '
        'normal". Todos os papéis leem estas regras: não escreva senha, nome de cliente nem outro '
        "dado pessoal.</p>"
        f'<form class="ficha" method="post" action="{CAMINHO_REGRAS}">{_csrf(csrf)}{escondido}'
        '<input type="hidden" name="acao" value="salvar">'
        '<label for="titulo">Título'
        f'<input id="titulo" name="titulo" type="text" required maxlength="{MAX_TITULO}" '
        f'autocomplete="off" value="{_e(valores.get("titulo", ""))}"></label>'
        '<label for="texto">Regra'
        f'<textarea id="texto" name="texto" rows="5" required maxlength="{MAX_TEXTO}">'
        f"{_e(valores.get('texto', ''))}</textarea></label>"
        f'<div class="botoes"><button class="principal" type="submit">Salvar regra</button>'
        f"{cancelar}</div></form></section>"
    )


def pagina_regras(
    regras: Sequence[Regra],
    *,
    sistema: str,
    email: str,
    csrf: str,
    editar: int | None = None,
    erro: str = "",
    feito: str = "",
    valores: Mapping[str, str] | None = None,
) -> str:
    editada = next((r for r in regras if r.id == editar), None)
    if valores is None:
        valores = {"titulo": editada.titulo, "texto": editada.texto} if editada else {}
    itens = "".join(
        f'<h3>{_e(r.titulo)}</h3><p class="regra-texto">{_e(r.texto)}</p>'
        f'<div class="acoes-linha"><a class="botao" href="{CAMINHO_REGRAS}?editar={r.id}">Mudar'
        f'<span class="oculto-visual"> {_e(r.titulo)}</span></a>'
        f'<form method="post" action="{CAMINHO_REGRAS}">{_csrf(csrf)}'
        f'<input type="hidden" name="id" value="{r.id}">'
        '<input type="hidden" name="acao" value="retirar">'
        f'<button class="botao-perigo" type="submit">Retirar<span class="oculto-visual"> '
        f"{_e(r.titulo)}</span></button></form></div>"
        for r in regras
    )
    corpo = (
        f"{_avisos(erro, feito)}"
        '<section aria-labelledby="h-lista"><h2 id="h-lista">Regras que o Claude lê</h2>'
        f"{itens or '<p class=ajuda>Ainda não há nenhuma regra.</p>'}</section>"
        f"{_formulario_regra(csrf, editada.id if editada else None, valores)}"
    )
    return paginas._pagina(
        "Regras da empresa", corpo, topo=_topo("Regras da empresa", sistema, email)
    )
