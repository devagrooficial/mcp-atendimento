"""Páginas do painel do dono, em HTML próprio. Nada vem de fora: sem fonte, script ou imagem alheia.

O estilo e o script ficam em `painel_estatico/` e são servidos pelo próprio painel. A página não
tem script nem estilo escrito dentro dela (a CSP só aceita arquivos do mesmo endereço). O gráfico
é um SVG montado aqui, e cada dado que veio do log é escapado antes de entrar no HTML.
"""

from __future__ import annotations

import html
import json
from datetime import date, datetime, timedelta
from pathlib import Path
from typing import Any

from mcp_atendimento import marca
from mcp_atendimento.exportar_log import FUSO
from mcp_atendimento.painel_dados import Aplicativo, Consulta, DiaDaSerie, Numeros, Visao

PASTA_ESTATICA = Path(__file__).parent / "painel_estatico"
CAMINHO = "/painel"
CAMINHO_DADOS = "/painel/dados.json"
CAMINHO_MARCA = "/painel/marca"

CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; "
    "form-action 'self'; base-uri 'none'; frame-ancestors 'none'; object-src 'none'"
)

_e = html.escape


def _a_hora(quando: datetime, agora: datetime) -> str:
    local = quando.astimezone(FUSO)
    if local.date() == agora.astimezone(FUSO).date():
        return local.strftime("%H:%M:%S")
    return local.strftime("%d/%m %H:%M")


def _a_data_hora(quando: datetime) -> str:
    return quando.astimezone(FUSO).strftime("%d/%m/%Y %H:%M")


def _tempo(ms: float | int | None) -> str:
    if ms is None:
        return "—"
    if ms < 1000:
        return f"{round(ms)} ms"
    return f"{ms / 1000:.1f} s".replace(".", ",")


def numeros_texto(n: Numeros) -> dict[str, str]:
    return {
        "perguntas": str(n.perguntas),
        "recusadas": str(n.recusadas),
        "tempo": _tempo(n.tempo_medio_ms),
        "cache": str(n.do_cache),
    }


def consulta_texto(c: Consulta, agora: datetime) -> dict[str, Any]:
    rotulo = {"ok": "OK", "recusada": "Recusada", "erro": "Erro"}[c.situacao]
    return {
        "hora": _a_hora(c.quando, agora),
        "pessoa": c.pessoa,
        "area": ", ".join(c.areas) if c.areas else "—",
        "linhas": "—" if c.linhas is None else str(c.linhas),
        "tempo": _tempo(c.duracao_ms),
        "situacao": c.situacao,
        "rotulo": rotulo,
        "motivo": c.motivo,
        "cache": c.do_cache,
    }


def assinatura_dos_aplicativos(aplicativos: tuple[Aplicativo, ...]) -> str:
    return ",".join(sorted(a.client_id for a in aplicativos))


def dados_ao_vivo(visao: Visao, agora: datetime) -> dict[str, Any]:
    """O JSON da atualização ao vivo. Só textos já prontos: nunca valor de resultado."""
    return {
        "estado": {
            "codigo": visao.estado.codigo,
            "titulo": visao.estado.titulo,
            "detalhe": visao.estado.detalhe,
        },
        "apps": assinatura_dos_aplicativos(visao.aplicativos),
        "numeros": numeros_texto(visao.numeros),
        "consultas": [consulta_texto(c, agora) for c in visao.consultas],
        "atualizado": agora.astimezone(FUSO).strftime("%H:%M:%S"),
    }


def _teto(maximo: int) -> int:
    """Um valor "redondo" para o topo do gráfico."""
    if maximo <= 4:
        return 4
    for passo in (5, 10, 20, 25, 50, 100, 200, 250, 500, 1000):
        if maximo <= passo:
            return passo
    return ((maximo // 1000) + 1) * 1000


def grafico_svg(serie: tuple[DiaDaSerie, ...]) -> str:
    """Gráfico de barras das perguntas por dia, em SVG (sem script e sem biblioteca)."""
    largura, altura = 420, 210
    esquerda, direita, topo, base = 34, 8, 18, 30
    area_larga = largura - esquerda - direita
    area_alta = altura - topo - base
    teto = _teto(max((d.perguntas for d in serie), default=0))
    passo = area_larga / max(len(serie), 1)
    larg_barra = passo * 0.62
    resumo = ", ".join(f"{d.dia.strftime('%d/%m')}: {d.perguntas}" for d in serie)
    partes = [
        f'<svg viewBox="0 0 {largura} {altura}" role="img" '
        f'aria-label="{_e("Perguntas por dia nos últimos 14 dias. " + resumo)}" '
        'xmlns="http://www.w3.org/2000/svg">'
    ]
    for i in range(5):
        valor = teto * i / 4
        y = topo + area_alta - area_alta * i / 4
        classe = "eixo" if i == 0 else "linha-grade"
        partes.append(
            f'<line class="{classe}" x1="{esquerda}" y1="{y:.1f}" x2="{largura - direita}" '
            f'y2="{y:.1f}"/>'
            f'<text x="{esquerda - 5}" y="{y + 4:.1f}" text-anchor="end">{valor:g}</text>'
        )
    for i, d in enumerate(serie):
        x = esquerda + passo * i + (passo - larg_barra) / 2
        h = area_alta * d.perguntas / teto
        y = topo + area_alta - h
        rotulo = f"{d.dia.strftime('%d/%m')}: {d.perguntas}"
        if d.perguntas > 0:
            partes.append(
                f'<rect class="barra" x="{x:.1f}" y="{y:.1f}" width="{larg_barra:.1f}" '
                f'height="{h:.1f}" rx="2"><title>{_e(rotulo)}</title></rect>'
                f'<text class="valor" x="{x + larg_barra / 2:.1f}" y="{y - 4:.1f}" '
                f'text-anchor="middle">{d.perguntas}</text>'
            )
        mostrar = (len(serie) - 1 - i) % 2 == 0  # o último dia sempre, depois de 2 em 2
        if mostrar:
            partes.append(
                f'<text x="{x + larg_barra / 2:.1f}" y="{altura - 10}" text-anchor="middle">'
                f"{d.dia.strftime('%d/%m')}</text>"
            )
    partes.append("</svg>")
    return "".join(partes)


def _csrf(token: str) -> str:
    return f'<input type="hidden" name="csrf" value="{_e(token)}">'


def topo(titulo: str, quem: str, acao: str) -> str:
    """Barra do topo: logo, nome da tela, quem está usando e um botão à direita."""
    return (
        f'<header class="topo"><div class="topo-marca">{marca.logo(CAMINHO_MARCA)}'
        f'<div class="topo-titulo"><h1>{_e(titulo)}</h1><p class="quem">{_e(quem)}</p></div>'
        f"</div>{acao}</header>"
    )


def _pagina(
    titulo: str,
    corpo: str,
    *,
    com_script: bool = False,
    simples: bool = False,
    cartao: bool = True,
    topo: str = "",
    selo: str = "Painel do dono",
) -> str:
    """A página inteira. `simples` é a tela curta e centrada (entrar, avisos)."""
    script = f'<script src="{CAMINHO}/painel.js" defer></script>' if com_script else ""
    classe = ""
    if simples:
        classe = ' class="pagina-simples cartao-vivo"' if cartao else ' class="pagina-simples"'
        topo = (
            f'<header class="simples-topo">{marca.logo(CAMINHO_MARCA)}'
            f'<span class="selo"><span class="ponto" aria-hidden="true"></span>{_e(selo)}'
            "</span></header>"
        )
    return (
        '<!doctype html><html lang="pt-BR"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        '<meta name="color-scheme" content="dark light">'
        f"<title>{_e(titulo)}</title>{marca.icone(CAMINHO_MARCA)}"
        f'<link rel="stylesheet" href="{CAMINHO}/painel.css">{script}</head>'
        f'<body><a class="pular" href="#conteudo">Ir para o conteúdo</a>{topo}'
        f'<main id="conteudo"{classe}>{corpo}</main>'
        '<footer class="rodape">Conector de atendimento · sysAlmeida</footer></body></html>'
    )


def pagina_login(csrf: str, *, email: str = "", erro: str = "") -> str:
    aviso = f'<p class="aviso-erro" role="alert">{_e(erro)}</p>' if erro else ""
    corpo = (
        "<h1>Entrar no painel</h1>"
        "<p>Entre com o seu e-mail, a sua senha e o código do celular.</p>"
        f"{aviso}"
        f'<form method="post" action="{CAMINHO}/entrar">{_csrf(csrf)}'
        '<label for="email">E-mail'
        f'<input id="email" name="email" type="email" required maxlength="254" '
        f'autocomplete="username" value="{_e(email)}"></label>'
        '<label for="senha">Senha'
        '<input id="senha" name="senha" type="password" required maxlength="256" '
        'autocomplete="current-password"></label>'
        '<label for="codigo">Código do celular'
        '<input id="codigo" name="codigo" type="text" required maxlength="64" '
        'inputmode="numeric" autocomplete="one-time-code"></label>'
        '<p class="ajuda">São os 6 números do app de códigos. Se perdeu o celular, use um '
        "código de recuperação.</p>"
        '<button class="principal" type="submit">Entrar</button></form>'
    )
    return _pagina("Entrar no painel", corpo, simples=True)


def pagina_proibido() -> str:
    corpo = (
        "<h1>Esta área é só para o dono</h1>"
        "<p>Você entrou com a senha certa, mas o seu perfil não pode ver o painel. "
        "Só o dono do sistema pode.</p>"
        "<p>Se você deveria ter acesso, peça ao dono para mudar o seu perfil.</p>"
        f'<p><a class="botao" href="{CAMINHO}/entrar">Voltar</a></p>'
    )
    return _pagina("Acesso restrito", corpo, simples=True)


def pagina_mensagem(titulo: str, mensagem: str) -> str:
    corpo = (
        f"<h1>{_e(titulo)}</h1><p>{_e(mensagem)}</p>"
        f'<p><a class="botao" href="{CAMINHO}">Voltar ao painel</a></p>'
    )
    return _pagina(titulo, corpo, simples=True)


def pagina_confirmar_desconexao(app: Aplicativo, csrf: str) -> str:
    corpo = (
        "<h1>Desconectar este aplicativo?</h1>"
        f"<p><strong>{_e(app.nome)}</strong> vai perder o acesso aos dados agora. "
        "Para voltar a usar, será preciso entrar de novo, com senha e código do celular.</p>"
        f'<form method="post" action="{CAMINHO}/desconectar">{_csrf(csrf)}'
        f'<input type="hidden" name="app" value="{_e(app.client_id)}">'
        '<div class="botoes"><button class="botao-perigo" type="submit">Sim, desconectar</button>'
        f'<a class="botao" href="{CAMINHO}">Não, voltar</a></div></form>'
    )
    return _pagina("Desconectar aplicativo", corpo, simples=True)


def _quadro_estado(visao: Visao) -> str:
    e = visao.estado
    return (
        f'<section id="estado" class="cartao estado estado-{_e(e.codigo)}" '
        'aria-labelledby="estado-titulo">'
        '<span class="bolinha" aria-hidden="true"></span>'
        f'<div><p class="titulo" id="estado-titulo">{_e(e.titulo)}</p>'
        f'<p class="detalhe" id="estado-detalhe">{_e(e.detalhe)}</p></div></section>'
    )


def _quem(pessoas: tuple[str, ...]) -> str:
    return ", ".join(pessoas)


def _quadro_aplicativos(visao: Visao, csrf: str) -> str:
    if not visao.aplicativos:
        miolo = (
            '<p class="ajuda">Nenhum aplicativo está conectado. Para conectar, adicione o '
            "conector no Claude e entre com a sua conta.</p>"
        )
    else:
        linhas = []
        for app in visao.aplicativos:
            ultimo = (
                "ainda não leu nada" if app.ultimo_uso is None else _a_data_hora(app.ultimo_uso)
            )
            linhas.append(
                "<tr>"
                f'<td data-rotulo="Aplicativo">{_e(app.nome)}</td>'
                f'<td data-rotulo="Quem">{_e(_quem(app.pessoas))}</td>'
                f'<td data-rotulo="Conectado desde">{_e(_a_data_hora(app.desde))}</td>'
                f'<td data-rotulo="Última pergunta">{_e(ultimo)}</td>'
                f'<td data-rotulo=""><a class="botao botao-perigo" '
                f'href="{CAMINHO}/desconectar?app={_e(app.client_id)}">'
                f'Desconectar<span class="oculto-visual"> {_e(app.nome)}</span></a></td></tr>'
            )
        miolo = (
            '<div class="tabela-rolagem"><table class="empilhar"><thead><tr>'
            "<th>Aplicativo</th><th>Quem</th><th>Conectado desde</th><th>Última pergunta</th>"
            '<th><span class="oculto-visual">Ação</span></th></tr></thead><tbody>'
            + "".join(linhas)
            + "</tbody></table></div>"
        )
    return (
        '<section aria-labelledby="h-apps"><h2 id="h-apps">Quem está conectado</h2>'
        f"{miolo}</section>"
    )


def _quadro_numeros(n: Numeros) -> str:
    textos = numeros_texto(n)
    itens = [
        ("perguntas", "Perguntas hoje", "Tudo o que o Claude pediu hoje."),
        ("recusadas", "Recusadas", "Pedidos que o conector barrou."),
        ("tempo", "Tempo médio", "Das consultas que deram certo."),
        ("cache", "Do cache", "Respostas prontas, lidas há pouco."),
    ]
    blocos = "".join(
        '<div class="cartao numero">'
        f'<p class="rotulo">{_e(rotulo)}</p>'
        f'<p class="valor" id="numero-{chave}">{_e(textos[chave])}</p>'
        f'<p class="nota">{_e(nota)}</p></div>'
        for chave, rotulo, nota in itens
    )
    return (
        '<section aria-labelledby="h-numeros"><h2 id="h-numeros">Hoje</h2>'
        f'<div class="numeros">{blocos}</div></section>'
    )


def _quadro_ligacao(ligacao: str) -> str:
    if ligacao:
        texto = (
            f"O conector está ligado a: <strong>{_e(ligacao)}</strong>. Ele só recebe, nunca envia."
        )
        botoes = (
            f'<a class="botao principal" href="{CAMINHO}/esperando">Quem está esperando</a>'
            f'<a class="botao" href="{CAMINHO}/ligacao">Ver a ligação</a>'
        )
    else:
        texto = "Nenhum WhatsApp está ligado. Sem a ligação, o Claude não tem o que responder."
        botoes = f'<a class="botao principal" href="{CAMINHO}/ligacao">Ligar o WhatsApp</a>'
    return (
        '<section aria-labelledby="h-ligacao"><h2 id="h-ligacao">Atendimento no WhatsApp</h2>'
        f'<p class="ajuda">{texto}</p><div class="botoes">{botoes}'
        f'<a class="botao" href="{CAMINHO}/atendimento">Horário e prazo</a></div></section>'
    )


def _quadro_regras() -> str:
    return (
        '<section aria-labelledby="h-regras"><h2 id="h-regras">Regras da empresa</h2>'
        '<p class="ajuda">O que o Claude precisa saber sobre os seus números, escrito por você.'
        f'</p><p><a class="botao" href="{CAMINHO}/regras">Ver e escrever regras</a></p>'
        "</section>"
    )


def _quadro_pessoas() -> str:
    return (
        '<section aria-labelledby="h-pessoas"><h2 id="h-pessoas">Pessoas</h2>'
        '<p class="ajuda">Quem pode usar o conector: cadastrar, gerar link de senha, refazer o '
        "código do celular e desativar.</p>"
        f'<p><a class="botao" href="{CAMINHO}/pessoas">Ver e cadastrar pessoas</a></p>'
        "</section>"
    )


def _quadro_grafico(serie: tuple[DiaDaSerie, ...]) -> str:
    linhas = "".join(
        f'<tr><td>{d.dia.strftime("%d/%m/%Y")}</td><td class="num">{d.perguntas}</td></tr>'
        for d in serie
    )
    total = sum(d.perguntas for d in serie)
    return (
        '<section aria-labelledby="h-grafico"><h2 id="h-grafico">Perguntas por dia</h2>'
        f'<p class="ajuda">Últimos 14 dias. Total: {total}.</p>'
        f'<div class="grafico">{grafico_svg(serie)}</div>'
        "<details><summary>Ver como tabela</summary>"
        "<table><caption>Perguntas por dia</caption><thead><tr><th>Dia</th>"
        '<th class="num">Perguntas</th></tr></thead>'
        f"<tbody>{linhas}</tbody></table></details></section>"
    )


def _linhas_consultas(consultas: tuple[Consulta, ...], agora: datetime) -> str:
    saida = []
    for c in consultas:
        t = consulta_texto(c, agora)
        cache = ' <span class="cache">(do cache)</span>' if t["cache"] else ""
        motivo = f'<span class="motivo">{_e(t["motivo"])}</span>' if t["motivo"] else ""
        saida.append(
            "<tr>"
            f'<td data-rotulo="Hora">{_e(t["hora"])}</td>'
            f'<td data-rotulo="Pessoa">{_e(t["pessoa"])}</td>'
            f'<td data-rotulo="Área">{_e(t["area"])}</td>'
            f'<td data-rotulo="Linhas" class="num">{_e(t["linhas"])}</td>'
            f'<td data-rotulo="Tempo" class="num">{_e(t["tempo"])}</td>'
            f'<td data-rotulo="Resultado"><div><span class="etiqueta etiqueta-{t["situacao"]}">'
            f"{_e(t['rotulo'])}</span>{cache}{motivo}</div></td></tr>"
        )
    return "".join(saida)


def _quadro_ao_vivo(visao: Visao, agora: datetime) -> str:
    vazio = "" if not visao.consultas else " hidden"
    return (
        '<section aria-labelledby="h-vivo">'
        '<div class="barra-ao-vivo"><h2 id="h-vivo">Ao vivo: últimas 50 consultas</h2>'
        f'<a class="botao" id="atualizar" href="{CAMINHO}">Atualizar</a></div>'
        '<p class="status-vivo" id="status-vivo" role="status">Atualiza sozinho a cada 5 '
        "segundos quando o JavaScript está ligado. Se não, use o botão Atualizar.</p>"
        '<p class="ajuda">Aparecem só a hora, a pessoa, a área e o tamanho. Nunca o resultado '
        "da consulta.</p>"
        '<div class="tabela-rolagem"><table class="empilhar"><thead><tr><th>Hora</th>'
        '<th>Pessoa</th><th>Área</th><th class="num">Linhas</th><th class="num">Tempo</th>'
        "<th>Resultado</th></tr></thead>"
        f'<tbody id="consultas-corpo">{_linhas_consultas(visao.consultas, agora)}</tbody>'
        f'</table></div><p id="sem-consultas" class="ajuda"{vazio}>Ainda não há consultas.</p>'
        "</section>"
    )


def _quadro_exportar(csrf: str, hoje: date) -> str:
    de = hoje - timedelta(days=29)
    return (
        '<section aria-labelledby="h-exportar"><h2 id="h-exportar">Exportar o log (CSV)</h2>'
        '<p class="ajuda">O arquivo tem o e-mail de quem perguntou, a área e o '
        "período. Guarde com cuidado.</p>"
        f'<form class="exportar" method="post" action="{CAMINHO}/exportar">{_csrf(csrf)}'
        f'<label for="de">De<input id="de" name="de" type="date" required value="{de}"></label>'
        f'<label for="ate">Até<input id="ate" name="ate" type="date" required '
        f'value="{hoje}"></label>'
        '<button class="principal" type="submit">Exportar CSV</button></form></section>'
    )


def pagina_painel(
    visao: Visao,
    *,
    email: str,
    sistema: str,
    csrf: str,
    agora: datetime,
    ligacao: str,
) -> str:
    cabeca = topo(
        "Painel do dono",
        f"{sistema} · {email}",
        f'<form method="post" action="{CAMINHO}/sair">{_csrf(csrf)}'
        '<button type="submit">Sair</button></form>',
    )
    miolo = (
        _quadro_estado(visao)
        + _quadro_ligacao(ligacao)
        + _quadro_aplicativos(visao, csrf)
        + _quadro_numeros(visao.numeros)
        + _quadro_regras()
        + _quadro_pessoas()
        + _quadro_grafico(visao.serie)
        + _quadro_ao_vivo(visao, agora)
        + _quadro_exportar(csrf, agora.astimezone(FUSO).date())
    )
    apps = _e(assinatura_dos_aplicativos(visao.aplicativos))
    corpo = f'<div id="painel" data-endereco="{CAMINHO_DADOS}" data-apps="{apps}">{miolo}</div>'
    return _pagina("Painel do dono", corpo, com_script=True, topo=cabeca)


def json_ao_vivo(visao: Visao, agora: datetime) -> str:
    return json.dumps(dados_ao_vivo(visao, agora), ensure_ascii=False)


def ler_estatico(nome: str) -> bytes:
    return (PASTA_ESTATICA / nome).read_bytes()
