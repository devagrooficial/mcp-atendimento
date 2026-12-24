"""Painel do dono (/painel): login próprio, só dono, estado ao vivo, números, gráfico e CSV.

Servidor HTTP de verdade (numa thread, só em 127.0.0.1), login pela tela com senha + código do
celular fictício, e o banco de teste. Só dados fictícios (@exemplo.test).
"""

from __future__ import annotations

import asyncio
import csv
import io
import json
import re
import uuid
from collections.abc import Iterator
from dataclasses import replace
from datetime import UTC, date, datetime, timedelta
from email.message import Message
from pathlib import Path

import psycopg
import pytest
from starlette.requests import Request

from apoio_login import (
    SENHA,
    TABELAS_LOGIN,
    Pessoa,
    Relogio,
    ServidorLogin,
    codigo_celular,
    config_http,
    criar_pessoa,
    login_manual,
    pedir,
    servidor_com_login,
)
from mcp_atendimento import painel_paginas as paginas
from mcp_atendimento.banco import _conectar_admin
from mcp_atendimento.config import Config, ConfigError, ambiente
from mcp_atendimento.conversas import Conversas
from mcp_atendimento.exportar_log import COLUNAS
from mcp_atendimento.motor import Motor
from mcp_atendimento.oauth_app import montar_oauth
from mcp_atendimento.painel import HORAS_DA_SESSAO, PainelDono
from mcp_atendimento.painel_dados import (
    Aplicativo,
    Consulta,
    DiaDaSerie,
    Numeros,
    Visao,
    _situacao,
    calcular_estado,
    serie_completa,
)
from mcp_atendimento.servidor import criar_app_http
from mcp_atendimento.sistema import carregar_sistema
from mcp_atendimento.usuarios import CadastroUsuarios

Conn = psycopg.Connection[tuple[object, ...]]
RAIZ = Path(__file__).resolve().parents[1]
ESTATICO = RAIZ / "src" / "mcp_atendimento" / "painel_estatico"


@pytest.fixture
def admin_painel(banco_teste: str) -> Iterator[Conn]:
    with _conectar_admin(ambiente(), banco_teste) as conn:
        conn.autocommit = True
        conn.execute(f"truncate {TABELAS_LOGIN} restart identity")
        yield conn
        conn.execute("delete from mcp_log.consultas where usuario like '%@exemplo.test'")
        conn.execute(f"truncate {TABELAS_LOGIN} restart identity")


@pytest.fixture
def mundo(config: Config, admin_painel: Conn) -> Iterator[ServidorLogin]:
    with servidor_com_login(config) as servidor:
        yield servidor


def _email() -> str:
    return f"{uuid.uuid4().hex[:8]}@exemplo.test"


def _cookies(resposta: object) -> dict[str, str]:
    cabecalhos: Message = resposta.cabecalhos  # type: ignore[attr-defined]
    achados: dict[str, str] = {}
    for linha in cabecalhos.get_all("Set-Cookie") or []:
        nome, _, resto = linha.partition("=")
        achados[nome] = resto.split(";", 1)[0]
    return achados


def _linhas_set_cookie(resposta: object) -> list[str]:
    cabecalhos: Message = resposta.cabecalhos  # type: ignore[attr-defined]
    return list(cabecalhos.get_all("Set-Cookie") or [])


def _csrf(corpo: str) -> str:
    achado = re.search(r'name="csrf" value="([^"]+)"', corpo)
    assert achado, "a página não trouxe o campo CSRF"
    return achado.group(1)


def _tentar_entrar(
    mundo: ServidorLogin,
    email: str,
    senha: str,
    codigo: str,
    *,
    csrf: str | None = None,
    cookie: str | None = None,
):  # type: ignore[no-untyped-def]
    pagina = pedir(mundo.base + "/painel/entrar")
    assert pagina.status == 200
    cookie_login = _cookies(pagina)["painel_login"]
    return pedir(
        mundo.base + "/painel/entrar",
        metodo="POST",
        dados={
            "csrf": _csrf(pagina.corpo) if csrf is None else csrf,
            "email": email,
            "senha": senha,
            "codigo": codigo,
        },
        cabecalhos={"Cookie": f"painel_login={cookie_login}" if cookie is None else cookie},
    )


def _sessao(mundo: ServidorLogin, pessoa: Pessoa) -> str:
    resposta = _tentar_entrar(mundo, pessoa.email, SENHA, codigo_celular(pessoa, mundo.relogio))
    assert resposta.status == 303, resposta.corpo
    assert resposta.local == "/painel"
    return f"painel_sessao={_cookies(resposta)['painel_sessao']}"


def _ver(mundo: ServidorLogin, caminho: str, cookie: str):  # type: ignore[no-untyped-def]
    return pedir(mundo.base + caminho, cabecalhos={"Cookie": cookie})


def _enviar(mundo: ServidorLogin, caminho: str, cookie: str, dados: dict[str, str]):  # type: ignore[no-untyped-def]
    return pedir(mundo.base + caminho, metodo="POST", dados=dados, cabecalhos={"Cookie": cookie})


def _dono(mundo: ServidorLogin) -> Pessoa:
    return criar_pessoa(mundo.cadastro, mundo.relogio, _email(), "dono")


def _gravar_log(
    admin: Conn,
    usuario: str,
    *,
    ferramenta: str = "movimento_por_horario",
    periodo: str = "2026-12-01 a 2026-12-20",
    recusada: bool = False,
    motivo: str | None = None,
    linhas: int | None = 1,
    duracao_ms: int | None = 12,
    cache: bool = False,
    minutos_atras: float = 0,
) -> None:
    admin.execute(
        "insert into mcp_log.consultas (usuario, sistema, quando, ferramenta, periodo, linhas, recusada, motivo, "
        "duracao_ms, cache) values (%s, 'empresa-ficticia', now() - make_interval(secs => %s), "
        "%s, %s, %s, %s, %s, %s, %s)",
        (
            usuario,
            minutos_atras * 60,
            ferramenta,
            periodo,
            linhas,
            recusada,
            motivo,
            duracao_ms,
            cache,
        ),
    )


def _dados(mundo: ServidorLogin, cookie: str) -> dict[str, object]:
    resposta = _ver(mundo, "/painel/dados.json", cookie)
    assert resposta.status == 200, resposta.corpo
    return dict(json.loads(resposta.corpo))


# --- sem login ninguém entra ---


def test_sem_sessao_o_painel_manda_para_a_tela_de_entrar(mundo: ServidorLogin) -> None:
    for caminho in (
        "/painel",
        "/painel/",
        "/painel/ligacao",
        "/painel/esperando",
        "/painel/atendimento",
        "/painel/regras",
        "/painel/desconectar?app=x",
    ):
        resposta = pedir(mundo.base + caminho)
        assert (resposta.status, resposta.local) == (303, "/painel/entrar"), caminho
        assert "Conectado" not in resposta.corpo


def test_sem_sessao_o_json_ao_vivo_responde_401_sem_dados(mundo: ServidorLogin) -> None:
    resposta = pedir(mundo.base + "/painel/dados.json")
    assert resposta.status == 401
    assert json.loads(resposta.corpo) == {"erro": "sessao"}


@pytest.mark.parametrize("caminho", ["/painel/exportar", "/painel/desconectar", "/painel/sair"])
def test_sem_sessao_os_posts_nao_fazem_nada(mundo: ServidorLogin, caminho: str) -> None:
    resposta = pedir(mundo.base + caminho, metodo="POST", dados={"csrf": "x", "app": "x"})
    assert resposta.status == 303
    assert resposta.local == "/painel/entrar"


def test_cookie_inventado_nao_vale(mundo: ServidorLogin) -> None:
    for valor in ("a" * 43, "", "x" * 500, "'; drop table x; --"):
        resposta = _ver(mundo, "/painel", f"painel_sessao={valor}")
        assert resposta.status == 303, valor


# --- a tela de entrar ---


def test_tela_de_entrar_tem_cabecalhos_seguros_e_nada_de_fora(mundo: ServidorLogin) -> None:
    resposta = pedir(mundo.base + "/painel/entrar")
    assert resposta.status == 200
    cab = resposta.cabecalhos
    csp = cab["Content-Security-Policy"]
    assert "default-src 'self'" in csp
    assert "form-action 'self'" in csp
    assert "script-src 'self'" in csp
    assert "frame-ancestors 'none'" in csp
    assert "unsafe-inline" not in csp and "unsafe-eval" not in csp and "*" not in csp
    assert cab["Cache-Control"] == "no-store"
    assert cab["X-Frame-Options"] == "DENY"
    assert cab["X-Content-Type-Options"] == "nosniff"
    assert cab["Referrer-Policy"] == "no-referrer"
    assert 'autocomplete="current-password"' in resposta.corpo


def test_cookie_do_formulario_de_entrar_e_httponly_e_samesite_strict(mundo: ServidorLogin) -> None:
    linha = _linhas_set_cookie(pedir(mundo.base + "/painel/entrar"))[0]
    assert linha.startswith("painel_login=")
    assert "HttpOnly" in linha
    assert "SameSite=strict" in linha or "SameSite=Strict" in linha
    assert "Secure" not in linha  # localhost: http puro


def test_entrar_certo_cria_sessao_de_8_horas_httponly_strict(mundo: ServidorLogin) -> None:
    dono = _dono(mundo)
    resposta = _tentar_entrar(mundo, dono.email, SENHA, codigo_celular(dono, mundo.relogio))
    assert (resposta.status, resposta.local) == (303, "/painel")
    linha = next(c for c in _linhas_set_cookie(resposta) if c.startswith("painel_sessao="))
    assert "HttpOnly" in linha
    assert "SameSite=strict" in linha or "SameSite=Strict" in linha
    assert f"Max-Age={HORAS_DA_SESSAO * 3600}" in linha
    assert "Path=/painel" in linha
    assert "Secure" not in linha  # só fora do localhost


def test_cookie_ganha_secure_fora_do_localhost(config: Config, admin_painel: Conn) -> None:
    cfg = replace(
        config_http(config, 8999),
        url_base="https://painel.exemplo.test",
        hosts_retorno=(),
    )
    login = montar_oauth(cfg)
    painel = PainelDono(
        login, cfg, carregar_sistema(), Motor(cfg, carregar_sistema()), Conversas(cfg)
    )
    pedido = Request(
        {
            "type": "http",
            "method": "GET",
            "path": "/painel/entrar",
            "query_string": b"",
            "headers": [],
            "client": ("203.0.113.9", 1234),
        }
    )
    resposta = asyncio.run(painel.entrar_get(pedido))
    linha = resposta.headers["set-cookie"]
    assert "Secure" in linha and "HttpOnly" in linha
    assert "samesite=strict" in linha.lower()


def test_senha_errada_e_codigo_errado_dao_a_mesma_mensagem(mundo: ServidorLogin) -> None:
    dono = _dono(mundo)
    senha_errada = _tentar_entrar(mundo, dono.email, "senha-errada-123", "000000")
    codigo_errado = _tentar_entrar(mundo, dono.email, SENHA, "000000")
    email_errado = _tentar_entrar(mundo, "ninguem@exemplo.test", SENHA, "000000")
    for resposta in (senha_errada, codigo_errado, email_errado):
        assert resposta.status == 401
        assert "E-mail, senha ou código incorreto." in resposta.corpo
        assert "painel_sessao" not in "".join(_linhas_set_cookie(resposta))


def test_entrar_sem_csrf_ou_com_csrf_de_outro_cookie_e_barrado(mundo: ServidorLogin) -> None:
    dono = _dono(mundo)
    codigo = codigo_celular(dono, mundo.relogio)
    assert _tentar_entrar(mundo, dono.email, SENHA, codigo, csrf="x").status == 403
    assert _tentar_entrar(mundo, dono.email, SENHA, codigo, cookie="").status == 403
    outro_cookie = _cookies(pedir(mundo.base + "/painel/entrar"))["painel_login"]
    resposta = _tentar_entrar(
        mundo, dono.email, SENHA, codigo, cookie=f"painel_login={outro_cookie}"
    )
    assert resposta.status == 403
    # Nenhuma dessas tentativas gastou o código: ele ainda vale.
    assert _tentar_entrar(mundo, dono.email, SENHA, codigo).status == 303


def test_depois_de_cinco_erros_ate_a_senha_certa_e_barrada(mundo: ServidorLogin) -> None:
    dono = _dono(mundo)
    for _ in range(5):
        assert _tentar_entrar(mundo, dono.email, "senha-errada-123", "000000").status == 401
    certo = _tentar_entrar(mundo, dono.email, SENHA, codigo_celular(dono, mundo.relogio))
    assert certo.status == 429
    assert "Tentativas demais" in certo.corpo
    assert "painel_sessao" not in "".join(_linhas_set_cookie(certo))
    # Passados 15 minutos, volta a valer.
    mundo.relogio.agora += 16 * 60
    assert (
        _tentar_entrar(mundo, dono.email, SENHA, codigo_celular(dono, mundo.relogio)).status == 303
    )


@pytest.mark.parametrize("papel", ["leitor", "operacao", "gestor"])
def test_quem_nao_e_dono_recebe_403_amigavel_e_nenhuma_sessao(
    mundo: ServidorLogin, papel: str
) -> None:
    pessoa = criar_pessoa(mundo.cadastro, mundo.relogio, _email(), papel)
    resposta = _tentar_entrar(mundo, pessoa.email, SENHA, codigo_celular(pessoa, mundo.relogio))
    assert resposta.status == 403
    assert "só para o dono" in resposta.corpo
    assert "painel_sessao" not in "".join(_linhas_set_cookie(resposta))
    assert "Traceback" not in resposta.corpo and "Exception" not in resposta.corpo


def test_dono_de_outro_sistema_nao_entra(mundo: ServidorLogin) -> None:
    pessoa = criar_pessoa(
        mundo.cadastro, mundo.relogio, _email(), "dono", sistema="clinica-ficticia"
    )
    resposta = _tentar_entrar(mundo, pessoa.email, SENHA, codigo_celular(pessoa, mundo.relogio))
    assert resposta.status == 403


def test_pessoa_desativada_perde_a_sessao_na_hora(mundo: ServidorLogin) -> None:
    dono = _dono(mundo)
    cookie = _sessao(mundo, dono)
    assert _ver(mundo, "/painel", cookie).status == 200
    mundo.cadastro.desativar(dono.email)
    assert _ver(mundo, "/painel", cookie).status == 303
    assert _ver(mundo, "/painel/dados.json", cookie).status == 401


def test_dono_rebaixado_no_meio_da_sessao_recebe_403(
    mundo: ServidorLogin, admin_painel: Conn
) -> None:
    dono = _dono(mundo)
    cookie = _sessao(mundo, dono)
    admin_painel.execute("update mcp_auth.usuarios set papel = 'leitor' where id = %s", (dono.id,))
    resposta = _ver(mundo, "/painel", cookie)
    assert resposta.status == 403 and "só para o dono" in resposta.corpo
    assert _ver(mundo, "/painel/dados.json", cookie).status == 401  # a sessão foi encerrada


def test_sessao_acaba_depois_de_8_horas(mundo: ServidorLogin) -> None:
    dono = _dono(mundo)
    cookie = _sessao(mundo, dono)
    mundo.relogio.agora += 7 * 3600 + 59 * 60
    assert _ver(mundo, "/painel", cookie).status == 200
    mundo.relogio.agora += 2 * 60
    assert _ver(mundo, "/painel", cookie).status == 303


def test_sair_exige_csrf_e_encerra_a_sessao(mundo: ServidorLogin) -> None:
    dono = _dono(mundo)
    cookie = _sessao(mundo, dono)
    csrf = _csrf(_ver(mundo, "/painel", cookie).corpo)
    assert _enviar(mundo, "/painel/sair", cookie, {"csrf": "falso"}).status == 403
    assert _ver(mundo, "/painel", cookie).status == 200
    saida = _enviar(mundo, "/painel/sair", cookie, {"csrf": csrf})
    assert (saida.status, saida.local) == (303, "/painel/entrar")
    assert _ver(mundo, "/painel", cookie).status == 303


def test_csrf_de_uma_sessao_nao_serve_em_outra(mundo: ServidorLogin) -> None:
    ana, beto = _dono(mundo), _dono(mundo)
    cookie_ana, cookie_beto = _sessao(mundo, ana), _sessao(mundo, beto)
    csrf_ana = _csrf(_ver(mundo, "/painel", cookie_ana).corpo)
    assert _enviar(mundo, "/painel/sair", cookie_beto, {"csrf": csrf_ana}).status == 403
    assert _ver(mundo, "/painel", cookie_beto).status == 200


# --- o painel ---


def test_painel_do_dono_traz_todas_as_partes_e_nada_de_fora(mundo: ServidorLogin) -> None:
    dono = _dono(mundo)
    cookie = _sessao(mundo, dono)
    resposta = _ver(mundo, "/painel", cookie)
    assert resposta.status == 200
    corpo = resposta.corpo
    for texto in (
        "Nenhum aplicativo conectado",
        "Perguntas hoje",
        "Recusadas",
        "Tempo médio",
        "Do cache",
        "Perguntas por dia",
        "Ao vivo: últimas 50 consultas",
        "Exportar CSV",
        'id="atualizar"',
    ):
        assert texto in corpo, texto
    assert dono.email in corpo
    # CSP rígida e nenhuma peça escrita dentro da página ou vinda de fora.
    csp = resposta.cabecalhos["Content-Security-Policy"]
    assert "default-src 'self'" in csp and "form-action 'self'" in csp
    assert resposta.cabecalhos["Cache-Control"] == "no-store"
    assert not re.search(r"<script(?![^>]*\bsrc=)", corpo), "script escrito dentro da página"
    assert "style=" not in corpo and "<style" not in corpo
    assert " onclick=" not in corpo and "javascript:" not in corpo
    assert not re.search(r"(?:src|href|action)=\"(?:https?:)?//", corpo)
    assert "@import" not in corpo and "url(" not in corpo
    # A única imagem é a logo, servida pelo próprio painel.
    assert re.findall(r"<img [^>]*>", corpo) == [
        '<img src="/painel/marca/logo-escuro.png" alt="sysAlmeida" width="139" height="28">'
    ]
    assert '<script src="/painel/painel.js" defer></script>' in corpo
    assert '<link rel="stylesheet" href="/painel/painel.css">' in corpo


def test_estado_sem_aplicativo_com_aplicativo_e_com_uso_recente(
    mundo: ServidorLogin, admin_painel: Conn
) -> None:
    dono = _dono(mundo)
    cookie = _sessao(mundo, dono)
    assert _dados(mundo, cookie)["estado"] == {
        "codigo": "nenhum",
        "titulo": "Nenhum aplicativo conectado",
        "detalhe": "Ninguém tem permissão para ler os dados agora.",
    }

    login_manual(mundo.base, dono, codigo_celular(dono, mundo.relogio))
    parado = _dados(mundo, cookie)["estado"]
    assert parado["codigo"] == "parado"  # type: ignore[index]
    assert parado["titulo"] == "Conectado, sem uso agora"  # type: ignore[index]
    pagina = _ver(mundo, "/painel", cookie).corpo
    assert "Aplicativo de Teste" in pagina and "Pessoa Fictícia" in pagina

    _gravar_log(admin_painel, dono.email, minutos_atras=30)
    assert _dados(mundo, cookie)["estado"]["codigo"] == "parado"  # type: ignore[index]

    _gravar_log(admin_painel, dono.email, minutos_atras=2)
    vivo = _dados(mundo, cookie)["estado"]
    assert vivo["codigo"] == "conectado"  # type: ignore[index]
    assert vivo["titulo"] == "Conectado ✓"  # type: ignore[index]
    assert re.search(r"Última pergunta há [23] min", vivo["detalhe"])  # type: ignore[index, arg-type]
    assert 'class="cartao estado estado-conectado"' in _ver(mundo, "/painel", cookie).corpo


def test_consulta_recusada_ou_de_outra_pessoa_nao_deixa_o_estado_verde(
    mundo: ServidorLogin, admin_painel: Conn
) -> None:
    dono = _dono(mundo)
    cookie = _sessao(mundo, dono)
    login_manual(mundo.base, dono, codigo_celular(dono, mundo.relogio))
    _gravar_log(admin_painel, dono.email, recusada=True, motivo="Só leitura.", linhas=None)
    _gravar_log(admin_painel, f"{uuid.uuid4().hex[:8]}@exemplo.test")
    assert _dados(mundo, cookie)["estado"]["codigo"] == "parado"  # type: ignore[index]


def test_lista_ao_vivo_nunca_mostra_o_texto_do_erro(
    mundo: ServidorLogin, admin_painel: Conn
) -> None:
    dono = _dono(mundo)
    cookie = _sessao(mundo, dono)
    segredo = "SEGREDO-DE-TESTE-7781"
    _gravar_log(
        admin_painel,
        dono.email,
        linhas=7,
        duracao_ms=45,
    )
    _gravar_log(
        admin_painel,
        dono.email,
        recusada=True,
        motivo="O seu papel não tem acesso a esta área.",
        linhas=None,
        duracao_ms=1,
    )
    _gravar_log(
        admin_painel,
        dono.email,
        ferramenta="resumo_do_periodo",
        motivo=f"O banco respondeu {segredo}",
        linhas=None,
        duracao_ms=3,
        cache=False,
    )
    _gravar_log(admin_painel, dono.email, cache=True, duracao_ms=1)

    pagina = _ver(mundo, "/painel", cookie).corpo
    dados = _ver(mundo, "/painel/dados.json", cookie).corpo
    for texto in (pagina, dados):
        assert segredo not in texto
    lista = json.loads(dados)["consultas"]
    assert [c["situacao"] for c in lista[:4]] == ["ok", "erro", "recusada", "ok"]
    assert lista[0]["cache"] is True
    por_situacao = {c["situacao"]: c for c in lista[:4] if not c["cache"]}
    assert por_situacao["ok"]["area"] == "Movimento por horário"
    assert por_situacao["ok"]["linhas"] == "7" and por_situacao["ok"]["tempo"] == "45 ms"
    assert por_situacao["recusada"]["motivo"] == "O seu papel não tem acesso a esta área."
    assert por_situacao["erro"]["motivo"] == "Erro ao consultar."
    assert por_situacao["erro"]["area"] == "Resumo do período"
    assert por_situacao["ok"]["pessoa"] == dono.email


def test_lista_mostra_so_as_50_ultimas_e_escapa_o_html(
    mundo: ServidorLogin, admin_painel: Conn
) -> None:
    dono = _dono(mundo)
    cookie = _sessao(mundo, dono)
    nome_malicioso = "<img src=x onerror=alert(1)>@exemplo.test"
    _gravar_log(admin_painel, nome_malicioso, minutos_atras=0.1)
    for i in range(60):
        _gravar_log(admin_painel, dono.email, minutos_atras=1 + i / 100)
    dados = _dados(mundo, cookie)
    assert len(dados["consultas"]) == 50  # type: ignore[arg-type]
    pagina = _ver(mundo, "/painel", cookie).corpo
    assert pagina.count('data-rotulo="Hora"') == 50
    assert "<img src=x" not in pagina
    assert "&lt;img src=x onerror=alert(1)&gt;" in pagina


def test_numeros_do_dia_contam_perguntas_recusas_e_cache(
    mundo: ServidorLogin, admin_painel: Conn
) -> None:
    dono = _dono(mundo)
    cookie = _sessao(mundo, dono)
    antes = _dados(mundo, cookie)["numeros"]
    _gravar_log(admin_painel, dono.email)
    _gravar_log(admin_painel, dono.email)
    _gravar_log(admin_painel, dono.email, cache=True, duracao_ms=1)
    _gravar_log(admin_painel, dono.email, recusada=True, motivo="Não.", linhas=None)
    depois = _dados(mundo, cookie)["numeros"]
    assert int(depois["perguntas"]) - int(antes["perguntas"]) == 4  # type: ignore[index]
    assert int(depois["recusadas"]) - int(antes["recusadas"]) == 1  # type: ignore[index]
    assert int(depois["cache"]) - int(antes["cache"]) == 1  # type: ignore[index]
    assert set(depois) == {"perguntas", "recusadas", "tempo", "cache"}  # type: ignore[arg-type]


def test_grafico_do_painel_tem_14_dias_e_tabela_alternativa(
    mundo: ServidorLogin, admin_painel: Conn
) -> None:
    dono = _dono(mundo)
    cookie = _sessao(mundo, dono)
    _gravar_log(admin_painel, dono.email)
    pagina = _ver(mundo, "/painel", cookie).corpo
    assert "<svg" in pagina and 'role="img"' in pagina
    assert "<details><summary>Ver como tabela</summary>" in pagina
    tabela = pagina.split("Ver como tabela")[1].split("</table>")[0]
    assert tabela.count("<tr><td>") == 14
    assert "<script" not in pagina.split("<svg")[1].split("</svg>")[0]


def test_json_ao_vivo_nao_traz_a_serie_nem_campos_extras(
    mundo: ServidorLogin, admin_painel: Conn
) -> None:
    dono = _dono(mundo)
    cookie = _sessao(mundo, dono)
    _gravar_log(admin_painel, dono.email)
    resposta = _ver(mundo, "/painel/dados.json", cookie)
    assert resposta.cabecalhos["Content-Type"].startswith("application/json")
    assert resposta.cabecalhos["Cache-Control"] == "no-store"
    dados = json.loads(resposta.corpo)
    assert set(dados) == {"estado", "apps", "numeros", "consultas", "atualizado"}
    assert set(dados["consultas"][0]) == {
        "hora",
        "pessoa",
        "area",
        "linhas",
        "tempo",
        "situacao",
        "rotulo",
        "motivo",
        "cache",
    }
    assert re.fullmatch(r"\d\d:\d\d:\d\d", dados["atualizado"])


# --- desconectar ---


def test_desconectar_pede_confirmacao_e_so_depois_revoga(
    mundo: ServidorLogin, admin_painel: Conn
) -> None:
    dono = _dono(mundo)
    cookie = _sessao(mundo, dono)
    tokens = login_manual(mundo.base, dono, codigo_celular(dono, mundo.relogio))
    client_id = tokens["client_id"]

    assert _dados(mundo, cookie)["apps"] == client_id
    confirmar = _ver(mundo, f"/painel/desconectar?app={client_id}", cookie)
    assert confirmar.status == 200
    assert "Desconectar este aplicativo?" in confirmar.corpo
    assert "Sim, desconectar" in confirmar.corpo and "Não, voltar" in confirmar.corpo
    # Só ver a confirmação não desconecta.
    assert _dados(mundo, cookie)["apps"] == client_id

    # Sem CSRF não desconecta.
    assert (
        _enviar(mundo, "/painel/desconectar", cookie, {"app": client_id, "csrf": "x"}).status == 403
    )
    assert _dados(mundo, cookie)["apps"] == client_id

    csrf = _csrf(confirmar.corpo)
    feito = _enviar(mundo, "/painel/desconectar", cookie, {"app": client_id, "csrf": csrf})
    assert feito.status == 200 and "Aplicativo desconectado" in feito.corpo
    assert _dados(mundo, cookie)["estado"]["codigo"] == "nenhum"  # type: ignore[index]
    # O token de verdade deixou de funcionar no /mcp.
    sem_acesso = pedir(
        mundo.mcp,
        metodo="POST",
        corpo_json=b'{"jsonrpc":"2.0","id":1,"method":"tools/list"}',
        cabecalhos={
            "Authorization": f"Bearer {tokens['access_token']}",
            "Accept": "application/json, text/event-stream",
        },
    )
    assert sem_acesso.status == 401
    # A renovação também não vale mais.
    renovar = pedir(
        mundo.base + "/token",
        metodo="POST",
        dados={
            "grant_type": "refresh_token",
            "refresh_token": tokens["refresh_token"],
            "client_id": client_id,
        },
    )
    assert renovar.status == 400
    # Repetir não quebra nada.
    outra = _enviar(mundo, "/painel/desconectar", cookie, {"app": client_id, "csrf": csrf})
    assert outra.status == 200 and "Nada para desconectar" in outra.corpo


def test_desconectar_aplicativo_que_nao_existe_da_404_amigavel(mundo: ServidorLogin) -> None:
    cookie = _sessao(mundo, _dono(mundo))
    resposta = _ver(mundo, "/painel/desconectar?app=nao-existe", cookie)
    assert resposta.status == 404 and "já não está conectado" in resposta.corpo
    assert _ver(mundo, "/painel/desconectar", cookie).status == 404


def test_desconectar_so_derruba_o_aplicativo_escolhido(mundo: ServidorLogin) -> None:
    dono = _dono(mundo)
    cookie = _sessao(mundo, dono)
    um = login_manual(mundo.base, dono, codigo_celular(dono, mundo.relogio))
    dois = login_manual(mundo.base, dono, codigo_celular(dono, mundo.relogio))
    assert set(str(_dados(mundo, cookie)["apps"]).split(",")) == {
        um["client_id"],
        dois["client_id"],
    }
    csrf = _csrf(_ver(mundo, "/painel", cookie).corpo)
    _enviar(mundo, "/painel/desconectar", cookie, {"app": um["client_id"], "csrf": csrf})
    assert _dados(mundo, cookie)["apps"] == dois["client_id"]


# --- exportar CSV ---


def _hoje() -> date:
    return datetime.now(UTC).date()


def test_exportar_csv_usa_o_formato_do_log_exportar(
    mundo: ServidorLogin, admin_painel: Conn
) -> None:
    dono = _dono(mundo)
    cookie = _sessao(mundo, dono)
    _gravar_log(admin_painel, dono.email, periodo="=cmd|' /C calc'!A0", motivo="x", recusada=True)
    _gravar_log(admin_painel, dono.email, cache=True)
    csrf = _csrf(_ver(mundo, "/painel", cookie).corpo)
    de = (_hoje() - timedelta(days=2)).isoformat()
    ate = (_hoje() + timedelta(days=1)).isoformat()
    resposta = _enviar(mundo, "/painel/exportar", cookie, {"csrf": csrf, "de": de, "ate": ate})
    assert resposta.status == 200
    assert resposta.cabecalhos["Content-Type"].startswith("text/csv")
    assert f'filename="log-consultas_{de}_{ate}.csv"' in resposta.cabecalhos["Content-Disposition"]
    assert resposta.cabecalhos["Cache-Control"] == "no-store"
    linhas = list(csv.reader(io.StringIO(resposta.corpo)))
    assert tuple(linhas[0]) == COLUNAS
    minhas = [linha for linha in linhas[1:] if linha[1] == dono.email]
    assert len(minhas) == 2
    assert any(linha[4].startswith("'=cmd") for linha in minhas)  # fórmula neutralizada
    assert {linha[9] for linha in minhas} == {"sim", "não"}


def test_exportar_exige_csrf_e_datas_validas(mundo: ServidorLogin) -> None:
    cookie = _sessao(mundo, _dono(mundo))
    csrf = _csrf(_ver(mundo, "/painel", cookie).corpo)
    ok = {"de": "2026-12-01", "ate": "2026-12-02"}
    assert _enviar(mundo, "/painel/exportar", cookie, {**ok, "csrf": "x"}).status == 403
    assert _enviar(mundo, "/painel/exportar", cookie, ok).status == 403
    for de, ate in (("ontem", "hoje"), ("2026-12-05", "2026-12-01"), ("2026-02-31", "2026-03-01")):
        resposta = _enviar(mundo, "/painel/exportar", cookie, {"csrf": csrf, "de": de, "ate": ate})
        assert resposta.status == 400
        assert "AAAA-MM-DD" in resposta.corpo or "invertido" in resposta.corpo
    grande = _enviar(
        mundo, "/painel/exportar", cookie, {"csrf": csrf, "de": "2020-01-01", "ate": "2026-12-01"}
    )
    assert grande.status == 400 and "no máximo 366 dias" in grande.corpo


# --- os arquivos do próprio painel ---


def test_css_e_js_sao_servidos_pelo_proprio_painel(mundo: ServidorLogin) -> None:
    css = pedir(mundo.base + "/painel/painel.css")
    js = pedir(mundo.base + "/painel/painel.js")
    assert css.status == 200 and css.cabecalhos["Content-Type"].startswith("text/css")
    assert js.status == 200 and js.cabecalhos["Content-Type"].startswith("text/javascript")
    assert css.cabecalhos["X-Content-Type-Options"] == "nosniff"
    assert "prefers-color-scheme: dark" in css.corpo and ":focus-visible" in css.corpo


def test_js_do_painel_e_simples_e_seguro() -> None:
    js = (ESTATICO / "painel.js").read_text(encoding="utf-8")
    assert "INTERVALO = 5000" in js
    assert "visibilitychange" in js and "document.hidden" in js
    for proibido in ("innerHTML", "outerHTML", "insertAdjacentHTML", "eval(", "document.write"):
        assert proibido not in js, proibido
    assert not re.search(r"https?://", js)
    assert "Atualizar" in js


def test_css_do_painel_nao_chama_nada_de_fora() -> None:
    css = (ESTATICO / "painel.css").read_text(encoding="utf-8")
    assert "@import" not in css
    # As fontes vêm do próprio painel; nenhum outro endereço aparece no CSS.
    assert re.findall(r"url\(([^)]*)\)", css) == [
        '"/painel/marca/jakarta.woff2"',
        '"/painel/marca/jetbrains-mono.woff2"',
    ]
    assert not re.search(r"https?://", css)


# --- configuração ---


def test_sem_a_senha_do_relatorio_o_servidor_com_painel_nao_sobe(
    config: Config, admin_painel: Conn
) -> None:
    cfg = replace(config_http(config, 8998), relatorio_senha="")
    with pytest.raises(ConfigError, match="MCP_RELATORIO_SENHA"):
        criar_app_http(cfg, carregar_sistema(), cadastro=CadastroUsuarios(cfg, Relogio()))


# --- peças sem banco ---

AGORA = datetime(2026, 12, 24, 15, 0, 0, tzinfo=UTC)


def _app(ultimo_uso: datetime | None) -> Aplicativo:
    return Aplicativo("id", "Claude", ("Ana",), AGORA - timedelta(days=1), ultimo_uso)


def test_estado_conectado_so_com_uso_nos_ultimos_15_minutos() -> None:
    assert calcular_estado([], AGORA).codigo == "nenhum"
    assert calcular_estado([], AGORA).titulo == "Nenhum aplicativo conectado"
    assert calcular_estado([_app(None)], AGORA).titulo == "Conectado, sem uso agora"
    assert calcular_estado([_app(AGORA - timedelta(minutes=14, seconds=59))], AGORA).titulo == (
        "Conectado ✓"
    )
    assert calcular_estado([_app(AGORA - timedelta(minutes=15, seconds=1))], AGORA).titulo == (
        "Conectado, sem uso agora"
    )
    dois = [_app(AGORA - timedelta(hours=2)), _app(AGORA - timedelta(minutes=1))]
    assert calcular_estado(dois, AGORA).codigo == "conectado"


def test_situacao_so_mostra_o_motivo_das_recusas_do_conector() -> None:
    assert _situacao(False, None) == ("ok", "")
    assert _situacao(False, 'invalid input: "João" [22P02]') == ("erro", "Erro ao consultar.")
    assert _situacao(True, "Só leitura.") == ("recusada", "Só leitura.")
    assert _situacao(True, None)[1] == "Recusada pelo conector."
    longo = _situacao(True, "a\nb" + "x" * 500)[1]
    assert len(longo) <= 140 and "\n" not in longo and longo.endswith("…")


def test_serie_completa_tem_14_dias_com_zero_onde_nao_houve_pergunta() -> None:
    hoje = date(2026, 12, 24)
    serie = serie_completa(
        [{"dia": "2026-12-24", "perguntas": 5}, {"dia": "2026-12-11", "perguntas": 2}], hoje
    )
    assert len(serie) == 14
    assert serie[0].dia == date(2026, 12, 11) and serie[0].perguntas == 2
    assert serie[-1] == DiaDaSerie(hoje, 5)
    assert sum(d.perguntas for d in serie) == 7
    assert [d.dia for d in serie] == sorted(d.dia for d in serie)


def test_grafico_svg_tem_uma_barra_por_dia_com_pergunta_e_nenhuma_peca_ativa() -> None:
    serie = tuple(DiaDaSerie(date(2026, 12, 11) + timedelta(days=i), i % 4) for i in range(14))
    svg = paginas.grafico_svg(serie)
    assert svg.startswith("<svg") and svg.endswith("</svg>")
    assert svg.count('class="barra"') == sum(1 for d in serie if d.perguntas)
    assert 'role="img"' in svg and "aria-label=" in svg and "<title>" in svg
    for proibido in ("<script", "onload", "onclick", "href=", "style=", "<image", "<foreignObject"):
        assert proibido not in svg
    # o rótulo do eixo aparece no último dia e de 2 em 2 (sem se atropelar)
    assert ">24/12</text>" in svg and ">22/12</text>" in svg and ">23/12</text>" not in svg


def test_grafico_svg_sem_perguntas_nao_quebra() -> None:
    serie = tuple(DiaDaSerie(date(2026, 12, 11) + timedelta(days=i), 0) for i in range(14))
    svg = paginas.grafico_svg(serie)
    assert 'class="barra"' not in svg and "NaN" not in svg and "inf" not in svg


@pytest.mark.parametrize(
    ("maximo", "teto"), [(0, 4), (3, 4), (5, 5), (7, 10), (23, 25), (101, 200), (5001, 6000)]
)
def test_teto_do_grafico_e_redondo(maximo: int, teto: int) -> None:
    assert paginas._teto(maximo) == teto


def test_tempos_em_portugues() -> None:
    assert paginas._tempo(None) == "—"
    assert paginas._tempo(45) == "45 ms"
    assert paginas._tempo(1234) == "1,2 s"


def test_pagina_escapa_tudo_que_vem_do_log_e_do_cadastro() -> None:
    ruim = '<script>alert("x")</script>'
    agora = datetime(2026, 12, 24, 15, 0, tzinfo=UTC)
    visao = Visao(
        calcular_estado([Aplicativo("a" + ruim, ruim, (ruim,), agora, agora)], agora),
        (Aplicativo("a" + ruim, ruim, (ruim,), agora, agora),),
        Numeros(1, 0, None, 0),
        (Consulta(agora, ruim, (ruim,), 1, 1, "recusada", ruim, False),),
        serie_completa([], date(2026, 12, 24)),
    )
    texto = paginas.pagina_painel(
        visao, email=ruim, sistema=ruim, csrf=ruim, agora=agora, ligacao=ruim
    )
    assert "<script>alert" not in texto
    assert texto.count("<script") == 1  # só o <script src> do próprio painel
    assert '"' + ruim not in texto
    ao_vivo = paginas.json_ao_vivo(visao, agora)
    assert json.loads(ao_vivo)["consultas"][0]["pessoa"] == ruim  # o JS usa textContent


def test_codigo_do_painel_nao_chama_ia_nem_biblioteca_de_fora() -> None:
    for nome in ("painel.py", "painel_dados.py", "painel_paginas.py", "painel_ligacao.py"):
        codigo = (RAIZ / "src" / "mcp_atendimento" / nome).read_text(encoding="utf-8")
        assert not re.search(r"^\s*(?:import|from)\s+(?:anthropic|requests|httpx)", codigo, re.M)


def test_logo_e_fontes_sao_servidas_pelo_painel_e_so_as_da_lista(mundo: ServidorLogin) -> None:
    for nome, tipo in (
        ("logo-escuro.png", "image/png"),
        ("logo-claro.png", "image/png"),
        ("icone.png", "image/png"),
        ("jakarta.woff2", "font/woff2"),
        ("jetbrains-mono.woff2", "font/woff2"),
    ):
        r = pedir(mundo.base + "/painel/marca/" + nome)
        assert r.status == 200, nome
        assert r.cabecalhos["Content-Type"].startswith(tipo)
        assert r.cabecalhos["X-Content-Type-Options"] == "nosniff"
    for nome in ("LICENCA-FONTES.txt", "nada.png", "..%2Fpainel.css", "%2E%2E%2Fconfig.py"):
        assert pedir(mundo.base + "/painel/marca/" + nome).status == 404, nome
