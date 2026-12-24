"""Ataques ao painel do dono (/painel), com servidor HTTP de verdade em 127.0.0.1.

Sem login, papel que não é dono, POST sem CSRF, cookie depois de sair, ligação com o WhatsApp sem o
código do celular e desconectar aplicativo de outro sistema. Só dados fictícios (@exemplo.test)."""

from __future__ import annotations

import psycopg
import pytest

from apoio_login import SENHA, ServidorLogin, codigo_celular, criar_pessoa, login_manual, pedir
from test_painel import (
    _csrf,
    _dono,
    _email,
    _enviar,
    _sessao,
    _tentar_entrar,
    _ver,
    admin_painel,
    mundo,
)

__all__ = ["admin_painel", "mundo"]  # fixtures usadas aqui
Conn = psycopg.Connection[tuple[object, ...]]

POSTS = (
    "/painel/sair",
    "/painel/desconectar",
    "/painel/exportar",
    "/painel/ligacao",
    "/painel/esperando",
    "/painel/atendimento",
    "/painel/regras",
    "/painel/pessoas/acao",
    "/painel/pessoas/nova",
)
GETS = (
    "/painel",
    "/painel/ligacao",
    "/painel/esperando",
    "/painel/atendimento",
    "/painel/regras",
    "/painel/dados.json",
    "/painel/desconectar?app=x",
)


@pytest.mark.parametrize("caminho", GETS)
def test_sem_login_nada_aparece(mundo: ServidorLogin, caminho: str) -> None:
    resposta = pedir(mundo.base + caminho)
    assert resposta.status in (303, 401)
    assert "@exemplo.test" not in resposta.corpo


@pytest.mark.parametrize("caminho", POSTS)
def test_post_sem_login_nao_faz_nada(mundo: ServidorLogin, caminho: str) -> None:
    resposta = pedir(mundo.base + caminho, metodo="POST", dados={"csrf": "x", "app": "x"})
    assert resposta.status in (303, 401, 403)


@pytest.mark.parametrize("papel", ["operacao", "gestor", "leitor"])
def test_papel_que_nao_e_dono_nao_entra_nem_configura(mundo: ServidorLogin, papel: str) -> None:
    pessoa = criar_pessoa(mundo.cadastro, mundo.relogio, _email(), papel)
    resposta = _tentar_entrar(mundo, pessoa.email, SENHA, codigo_celular(pessoa, mundo.relogio))
    assert resposta.status == 403
    assert "painel_sessao=" not in (resposta.cabecalhos.get("Set-Cookie") or "")


@pytest.mark.parametrize("caminho", POSTS)
def test_post_sem_csrf_ou_com_csrf_falso_e_barrado(mundo: ServidorLogin, caminho: str) -> None:
    cookie = _entrar(mundo)
    for csrf in ("", "a" * 64):
        resposta = _enviar(
            mundo, caminho, cookie, {"csrf": csrf, "app": "x", "acao": "desligar", "codigo": "1"}
        )
        assert resposta.status == 403, (caminho, csrf)
    assert _ver(mundo, "/painel", cookie).status == 200  # a sessão continua


def _entrar(mundo: ServidorLogin) -> str:
    return _sessao(mundo, _dono(mundo))


def test_cookie_depois_de_sair_nao_vale_mais(mundo: ServidorLogin) -> None:
    cookie = _entrar(mundo)
    csrf = _csrf(_ver(mundo, "/painel", cookie).corpo)
    assert _enviar(mundo, "/painel/sair", cookie, {"csrf": csrf}).status == 303
    for caminho in GETS:
        assert _ver(mundo, caminho, cookie).status in (303, 401), caminho
    resposta = _enviar(mundo, "/painel/ligacao", cookie, {"csrf": csrf, "acao": "desligar"})
    assert resposta.status in (303, 401, 403)


def test_trocar_a_senha_ou_o_celular_derruba_a_sessao_do_painel(mundo: ServidorLogin) -> None:
    pessoa = _dono(mundo)
    cookie = _sessao(mundo, pessoa)
    assert _ver(mundo, "/painel", cookie).status == 200
    mundo.cadastro.trocar_senha(pessoa.id, "outra-senha-ficticia-456")
    assert _ver(mundo, "/painel", cookie).status == 303
    outra = _dono(mundo)
    cookie = _sessao(mundo, outra)
    mundo.cadastro.preparar_totp(outra.email)
    assert _ver(mundo, "/painel", cookie).status == 303


def test_formulario_gigante_e_recusado(mundo: ServidorLogin) -> None:
    cookie = _entrar(mundo)
    csrf = _csrf(_ver(mundo, "/painel", cookie).corpo)
    campos = {"csrf": csrf} | {f"campo{i}": "x" for i in range(2500)}
    resposta = _enviar(mundo, "/painel/ligacao", cookie, campos)
    assert resposta.status in (400, 413)


def test_desconectar_aplicativo_de_outro_sistema_nao_derruba_nada(
    mundo: ServidorLogin, admin_painel: Conn
) -> None:
    de_fora = criar_pessoa(
        mundo.cadastro, mundo.relogio, _email(), "dono", sistema="clinica-ficticia"
    )
    app_de_fora = login_manual(mundo.base, de_fora, codigo_celular(de_fora, mundo.relogio))
    cookie = _entrar(mundo)
    csrf = _csrf(_ver(mundo, "/painel", cookie).corpo)
    resposta = _enviar(
        mundo, "/painel/desconectar", cookie, {"csrf": csrf, "app": app_de_fora["client_id"]}
    )
    assert "desconectado" not in resposta.corpo.lower() or "Nada para desconectar" in resposta.corpo
    # O login do outro sistema continua valendo (nada foi revogado).
    vivos = admin_painel.execute(
        "select count(*) from mcp_auth.oauth_tokens where client_id = %s and revogado_em is null",
        (app_de_fora["client_id"],),
    ).fetchone()
    assert vivos is not None and vivos[0] >= 1
