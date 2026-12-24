"""Pessoas pelo painel, links de uso único (`/acesso`) e troca de senha (`/conta/senha`).

Servidor HTTP de verdade (numa thread, só em 127.0.0.1) e o banco de teste. Só dados fictícios
(@exemplo.test). Cada tela nova é usada como uma pessoa usaria e também atacada.
"""

from __future__ import annotations

import io
import re
import urllib.parse
import uuid
from collections.abc import Iterator
from dataclasses import replace
from email.message import Message

import psycopg
import pytest

from apoio_login import (
    SENHA,
    SISTEMA,
    TABELAS_LOGIN,
    Pessoa,
    Relogio,
    Resposta,
    ServidorLogin,
    codigo_celular,
    criar_pessoa,
    login_manual,
    pedir,
    servidor_com_login,
)
from apoio_totp import CHAVE_TESTE
from mcp_atendimento import usuarios
from mcp_atendimento.banco import _conectar_admin
from mcp_atendimento.config import Config, ambiente
from mcp_atendimento.totp import codigo_do_passo, passo_de
from mcp_atendimento.usuarios import (
    MAX_ERROS_NO_LINK,
    MINUTOS_DO_LINK,
    CadastroUsuarios,
    UsuarioError,
    hash_do_link,
    qr_no_terminal,
    qr_svg,
)

Conn = psycopg.Connection[tuple[object, ...]]
SENHA_NOVA = "outra-senha-ficticia-456"
PASSE = "passe-do-navegador-ficticio-0123456789abcdef"


@pytest.fixture
def admin(banco_teste: str) -> Iterator[Conn]:
    with _conectar_admin(ambiente(), banco_teste) as conn:
        conn.autocommit = True
        conn.execute(f"truncate {TABELAS_LOGIN} restart identity")
        yield conn
        conn.execute(f"truncate {TABELAS_LOGIN} restart identity")


@pytest.fixture
def relogio() -> Relogio:
    return Relogio()


@pytest.fixture
def cadastro(config: Config, admin: Conn, relogio: Relogio) -> CadastroUsuarios:
    return CadastroUsuarios(replace(config, chave_totp=CHAVE_TESTE), relogio)


@pytest.fixture
def mundo(config: Config, admin: Conn) -> Iterator[ServidorLogin]:
    with servidor_com_login(config) as servidor:
        yield servidor


def _email() -> str:
    return f"{uuid.uuid4().hex[:8]}@exemplo.test"


def _codigo(segredo: str, relogio: Relogio) -> str:
    codigo = codigo_do_passo(segredo, passo_de(relogio.agora))
    relogio.agora += 30
    return codigo


# --- cadastro: pessoa sem senha e links ---


def test_pessoa_criada_sem_senha_nao_entra_com_senha_nenhuma(cadastro: CadastroUsuarios) -> None:
    pessoa = cadastro.criar_sem_senha(_email(), "Pessoa Fictícia", "operacao", SISTEMA)
    assert not pessoa.totp_ativo
    for tentativa in ("", "!", usuarios.SEM_SENHA, "senha-ficticia-123", "x" * 200):
        assert cadastro.verificar_senha(pessoa.email, tentativa) is None


def test_do_link_so_o_hash_fica_no_banco(cadastro: CadastroUsuarios, admin: Conn) -> None:
    pessoa = cadastro.criar_sem_senha(_email(), "Pessoa Fictícia", "operacao", SISTEMA)
    token, tipo = cadastro.criar_link(pessoa.id, "primeiro_acesso", SISTEMA)
    assert tipo == "primeiro_acesso" and len(token) >= 40
    linhas = admin.execute("select token_hash, tipo, etapa from mcp_auth.links").fetchall()
    assert linhas == [(hash_do_link(token), "primeiro_acesso", "inicio")]
    tudo = str(admin.execute("select row_to_json(l)::text from mcp_auth.links l").fetchall())
    assert token not in tudo
    aberto = cadastro.abrir_link(token, PASSE)
    assert aberto is not None and aberto.usuario.id == pessoa.id


def test_link_novo_derruba_o_antigo(cadastro: CadastroUsuarios) -> None:
    pessoa = cadastro.criar_sem_senha(_email(), "Pessoa Fictícia", "operacao", SISTEMA)
    antigo, _ = cadastro.criar_link(pessoa.id, "primeiro_acesso", SISTEMA)
    novo, _ = cadastro.criar_link(pessoa.id, "primeiro_acesso", SISTEMA)
    assert cadastro.abrir_link(antigo, PASSE) is None
    assert cadastro.abrir_link(novo, PASSE) is not None


def test_link_vence_em_30_minutos(cadastro: CadastroUsuarios, relogio: Relogio) -> None:
    pessoa = cadastro.criar_sem_senha(_email(), "Pessoa Fictícia", "operacao", SISTEMA)
    token, _ = cadastro.criar_link(pessoa.id, "primeiro_acesso", SISTEMA)
    relogio.agora += MINUTOS_DO_LINK * 60 - 5
    assert cadastro.abrir_link(token, PASSE) is not None
    relogio.agora += 10
    assert cadastro.abrir_link(token, PASSE) is None
    assert cadastro.link_criar_senha(token, SENHA, PASSE) is None


@pytest.mark.parametrize("token", ["", "x", "a" * 43, "a" * 500, "' or 1=1 --", "\x00"])
def test_link_inventado_nao_abre(cadastro: CadastroUsuarios, token: str) -> None:
    cadastro.criar_sem_senha(_email(), "Pessoa Fictícia", "operacao", SISTEMA)
    assert cadastro.abrir_link(token, PASSE) is None
    assert cadastro.link_criar_senha(token, SENHA, PASSE) is None
    assert not cadastro.link_confirmar_totp(token, "123456", PASSE)
    assert not cadastro.link_trocar_senha(token, SENHA_NOVA, "123456")
    assert cadastro.link_conferir_senha(token, SENHA, PASSE) is None
    assert cadastro.link_refazer_totp(token, PASSE) is None


def test_primeiro_acesso_completo_e_link_gasto(
    cadastro: CadastroUsuarios, relogio: Relogio
) -> None:
    pessoa = cadastro.criar_sem_senha(_email(), "Pessoa Fictícia", "operacao", SISTEMA)
    token, _ = cadastro.criar_link(pessoa.id, "primeiro_acesso", SISTEMA)
    preparo = cadastro.link_criar_senha(token, SENHA, PASSE)
    assert preparo is not None and len(preparo.codigos_recuperacao) == 8
    # Com a senha criada mas sem o 2FA, a pessoa ainda não tem o segundo fator.
    entrou = cadastro.verificar_senha(pessoa.email, SENHA)
    assert entrou is not None and not entrou.totp_ativo
    assert cadastro.link_confirmar_totp(token, _codigo(preparo.segredo, relogio), PASSE)
    assert cadastro.abrir_link(token, PASSE) is None
    assert not cadastro.link_confirmar_totp(token, _codigo(preparo.segredo, relogio), PASSE)
    pronta = cadastro.verificar_senha(pessoa.email, SENHA)
    assert pronta is not None and pronta.totp_ativo
    assert cadastro.verificar_totp(pessoa.id, _codigo(preparo.segredo, relogio))


def test_senha_fraca_no_link_nao_muda_nada(cadastro: CadastroUsuarios) -> None:
    pessoa = cadastro.criar_sem_senha(_email(), "Pessoa Fictícia", "operacao", SISTEMA)
    token, _ = cadastro.criar_link(pessoa.id, "primeiro_acesso", SISTEMA)
    for fraca in ("curta", pessoa.email, "x" * 129):
        with pytest.raises(UsuarioError):
            cadastro.link_criar_senha(token, fraca, PASSE)
    aberto = cadastro.abrir_link(token, PASSE)
    assert aberto is not None and aberto.etapa == "inicio"
    assert cadastro.verificar_senha(pessoa.email, "curta") is None


def test_tres_codigos_errados_matam_o_link(cadastro: CadastroUsuarios, relogio: Relogio) -> None:
    pessoa = cadastro.criar_sem_senha(_email(), "Pessoa Fictícia", "operacao", SISTEMA)
    token, _ = cadastro.criar_link(pessoa.id, "primeiro_acesso", SISTEMA)
    preparo = cadastro.link_criar_senha(token, SENHA, PASSE)
    assert preparo is not None
    for _ in range(MAX_ERROS_NO_LINK):
        assert cadastro.abrir_link(token, PASSE) is not None
        assert not cadastro.link_confirmar_totp(token, "000000", PASSE)
    assert cadastro.abrir_link(token, PASSE) is None
    # Nem o código certo salva o link morto.
    assert not cadastro.link_confirmar_totp(token, _codigo(preparo.segredo, relogio), PASSE)
    depois = cadastro.obter(pessoa.id)
    assert depois is not None and not depois.totp_ativo


def test_link_de_senha_so_vale_com_o_codigo_do_celular(
    cadastro: CadastroUsuarios, relogio: Relogio, admin: Conn
) -> None:
    pessoa = criar_pessoa(cadastro, relogio, _email(), "operacao")
    admin.execute(
        "insert into mcp_auth.oauth_clientes (client_id, dados) values ('app-teste', '{}'::jsonb)"
    )
    admin.execute(
        "insert into mcp_auth.oauth_tokens (familia, tipo, token_hash, client_id, usuario_id, "
        "escopos, resource, expira_em) values (gen_random_uuid(), 'acesso', %s, 'app-teste', %s, "
        "'{dados:ler}', 'http://localhost/mcp', now() + interval '1 hour')",
        ("a" * 64, pessoa.id),
    )
    token, tipo = cadastro.criar_link(pessoa.id, "senha", SISTEMA)
    assert tipo == "senha"
    assert not cadastro.link_trocar_senha(token, SENHA_NOVA, "000000")
    assert cadastro.verificar_senha(pessoa.email, SENHA) is not None  # nada mudou
    assert cadastro.link_trocar_senha(token, SENHA_NOVA, codigo_celular(pessoa, relogio))
    assert cadastro.verificar_senha(pessoa.email, SENHA) is None
    assert cadastro.verificar_senha(pessoa.email, SENHA_NOVA) is not None
    assert cadastro.abrir_link(token, PASSE) is None
    abertos = admin.execute(
        "select count(*) from mcp_auth.oauth_tokens where usuario_id = %s and revogado_em is null",
        (pessoa.id,),
    ).fetchone()
    assert abertos == (0,)


def test_link_de_senha_aceita_codigo_de_recuperacao(
    cadastro: CadastroUsuarios, relogio: Relogio
) -> None:
    pessoa = criar_pessoa(cadastro, relogio, _email(), "operacao")
    token, _ = cadastro.criar_link(pessoa.id, "senha", SISTEMA)
    assert cadastro.link_trocar_senha(token, SENHA_NOVA, pessoa.recuperacao[0])
    assert cadastro.verificar_senha(pessoa.email, SENHA_NOVA) is not None


def test_pedir_senha_para_quem_nao_fez_o_primeiro_acesso_vira_primeiro_acesso(
    cadastro: CadastroUsuarios,
) -> None:
    pessoa = cadastro.criar_sem_senha(_email(), "Pessoa Fictícia", "operacao", SISTEMA)
    for pedido in ("senha", "totp"):
        _, tipo = cadastro.criar_link(pessoa.id, pedido, SISTEMA)  # type: ignore[arg-type]
        assert tipo == "primeiro_acesso"


def test_link_de_novo_celular_pede_a_senha_atual(
    cadastro: CadastroUsuarios, relogio: Relogio
) -> None:
    pessoa = criar_pessoa(cadastro, relogio, _email(), "operacao")
    token, tipo = cadastro.criar_link(pessoa.id, "totp", SISTEMA)
    assert tipo == "totp"
    assert cadastro.link_refazer_totp(token, PASSE) is None  # ainda não provou a senha
    assert cadastro.link_conferir_senha(token, "senha-errada-999", PASSE) is None
    # O 2FA antigo continua valendo enquanto a senha não é provada.
    assert cadastro.verificar_totp(pessoa.id, codigo_celular(pessoa, relogio))
    preparo = cadastro.link_conferir_senha(token, SENHA, PASSE)
    assert preparo is not None and preparo.segredo != pessoa.segredo
    assert cadastro.link_confirmar_totp(token, _codigo(preparo.segredo, relogio), PASSE)
    assert not cadastro.verificar_totp(pessoa.id, codigo_celular(pessoa, relogio))
    assert cadastro.verificar_totp(pessoa.id, _codigo(preparo.segredo, relogio))
    for antigo in pessoa.recuperacao:
        assert not cadastro.verificar_recuperacao(pessoa.id, antigo)


def test_tres_senhas_erradas_matam_o_link_de_novo_celular(
    cadastro: CadastroUsuarios, relogio: Relogio
) -> None:
    pessoa = criar_pessoa(cadastro, relogio, _email(), "operacao")
    token, _ = cadastro.criar_link(pessoa.id, "totp", SISTEMA)
    for _ in range(MAX_ERROS_NO_LINK):
        assert cadastro.link_conferir_senha(token, "senha-errada-999", PASSE) is None
    assert cadastro.link_conferir_senha(token, SENHA, PASSE) is None
    assert cadastro.verificar_totp(pessoa.id, codigo_celular(pessoa, relogio))


def test_desativar_derruba_links_e_logins_e_reativar_devolve(
    cadastro: CadastroUsuarios, relogio: Relogio
) -> None:
    dono = criar_pessoa(cadastro, relogio, _email(), "dono")
    pessoa = criar_pessoa(cadastro, relogio, _email(), "operacao")
    token, _ = cadastro.criar_link(pessoa.id, "senha", SISTEMA)
    desativada = cadastro.mudar_ativo(pessoa.id, SISTEMA, False, dono.id)
    assert not desativada.ativo
    assert cadastro.abrir_link(token, PASSE) is None
    assert cadastro.verificar_senha(pessoa.email, SENHA) is None
    with pytest.raises(UsuarioError, match="desativada"):
        cadastro.criar_link(pessoa.id, "senha", SISTEMA)
    assert cadastro.mudar_ativo(pessoa.id, SISTEMA, True, dono.id).ativo
    assert cadastro.verificar_senha(pessoa.email, SENHA) is not None
    assert cadastro.abrir_link(token, PASSE) is None  # link revogado não volta


def test_ninguem_fica_trancado_para_fora(cadastro: CadastroUsuarios, relogio: Relogio) -> None:
    dono = criar_pessoa(cadastro, relogio, _email(), "dono")
    with pytest.raises(UsuarioError, match="si mesmo"):
        cadastro.mudar_ativo(dono.id, SISTEMA, False, dono.id)
    with pytest.raises(UsuarioError, match="último dono"):
        cadastro.mudar_ativo(dono.id, SISTEMA, False, None)
    outro = criar_pessoa(cadastro, relogio, _email(), "dono")
    assert not cadastro.mudar_ativo(dono.id, SISTEMA, False, outro.id).ativo
    with pytest.raises(UsuarioError, match="último dono"):
        cadastro.mudar_ativo(outro.id, SISTEMA, False, None)


def test_pessoa_de_outro_sistema_nao_existe_para_este(
    cadastro: CadastroUsuarios, relogio: Relogio
) -> None:
    dono = criar_pessoa(cadastro, relogio, _email(), "dono")
    de_fora = criar_pessoa(cadastro, relogio, _email(), "operacao", sistema="outro-sistema")
    with pytest.raises(UsuarioError, match="não encontrada"):
        cadastro.mudar_ativo(de_fora.id, SISTEMA, False, dono.id)
    with pytest.raises(UsuarioError, match="não encontrada"):
        cadastro.criar_link(de_fora.id, "senha", SISTEMA)
    assert [u.id for u in cadastro.listar_do_sistema(SISTEMA)] == [dono.id]


def test_so_o_auth_mexe_nos_links_e_sem_apagar(admin: Conn, banco_teste: str) -> None:
    for role in ("atend_registro", "atend_relatorio", "atend_config"):
        for acao in ("select", "insert", "update", "delete"):
            pode = admin.execute(
                "select has_table_privilege(%s, 'mcp_auth.links', %s)", (role, acao)
            ).fetchone()
            assert pode == (False,), (role, acao)
    direitos = {
        acao: admin.execute(
            "select has_table_privilege('atend_auth', 'mcp_auth.links', %s)", (acao,)
        ).fetchone()
        for acao in ("select", "insert", "update", "delete", "truncate")
    }
    assert direitos == {
        "select": (True,),
        "insert": (True,),
        "update": (True,),
        "delete": (False,),
        "truncate": (False,),
    }


# --- QR code ---


def test_qr_code_e_svg_proprio_sem_estilo_nem_script() -> None:
    svg = qr_svg("otpauth://totp/mcp-atendimento:maria%40exemplo.test?secret=JBSWY3DPEHPK3PXP")
    assert svg.startswith("<svg ") and svg.endswith("</svg>")
    for proibido in ("style=", "<script", "http://", "https://", "href", "onload"):
        assert proibido not in svg
    assert "JBSWY3DPEHPK3PXP" not in svg  # o segredo vai desenhado, não escrito


def test_qr_code_no_terminal_tem_desenho() -> None:
    desenho = qr_no_terminal("otpauth://totp/mcp-atendimento:maria%40exemplo.test?secret=JBSWY3DP")
    assert len(desenho.splitlines()) > 10
    assert "JBSWY3DP" not in desenho


def test_comando_senha_mostra_link_que_funciona(
    config: Config, cadastro: CadastroUsuarios, relogio: Relogio, admin: Conn
) -> None:
    pessoa = criar_pessoa(cadastro, relogio, _email(), "operacao")
    saida, erro = io.StringIO(), io.StringIO()
    env = {
        **ambiente(),
        "MCP_DB_NOME": config.pg_database,
        "MCP_CHAVE_TOTP": CHAVE_TESTE,
        "MCP_URL_BASE": "",
    }
    codigo = usuarios.main(["senha", "--email", pessoa.email], saida=saida, erro=erro, env=env)
    assert codigo == 0, erro.getvalue()
    achado = re.search(r"(http://\S+/acesso\?t=(\S+))", saida.getvalue())
    assert achado, saida.getvalue()
    aberto = cadastro.abrir_link(achado.group(2), PASSE)
    assert aberto is not None and aberto.tipo == "senha" and aberto.usuario.id == pessoa.id
    assert SENHA not in saida.getvalue()

    saida2, erro2 = io.StringIO(), io.StringIO()
    assert usuarios.main(["senha", "--email", _email()], saida=saida2, erro=erro2, env=env) == 1
    assert "Não existe usuário" in erro2.getvalue()


# --- pelo navegador: apoio ---


def _cookies(resposta: Resposta) -> dict[str, str]:
    cabecalhos: Message = resposta.cabecalhos
    achados: dict[str, str] = {}
    for linha in cabecalhos.get_all("Set-Cookie") or []:
        nome, _, resto = linha.partition("=")
        achados[nome] = resto.split(";", 1)[0]
    return achados


def _csrf(corpo: str) -> str:
    achado = re.search(r'name="csrf" value="([^"]+)"', corpo)
    assert achado, "a página não trouxe o campo CSRF"
    return achado.group(1)


def _sessao(mundo: ServidorLogin, pessoa: Pessoa) -> str:
    pagina = pedir(mundo.base + "/painel/entrar")
    resposta = pedir(
        mundo.base + "/painel/entrar",
        metodo="POST",
        dados={
            "csrf": _csrf(pagina.corpo),
            "email": pessoa.email,
            "senha": SENHA,
            "codigo": codigo_celular(pessoa, mundo.relogio),
        },
        cabecalhos={"Cookie": f"painel_login={_cookies(pagina)['painel_login']}"},
    )
    assert resposta.status == 303, resposta.corpo
    return f"painel_sessao={_cookies(resposta)['painel_sessao']}"


def _ver(mundo: ServidorLogin, caminho: str, cookie: str = "") -> Resposta:
    return pedir(mundo.base + caminho, cabecalhos={"Cookie": cookie} if cookie else None)


def _enviar(mundo: ServidorLogin, caminho: str, cookie: str, dados: dict[str, str]) -> Resposta:
    return pedir(mundo.base + caminho, metodo="POST", dados=dados, cabecalhos={"Cookie": cookie})


def _dono(mundo: ServidorLogin) -> Pessoa:
    return criar_pessoa(mundo.cadastro, mundo.relogio, _email(), "dono")


def _cadastrar(
    mundo: ServidorLogin, dono: Pessoa, cookie: str, para: str, **trocas: str
) -> Resposta:
    pagina = _ver(mundo, "/painel/pessoas", cookie)
    assert pagina.status == 200, pagina.corpo
    dados = {
        "csrf": _csrf(pagina.corpo),
        "nome": "Maria Fictícia",
        "email": para,
        "papel": "operacao",
        "codigo": codigo_celular(dono, mundo.relogio),
        **trocas,
    }
    return _enviar(mundo, "/painel/pessoas/nova", cookie, dados)


def _link_da_pagina(mundo: ServidorLogin, corpo: str) -> str:
    achado = re.search(r'class="link-unico">([^<]+)<', corpo)
    assert achado, corpo
    endereco = achado.group(1).replace("&amp;", "&")
    assert endereco.startswith(mundo.base + "/acesso?t="), endereco
    return endereco


def _token(endereco: str) -> str:
    return urllib.parse.parse_qs(urllib.parse.urlparse(endereco).query)["t"][0]


def _abrir_link(endereco: str) -> tuple[Resposta, str]:
    pagina = pedir(endereco)
    cookie = pagina.cabecalhos.get("Set-Cookie", "").split(";", 1)[0]
    return pagina, cookie


def _acao(
    mundo: ServidorLogin, dono: Pessoa, cookie: str, alvo: int, acao: str, **trocas: str
) -> Resposta:
    pagina = _ver(mundo, f"/painel/pessoas/acao?id={alvo}&acao={acao}", cookie)
    assert pagina.status == 200, pagina.corpo
    dados = {
        "csrf": _csrf(pagina.corpo),
        "id": str(alvo),
        "acao": acao,
        "codigo": codigo_celular(dono, mundo.relogio),
        **trocas,
    }
    return _enviar(mundo, "/painel/pessoas/acao", cookie, dados)


def _id_de(mundo: ServidorLogin, email: str) -> int:
    return next(u.id for u in mundo.cadastro.listar() if u.email == email)


# --- pelo navegador: quem entra ---


@pytest.mark.parametrize("caminho", ["/painel/pessoas", "/painel/pessoas/acao?id=1&acao=desativar"])
def test_pessoas_sem_login_manda_entrar(mundo: ServidorLogin, caminho: str) -> None:
    resposta = _ver(mundo, caminho)
    assert resposta.status == 303 and resposta.local == "/painel/entrar"


@pytest.mark.parametrize("caminho", ["/painel/pessoas/nova", "/painel/pessoas/acao"])
def test_post_de_pessoas_sem_login_nao_faz_nada(
    mundo: ServidorLogin, admin: Conn, caminho: str
) -> None:
    resposta = pedir(
        mundo.base + caminho,
        metodo="POST",
        dados={"nome": "X", "email": _email(), "papel": "dono", "codigo": "123456", "csrf": "x"},
    )
    assert resposta.status == 303 and resposta.local == "/painel/entrar"
    assert admin.execute("select count(*) from mcp_auth.usuarios").fetchone() == (0,)


def test_quem_nao_e_dono_nao_ve_pessoas(mundo: ServidorLogin) -> None:
    operador = criar_pessoa(mundo.cadastro, mundo.relogio, _email(), "operacao")
    pagina = pedir(mundo.base + "/painel/entrar")
    resposta = pedir(
        mundo.base + "/painel/entrar",
        metodo="POST",
        dados={
            "csrf": _csrf(pagina.corpo),
            "email": operador.email,
            "senha": SENHA,
            "codigo": codigo_celular(operador, mundo.relogio),
        },
        cabecalhos={"Cookie": f"painel_login={_cookies(pagina)['painel_login']}"},
    )
    assert resposta.status == 403
    assert "painel_sessao" not in _cookies(resposta)


def test_lista_mostra_so_o_meu_sistema_e_nenhum_segredo(mundo: ServidorLogin, admin: Conn) -> None:
    dono = _dono(mundo)
    colega = criar_pessoa(mundo.cadastro, mundo.relogio, _email(), "gestor")
    de_fora = criar_pessoa(
        mundo.cadastro, mundo.relogio, _email(), "operacao", sistema="outro-sistema"
    )
    cookie = _sessao(mundo, dono)
    pagina = _ver(mundo, "/painel/pessoas", cookie)
    assert pagina.status == 200
    assert dono.email in pagina.corpo and colega.email in pagina.corpo
    assert de_fora.email not in pagina.corpo
    for segredo in (dono.segredo, colega.segredo, SENHA, "argon2", *dono.recuperacao):
        assert segredo not in pagina.corpo
    assert pagina.cabecalhos["Cache-Control"] == "no-store"
    assert "default-src 'self'" in pagina.cabecalhos["Content-Security-Policy"]
    assert "<script" not in pagina.corpo and "style=" not in pagina.corpo

    busca = _ver(mundo, "/painel/pessoas?busca=" + colega.email[:6], cookie)
    assert colega.email in busca.corpo and f">{dono.email}<" not in busca.corpo


def test_painel_tem_atalho_para_pessoas(mundo: ServidorLogin) -> None:
    cookie = _sessao(mundo, _dono(mundo))
    pagina = _ver(mundo, "/painel", cookie)
    if pagina.status == 303:  # sistema ainda sem a configuração inicial
        pytest.skip("o painel abriu a configuração inicial")
    assert 'href="/painel/pessoas"' in pagina.corpo


# --- pelo navegador: cadastrar e primeiro acesso ---


def test_dono_cadastra_e_a_pessoa_faz_o_primeiro_acesso(mundo: ServidorLogin, admin: Conn) -> None:
    dono = _dono(mundo)
    cookie = _sessao(mundo, dono)
    email = _email()
    criada = _cadastrar(mundo, dono, cookie, email)
    assert criada.status == 200, criada.corpo
    assert "Pessoa cadastrada" in criada.corpo and "30 minutos" in criada.corpo
    endereco = _link_da_pagina(mundo, criada.corpo)
    token = _token(endereco)
    novo_id = _id_de(mundo, email)

    # O link não fica no banco nem no log, só o hash.
    guardado = str(admin.execute("select row_to_json(l)::text from mcp_auth.links l").fetchall())
    registro = admin.execute(
        "select tipo, canal, usuario_id, ataque from mcp_log.seguranca where tipo = 'pessoa_criada'"
    ).fetchall()
    assert token not in guardado
    assert registro == [("pessoa_criada", "painel", novo_id, f"operacao:por:{dono.id}")]

    lista = _ver(mundo, "/painel/pessoas", cookie)
    assert "Falta o primeiro acesso" in lista.corpo and token not in lista.corpo

    # Abrir o link duas vezes (prévia de mensagem, por exemplo) não gasta nem muda nada.
    for _ in range(2):
        pagina, cookie_form = _abrir_link(endereco)
        assert pagina.status == 200 and "Criar a sua senha" in pagina.corpo
        assert email in pagina.corpo
    assert pagina.cabecalhos["Referrer-Policy"] == "no-referrer"
    assert pagina.cabecalhos["Cache-Control"] == "no-store"
    assert pagina.cabecalhos["X-Frame-Options"] == "DENY"
    assert "SameSite=strict" in pagina.cabecalhos["Set-Cookie"]
    assert "HttpOnly" in pagina.cabecalhos["Set-Cookie"]

    diferentes = pedir(
        mundo.base + "/acesso",
        metodo="POST",
        dados={
            "csrf": _csrf(pagina.corpo),
            "t": token,
            "acao": "senha",
            "senha": SENHA,
            "senha2": SENHA + "x",
        },
        cabecalhos={"Cookie": cookie_form},
    )
    assert diferentes.status == 400 and "diferentes" in diferentes.corpo

    qr = pedir(
        mundo.base + "/acesso",
        metodo="POST",
        dados={
            "csrf": _csrf(pagina.corpo),
            "t": token,
            "acao": "senha",
            "senha": SENHA,
            "senha2": SENHA,
        },
        cabecalhos={"Cookie": cookie_form},
    )
    assert qr.status == 200, qr.corpo
    assert '<div class="qr-caixa"' in qr.corpo and "<svg " in qr.corpo
    assert len(re.findall(r"<li><code>[A-Z2-9]{5}-[A-Z2-9]{5}</code></li>", qr.corpo)) == 8
    assert "<script" not in qr.corpo and "style=" not in qr.corpo
    segredo = re.search(r'class="chave">([A-Z2-7]+)<', qr.corpo)
    assert segredo, qr.corpo

    errado = pedir(
        mundo.base + "/acesso",
        metodo="POST",
        dados={"csrf": _csrf(qr.corpo), "t": token, "acao": "codigo", "codigo": "000000"},
        cabecalhos={"Cookie": cookie_form},
    )
    assert errado.status == 401 and "não bateu" in errado.corpo
    assert segredo.group(1) not in errado.corpo  # a chave aparece uma vez só

    pronto = pedir(
        mundo.base + "/acesso",
        metodo="POST",
        dados={
            "csrf": _csrf(errado.corpo),
            "t": token,
            "acao": "codigo",
            "codigo": _codigo(segredo.group(1), mundo.relogio),
        },
        cabecalhos={"Cookie": cookie_form},
    )
    assert pronto.status == 200 and "Tudo pronto" in pronto.corpo
    assert "Abrir o painel do dono" not in pronto.corpo  # não é dono

    assert pedir(endereco).status == 404  # link gasto
    nova = Pessoa(email, "operacao", segredo.group(1), novo_id)
    tokens = login_manual(mundo.base, nova, codigo_celular(nova, mundo.relogio))
    assert tokens["access_token"]
    assert "Ativa" in _ver(mundo, "/painel/pessoas", cookie).corpo


def test_reabrir_a_pagina_do_qr_pede_para_gerar_outro(mundo: ServidorLogin) -> None:
    dono = _dono(mundo)
    cookie = _sessao(mundo, dono)
    email = _email()
    endereco = _link_da_pagina(mundo, _cadastrar(mundo, dono, cookie, email).corpo)
    token = _token(endereco)
    pagina, cookie_form = _abrir_link(endereco)
    qr = pedir(
        mundo.base + "/acesso",
        metodo="POST",
        dados={
            "csrf": _csrf(pagina.corpo),
            "t": token,
            "acao": "senha",
            "senha": SENHA,
            "senha2": SENHA,
        },
        cabecalhos={"Cookie": cookie_form},
    )
    primeiro = re.search(r'class="chave">([A-Z2-7]+)<', qr.corpo)
    assert primeiro
    # GET de novo: não mostra a chave nem gera outra sozinho.
    de_novo = pedir(endereco, cabecalhos={"Cookie": cookie_form})
    assert de_novo.status == 200 and "Mostrar outro QR code" in de_novo.corpo
    assert 'class="chave"' not in de_novo.corpo and "<svg " not in de_novo.corpo
    outro = pedir(
        mundo.base + "/acesso",
        metodo="POST",
        dados={"csrf": _csrf(de_novo.corpo), "t": token, "acao": "refazer"},
        cabecalhos={"Cookie": cookie_form},
    )
    segundo = re.search(r'class="chave">([A-Z2-7]+)<', outro.corpo)
    assert segundo and segundo.group(1) != primeiro.group(1)
    velho = pedir(
        mundo.base + "/acesso",
        metodo="POST",
        dados={
            "csrf": _csrf(outro.corpo),
            "t": token,
            "acao": "codigo",
            "codigo": _codigo(primeiro.group(1), mundo.relogio),
        },
        cabecalhos={"Cookie": cookie_form},
    )
    assert velho.status == 401
    certo = pedir(
        mundo.base + "/acesso",
        metodo="POST",
        dados={
            "csrf": _csrf(velho.corpo),
            "t": token,
            "acao": "codigo",
            "codigo": _codigo(segundo.group(1), mundo.relogio),
        },
        cabecalhos={"Cookie": cookie_form},
    )
    assert certo.status == 200 and "Tudo pronto" in certo.corpo


@pytest.mark.parametrize(
    ("trocas", "status", "trecho"),
    [
        ({"codigo": "000000"}, 401, "Código incorreto"),
        ({"papel": ""}, 400, "papel da lista"),
        ({"papel": "administrador"}, 400, "papel da lista"),
        ({"email": "sem-arroba"}, 400, "E-mail inválido"),
        ({"nome": " "}, 400, "Nome inválido"),
    ],
)
def test_cadastro_recusado_nao_cria_ninguem(
    mundo: ServidorLogin, admin: Conn, trocas: dict[str, str], status: int, trecho: str
) -> None:
    dono = _dono(mundo)
    cookie = _sessao(mundo, dono)
    resposta = _cadastrar(mundo, dono, cookie, _email(), **trocas)
    assert resposta.status == status, resposta.corpo
    assert trecho in resposta.corpo
    assert admin.execute("select count(*) from mcp_auth.usuarios").fetchone() == (1,)
    assert admin.execute("select count(*) from mcp_auth.links").fetchone() == (0,)


def test_cadastro_com_email_repetido_avisa(mundo: ServidorLogin, admin: Conn) -> None:
    dono = _dono(mundo)
    cookie = _sessao(mundo, dono)
    resposta = _cadastrar(mundo, dono, cookie, dono.email.upper())
    assert resposta.status == 400 and "Não foi possível cadastrar este e-mail" in resposta.corpo
    assert admin.execute("select count(*) from mcp_auth.usuarios").fetchone() == (1,)


@pytest.mark.parametrize("csrf", ["", "errado", "0" * 64])
def test_cadastro_sem_csrf_e_recusado(mundo: ServidorLogin, admin: Conn, csrf: str) -> None:
    dono = _dono(mundo)
    cookie = _sessao(mundo, dono)
    resposta = _cadastrar(mundo, dono, cookie, _email(), csrf=csrf)
    assert resposta.status == 403
    assert admin.execute("select count(*) from mcp_auth.usuarios").fetchone() == (1,)


def test_csrf_de_outra_sessao_nao_serve(mundo: ServidorLogin, admin: Conn) -> None:
    dono, outro = _dono(mundo), _dono(mundo)
    cookie, cookie_outro = _sessao(mundo, dono), _sessao(mundo, outro)
    csrf_do_outro = _csrf(_ver(mundo, "/painel/pessoas", cookie_outro).corpo)
    resposta = _cadastrar(mundo, dono, cookie, _email(), csrf=csrf_do_outro)
    assert resposta.status == 403
    assert admin.execute("select count(*) from mcp_auth.usuarios").fetchone() == (2,)


def test_codigo_do_dono_errado_conta_no_bloqueio(mundo: ServidorLogin, admin: Conn) -> None:
    dono = _dono(mundo)
    cookie = _sessao(mundo, dono)
    for _ in range(mundo.config.bloqueio_max_usuario):
        assert _cadastrar(mundo, dono, cookie, _email(), codigo="000000").status == 401
    # Bloqueado: nem o código certo passa.
    barrado = _cadastrar(mundo, dono, cookie, _email())
    assert barrado.status == 401 and "Tentativas demais" in barrado.corpo
    assert admin.execute("select count(*) from mcp_auth.usuarios").fetchone() == (1,)


# --- pelo navegador: ações do dono ---


def test_dono_desativa_e_reativa(mundo: ServidorLogin, admin: Conn) -> None:
    dono = _dono(mundo)
    colega = criar_pessoa(mundo.cadastro, mundo.relogio, _email(), "operacao")
    tokens = login_manual(mundo.base, colega, codigo_celular(colega, mundo.relogio))
    cookie = _sessao(mundo, dono)
    feito = _acao(mundo, dono, cookie, colega.id, "desativar")
    assert feito.status == 303 and feito.local == "/painel/pessoas?feito=desativar"
    lista = _ver(mundo, feito.local, cookie)
    assert "Pessoa desativada" in lista.corpo and "Desativada" in lista.corpo
    assert mundo.cadastro.verificar_senha(colega.email, SENHA) is None
    barrado = pedir(
        mundo.mcp,
        metodo="POST",
        corpo_json=b"{}",
        cabecalhos={"Authorization": f"Bearer {tokens['access_token']}"},
    )
    assert barrado.status == 401
    registro = admin.execute(
        "select usuario_id, ataque from mcp_log.seguranca where tipo = 'pessoa_alterada'"
    ).fetchall()
    assert registro == [(colega.id, f"desativar:por:{dono.id}")]

    volta = _acao(mundo, dono, cookie, colega.id, "reativar")
    assert volta.status == 303 and volta.local == "/painel/pessoas?feito=reativar"
    assert mundo.cadastro.verificar_senha(colega.email, SENHA) is not None


def test_dono_desativado_perde_a_sessao_do_painel(mundo: ServidorLogin) -> None:
    dono, outro = _dono(mundo), _dono(mundo)
    cookie, cookie_outro = _sessao(mundo, dono), _sessao(mundo, outro)
    assert _acao(mundo, dono, cookie, outro.id, "desativar").status == 303
    caiu = _ver(mundo, "/painel/pessoas", cookie_outro)
    assert caiu.status == 303 and caiu.local == "/painel/entrar"


def test_dono_nao_desativa_a_si_mesmo(mundo: ServidorLogin) -> None:
    dono = _dono(mundo)
    cookie = _sessao(mundo, dono)
    lista = _ver(mundo, "/painel/pessoas", cookie)
    assert f"id={dono.id}&amp;acao=desativar" not in lista.corpo
    resposta = _acao(mundo, dono, cookie, dono.id, "desativar")
    assert resposta.status == 400 and "si mesmo" in resposta.corpo
    usuario = mundo.cadastro.obter(dono.id)
    assert usuario is not None and usuario.ativo


@pytest.mark.parametrize("acao", ["senha", "totp", "desativar", "reativar"])
def test_acao_em_pessoa_de_outro_sistema_nao_existe(mundo: ServidorLogin, acao: str) -> None:
    dono = _dono(mundo)
    de_fora = criar_pessoa(
        mundo.cadastro, mundo.relogio, _email(), "operacao", sistema="outro-sistema"
    )
    cookie = _sessao(mundo, dono)
    assert _ver(mundo, f"/painel/pessoas/acao?id={de_fora.id}&acao={acao}", cookie).status == 404
    csrf = _csrf(_ver(mundo, "/painel/pessoas", cookie).corpo)
    resposta = _enviar(
        mundo,
        "/painel/pessoas/acao",
        cookie,
        {
            "csrf": csrf,
            "id": str(de_fora.id),
            "acao": acao,
            "codigo": codigo_celular(dono, mundo.relogio),
        },
    )
    assert resposta.status == 404
    usuario = mundo.cadastro.obter(de_fora.id)
    assert usuario is not None and usuario.ativo


@pytest.mark.parametrize(
    ("alvo", "acao"),
    [
        ("999999", "desativar"),
        ("abc", "senha"),
        ("-1", "senha"),
        ("1", "apagar"),
        ("1 or 1=1", "senha"),
    ],
)
def test_acao_com_pedido_estranho_nao_acha_nada(mundo: ServidorLogin, alvo: str, acao: str) -> None:
    dono = _dono(mundo)
    cookie = _sessao(mundo, dono)
    caminho = "/painel/pessoas/acao?" + urllib.parse.urlencode({"id": alvo, "acao": acao})
    assert _ver(mundo, caminho, cookie).status == 404


def test_acao_sem_csrf_ou_com_codigo_errado_nao_muda_nada(mundo: ServidorLogin) -> None:
    dono = _dono(mundo)
    colega = criar_pessoa(mundo.cadastro, mundo.relogio, _email(), "operacao")
    cookie = _sessao(mundo, dono)
    assert _acao(mundo, dono, cookie, colega.id, "desativar", csrf="errado").status == 403
    errado = _acao(mundo, dono, cookie, colega.id, "desativar", codigo="000000")
    assert errado.status == 401 and "Código incorreto" in errado.corpo
    usuario = mundo.cadastro.obter(colega.id)
    assert usuario is not None and usuario.ativo


def test_dono_gera_link_e_a_pessoa_cria_senha_nova(mundo: ServidorLogin, admin: Conn) -> None:
    dono = _dono(mundo)
    colega = criar_pessoa(mundo.cadastro, mundo.relogio, _email(), "operacao")
    cookie = _sessao(mundo, dono)
    gerado = _acao(mundo, dono, cookie, colega.id, "senha")
    assert gerado.status == 200 and "Link gerado" in gerado.corpo
    endereco = _link_da_pagina(mundo, gerado.corpo)
    token = _token(endereco)
    pagina, cookie_form = _abrir_link(endereco)
    assert "Criar uma senha nova" in pagina.corpo

    def trocar(codigo: str, csrf: str) -> Resposta:
        return pedir(
            mundo.base + "/acesso",
            metodo="POST",
            dados={
                "csrf": csrf,
                "t": token,
                "acao": "trocar",
                "senha": SENHA_NOVA,
                "senha2": SENHA_NOVA,
                "codigo": codigo,
            },
            cabecalhos={"Cookie": cookie_form},
        )

    errado = trocar("000000", _csrf(pagina.corpo))
    assert errado.status == 401 and "Código incorreto" in errado.corpo
    assert mundo.cadastro.verificar_senha(colega.email, SENHA) is not None
    certo = trocar(codigo_celular(colega, mundo.relogio), _csrf(errado.corpo))
    assert certo.status == 200 and "Senha nova salva" in certo.corpo
    assert mundo.cadastro.verificar_senha(colega.email, SENHA) is None
    assert mundo.cadastro.verificar_senha(colega.email, SENHA_NOVA) is not None
    assert pedir(endereco).status == 404
    tipos = admin.execute(
        "select tipo, canal, ataque from mcp_log.seguranca "
        "where tipo in ('pessoa_alterada', 'senha_trocada') order by id"
    ).fetchall()
    assert tipos == [
        ("pessoa_alterada", "painel", f"link_senha:por:{dono.id}"),
        ("senha_trocada", "conta", "link"),
    ]


def test_dono_gera_link_de_novo_celular(mundo: ServidorLogin) -> None:
    dono = _dono(mundo)
    colega = criar_pessoa(mundo.cadastro, mundo.relogio, _email(), "operacao")
    cookie = _sessao(mundo, dono)
    gerado = _acao(mundo, dono, cookie, colega.id, "totp")
    endereco = _link_da_pagina(mundo, gerado.corpo)
    token = _token(endereco)
    pagina, cookie_form = _abrir_link(endereco)
    assert "Novo código do celular" in pagina.corpo

    def enviar(csrf: str, **dados: str) -> Resposta:
        return pedir(
            mundo.base + "/acesso",
            metodo="POST",
            dados={"csrf": csrf, "t": token, **dados},
            cabecalhos={"Cookie": cookie_form},
        )

    errada = enviar(_csrf(pagina.corpo), acao="conferir", senha="senha-errada-999")
    assert errada.status == 401 and "Senha incorreta" in errada.corpo
    qr = enviar(_csrf(errada.corpo), acao="conferir", senha=SENHA)
    segredo = re.search(r'class="chave">([A-Z2-7]+)<', qr.corpo)
    assert qr.status == 200 and segredo and segredo.group(1) != colega.segredo
    pronto = enviar(_csrf(qr.corpo), acao="codigo", codigo=_codigo(segredo.group(1), mundo.relogio))
    assert pronto.status == 200 and "Tudo pronto" in pronto.corpo
    assert not mundo.cadastro.verificar_totp(colega.id, codigo_celular(colega, mundo.relogio))


# --- ataques ao /acesso ---


@pytest.mark.parametrize("token", ["", "nao-existe", "a" * 43, "../../etc/passwd", "<script>"])
def test_link_que_nao_existe_da_a_mesma_pagina(mundo: ServidorLogin, token: str) -> None:
    resposta = pedir(mundo.base + "/acesso?" + urllib.parse.urlencode({"t": token}))
    assert resposta.status == 404
    assert "Este link não vale mais" in resposta.corpo
    assert "<script>" not in resposta.corpo


def test_acesso_sem_csrf_nao_cria_senha(mundo: ServidorLogin) -> None:
    dono = _dono(mundo)
    cookie = _sessao(mundo, dono)
    email = _email()
    endereco = _link_da_pagina(mundo, _cadastrar(mundo, dono, cookie, email).corpo)
    token = _token(endereco)
    pagina, cookie_form = _abrir_link(endereco)
    dados = {"t": token, "acao": "senha", "senha": SENHA, "senha2": SENHA}
    sem_cookie = pedir(
        mundo.base + "/acesso", metodo="POST", dados={**dados, "csrf": _csrf(pagina.corpo)}
    )
    sem_campo = pedir(
        mundo.base + "/acesso", metodo="POST", dados=dados, cabecalhos={"Cookie": cookie_form}
    )
    trocado = pedir(
        mundo.base + "/acesso",
        metodo="POST",
        dados={**dados, "csrf": "0" * 64},
        cabecalhos={"Cookie": cookie_form},
    )
    assert (sem_cookie.status, sem_campo.status, trocado.status) == (403, 403, 403)
    assert mundo.cadastro.verificar_senha(email, SENHA) is None
    aberto = mundo.cadastro.abrir_link(token, PASSE)
    assert aberto is not None and aberto.etapa == "inicio"


def test_acao_que_nao_e_do_link_e_recusada(mundo: ServidorLogin) -> None:
    dono = _dono(mundo)
    cookie = _sessao(mundo, dono)
    email = _email()
    endereco = _link_da_pagina(mundo, _cadastrar(mundo, dono, cookie, email).corpo)
    token = _token(endereco)
    pagina, cookie_form = _abrir_link(endereco)
    for acao in ("trocar", "conferir", "codigo", "refazer", "apagar", ""):
        resposta = pedir(
            mundo.base + "/acesso",
            metodo="POST",
            dados={
                "csrf": _csrf(pagina.corpo),
                "t": token,
                "acao": acao,
                "senha": SENHA,
                "senha2": SENHA,
                "codigo": "123456",
            },
            cabecalhos={"Cookie": cookie_form},
        )
        assert resposta.status == 400, (acao, resposta.corpo)
    assert mundo.cadastro.verificar_senha(email, SENHA) is None


def test_campo_grande_demais_e_recusado(mundo: ServidorLogin) -> None:
    pagina = pedir(mundo.base + "/conta/senha")
    cookie = pagina.cabecalhos.get("Set-Cookie", "").split(";", 1)[0]
    resposta = pedir(
        mundo.base + "/conta/senha",
        metodo="POST",
        dados={"csrf": _csrf(pagina.corpo), "email": "a" * 300 + "@exemplo.test"},
        cabecalhos={"Cookie": cookie},
    )
    assert resposta.status == 400
    enorme = pedir(
        mundo.base + "/conta/senha",
        metodo="POST",
        dados={"csrf": _csrf(pagina.corpo), "senha": "a" * 20000},
        cabecalhos={"Cookie": cookie},
    )
    assert enorme.status in (400, 413)


# --- troca de senha pela própria pessoa ---


def _trocar_senha(mundo: ServidorLogin, **dados: str) -> Resposta:
    pagina = pedir(mundo.base + "/conta/senha")
    assert pagina.status == 200 and "Trocar a senha" in pagina.corpo
    cookie = pagina.cabecalhos.get("Set-Cookie", "").split(";", 1)[0]
    envio = {"csrf": _csrf(pagina.corpo), "senha": SENHA_NOVA, "senha2": SENHA_NOVA, **dados}
    return pedir(
        mundo.base + "/conta/senha", metodo="POST", dados=envio, cabecalhos={"Cookie": cookie}
    )


def test_pessoa_troca_a_propria_senha_e_os_acessos_caem(mundo: ServidorLogin, admin: Conn) -> None:
    pessoa = criar_pessoa(mundo.cadastro, mundo.relogio, _email(), "operacao")
    tokens = login_manual(mundo.base, pessoa, codigo_celular(pessoa, mundo.relogio))
    resposta = _trocar_senha(
        mundo, email=pessoa.email, atual=SENHA, codigo=codigo_celular(pessoa, mundo.relogio)
    )
    assert resposta.status == 200 and "Senha trocada" in resposta.corpo
    assert mundo.cadastro.verificar_senha(pessoa.email, SENHA) is None
    assert mundo.cadastro.verificar_senha(pessoa.email, SENHA_NOVA) is not None
    barrado = pedir(
        mundo.mcp,
        metodo="POST",
        corpo_json=b"{}",
        cabecalhos={"Authorization": f"Bearer {tokens['access_token']}"},
    )
    assert barrado.status == 401
    registro = admin.execute(
        "select canal, usuario_id, ataque from mcp_log.seguranca where tipo = 'senha_trocada'"
    ).fetchall()
    assert registro == [("conta", pessoa.id, "pagina")]
    tudo = str(admin.execute("select row_to_json(s)::text from mcp_log.seguranca s").fetchall())
    assert SENHA_NOVA not in tudo and SENHA not in tudo and pessoa.email not in tudo


def test_troca_de_senha_errada_tem_sempre_a_mesma_resposta(mundo: ServidorLogin) -> None:
    pessoa = criar_pessoa(mundo.cadastro, mundo.relogio, _email(), "operacao")
    casos = [
        {"email": pessoa.email, "atual": "senha-errada-999", "codigo": "123456"},
        {"email": pessoa.email, "atual": SENHA, "codigo": "000000"},
        {"email": _email(), "atual": SENHA, "codigo": "123456"},
    ]
    respostas = [_trocar_senha(mundo, **caso) for caso in casos]
    assert [r.status for r in respostas] == [401, 401, 401]
    mensagens = {
        re.search(r'class="aviso-erro"[^>]*>([^<]+)<', r.corpo).group(1) for r in respostas
    }  # type: ignore[union-attr]
    assert mensagens == {"E-mail, senha ou código incorreto."}
    assert mundo.cadastro.verificar_senha(pessoa.email, SENHA) is not None


@pytest.mark.parametrize(
    ("trocas", "trecho"),
    [
        ({"senha": "curta", "senha2": "curta"}, "pelo menos 12"),
        ({"senha2": "diferente-da-primeira-1"}, "diferentes"),
        ({"senha": "x" * 129, "senha2": "x" * 129}, "no máximo 128"),
    ],
)
def test_senha_nova_ruim_nao_gasta_o_codigo(
    mundo: ServidorLogin, trocas: dict[str, str], trecho: str
) -> None:
    pessoa = criar_pessoa(mundo.cadastro, mundo.relogio, _email(), "operacao")
    codigo = codigo_do_passo(pessoa.segredo, passo_de(mundo.relogio.agora))
    resposta = _trocar_senha(mundo, email=pessoa.email, atual=SENHA, codigo=codigo, **trocas)
    assert resposta.status == 400 and trecho in resposta.corpo
    # O mesmo código ainda vale: a senha foi recusada antes de conferir a pessoa.
    certo = _trocar_senha(mundo, email=pessoa.email, atual=SENHA, codigo=codigo)
    assert certo.status == 200, certo.corpo


def test_troca_de_senha_bloqueia_depois_de_muitos_erros(mundo: ServidorLogin) -> None:
    pessoa = criar_pessoa(mundo.cadastro, mundo.relogio, _email(), "operacao")
    for _ in range(mundo.config.bloqueio_max_usuario):
        errou = _trocar_senha(mundo, email=pessoa.email, atual="senha-errada-999", codigo="1")
        assert errou.status == 401
    barrado = _trocar_senha(
        mundo, email=pessoa.email, atual=SENHA, codigo=codigo_celular(pessoa, mundo.relogio)
    )
    assert barrado.status == 429 and "Tentativas demais" in barrado.corpo
    assert int(barrado.cabecalhos["Retry-After"]) > 0
    assert mundo.cadastro.verificar_senha(pessoa.email, SENHA) is not None


def test_troca_de_senha_sem_csrf_e_recusada(mundo: ServidorLogin) -> None:
    pessoa = criar_pessoa(mundo.cadastro, mundo.relogio, _email(), "operacao")
    resposta = _trocar_senha(
        mundo,
        email=pessoa.email,
        atual=SENHA,
        codigo=codigo_celular(pessoa, mundo.relogio),
        csrf="0" * 64,
    )
    assert resposta.status == 403
    assert mundo.cadastro.verificar_senha(pessoa.email, SENHA) is not None


def test_pessoa_sem_o_primeiro_acesso_nao_troca_senha(mundo: ServidorLogin) -> None:
    pessoa = mundo.cadastro.criar_sem_senha(_email(), "Pessoa Fictícia", "operacao", SISTEMA)
    for atual in ("", "!", SENHA):
        resposta = _trocar_senha(mundo, email=pessoa.email, atual=atual, codigo="123456")
        assert resposta.status in (400, 401)
    assert mundo.cadastro.verificar_senha(pessoa.email, SENHA_NOVA) is None


# --- correções da revisão de segurança (2026-12-23) ---


def _outro_navegador(mundo: ServidorLogin, token: str) -> tuple[Resposta, str]:
    """Quem só tem o link: abre a página de acesso em outro navegador, com cookie próprio."""
    pagina = pedir(mundo.base + "/acesso?t=" + urllib.parse.quote(token))
    return pagina, pagina.cabecalhos.get("Set-Cookie", "").split(";", 1)[0]


def test_quem_so_tem_o_link_nao_pega_o_qr_code_depois_da_senha(mundo: ServidorLogin) -> None:
    """O ataque da revisão: esperar a pessoa provar a senha e então refazer o QR code."""
    dono = _dono(mundo)
    colega = criar_pessoa(mundo.cadastro, mundo.relogio, _email(), "operacao")
    gerado = _acao(mundo, dono, _sessao(mundo, dono), colega.id, "totp")
    endereco = _link_da_pagina(mundo, gerado.corpo)
    token = _token(endereco)

    # O atacante abre antes (para ter cookie e CSRF dele) e a pessoa prova a senha depois.
    antes, cookie_atacante = _outro_navegador(mundo, token)
    assert antes.status == 200 and cookie_atacante
    pagina, cookie_form = _abrir_link(endereco)
    qr = pedir(
        mundo.base + "/acesso",
        metodo="POST",
        dados={"csrf": _csrf(pagina.corpo), "t": token, "acao": "conferir", "senha": SENHA},
        cabecalhos={"Cookie": cookie_form},
    )
    segredo = re.search(r'class="chave">([A-Z2-7]+)<', qr.corpo)
    assert qr.status == 200 and segredo

    # Para o atacante o link agora é "inválido": nem dá para saber que a senha foi provada.
    espiada = pedir(mundo.base + "/acesso?t=" + token, cabecalhos={"Cookie": cookie_atacante})
    assert espiada.status == 404 and "chave" not in espiada.corpo
    for acao, extra in (("refazer", {}), ("codigo", {"codigo": "000000"})):
        tentativa = pedir(
            mundo.base + "/acesso",
            metodo="POST",
            dados={"csrf": _csrf(antes.corpo), "t": token, "acao": acao, **extra},
            cabecalhos={"Cookie": cookie_atacante},
        )
        assert tentativa.status == 404, acao
        assert "chave" not in tentativa.corpo and "<svg" not in tentativa.corpo
    assert mundo.cadastro.link_refazer_totp(token, "x" * 43) is None
    assert mundo.cadastro.link_refazer_totp(token, "") is None
    assert not mundo.cadastro.link_confirmar_totp(
        token, _codigo(segredo.group(1), mundo.relogio), "x" * 43
    )

    # A pessoa, no navegador dela, termina normalmente com o QR code que recebeu.
    volta = pedir(mundo.base + "/acesso?t=" + token, cabecalhos={"Cookie": cookie_form})
    assert volta.status == 200 and "chave" not in volta.corpo
    pronto = pedir(
        mundo.base + "/acesso",
        metodo="POST",
        dados={
            "csrf": _csrf(qr.corpo),
            "t": token,
            "acao": "codigo",
            "codigo": _codigo(segredo.group(1), mundo.relogio),
        },
        cabecalhos={"Cookie": cookie_form},
    )
    assert pronto.status == 200 and "Tudo pronto" in pronto.corpo


def test_primeiro_acesso_tambem_prende_o_qr_code_ao_navegador(
    cadastro: CadastroUsuarios, relogio: Relogio, admin: Conn
) -> None:
    pessoa = cadastro.criar_sem_senha(_email(), "Pessoa Fictícia", "operacao", SISTEMA)
    token, _ = cadastro.criar_link(pessoa.id, "primeiro_acesso", SISTEMA)
    with pytest.raises(UsuarioError):
        cadastro.link_criar_senha(token, SENHA, "curto")  # sem cookie de verdade, não passa
    preparo = cadastro.link_criar_senha(token, SENHA, PASSE)
    assert preparo is not None
    assert cadastro.abrir_link(token) is None
    assert cadastro.abrir_link(token, "outro-navegador-ficticio-0123456789abcdef") is None
    assert cadastro.abrir_link(token, PASSE) is not None
    guardado = admin.execute(
        "select passe_hash from mcp_auth.links where token_hash = %s", (hash_do_link(token),)
    ).fetchone()
    assert guardado == (hash_do_link(PASSE),)  # só o hash do segredo do navegador


def test_chutes_ao_mesmo_tempo_no_link_de_senha_nao_passam_de_tres(
    cadastro: CadastroUsuarios, relogio: Relogio, admin: Conn
) -> None:
    import threading  # noqa: PLC0415

    pessoa = criar_pessoa(cadastro, relogio, _email(), "operacao")
    token, _ = cadastro.criar_link(pessoa.id, "senha", SISTEMA)
    resultados: list[bool] = []

    def chutar(numero: int) -> None:
        resultados.append(cadastro.link_trocar_senha(token, SENHA_NOVA, f"{numero:06d}"))

    fios = [threading.Thread(target=chutar, args=(n,)) for n in range(8)]
    for fio in fios:
        fio.start()
    for fio in fios:
        fio.join(timeout=60)
    assert resultados == [False] * 8
    tentativas = admin.execute(
        "select tentativas from mcp_auth.links where token_hash = %s", (hash_do_link(token),)
    ).fetchone()
    assert tentativas == (MAX_ERROS_NO_LINK,)  # os outros 5 nem chegaram a conferir código
    assert not cadastro.link_trocar_senha(token, SENHA_NOVA, codigo_celular(pessoa, relogio))
    assert cadastro.verificar_senha(pessoa.email, SENHA) is not None


def test_desativar_pelo_terminal_tambem_mata_os_links(
    cadastro: CadastroUsuarios, relogio: Relogio
) -> None:
    pessoa = criar_pessoa(cadastro, relogio, _email(), "operacao")
    token, _ = cadastro.criar_link(pessoa.id, "senha", SISTEMA)
    assert cadastro.desativar(pessoa.email)
    cadastro.mudar_ativo(pessoa.id, SISTEMA, True, quem=0)
    assert cadastro.abrir_link(token) is None  # reativar não ressuscita o link antigo


def test_cadastro_nao_revela_e_mail_de_outro_sistema(cadastro: CadastroUsuarios) -> None:
    email = _email()
    cadastro.criar_sem_senha(email, "Pessoa Fictícia", "operacao", "outro-sistema")
    with pytest.raises(UsuarioError) as erro:
        cadastro.criar_sem_senha(email, "Pessoa Fictícia", "operacao", SISTEMA)
    assert "existe" not in str(erro.value).lower()
    assert all(u.email != email for u in cadastro.listar_do_sistema(SISTEMA))
