"""Cadastro de usuários: criar, desativar, listar, senha segura e permissões do schema mcp_auth.

Só dados fictícios (e-mails @exemplo.test) e só o banco de teste.
"""

from __future__ import annotations

import io
import os
import subprocess
import sys
import threading
from collections.abc import Callable, Iterator
from dataclasses import replace
from pathlib import Path

import psycopg
import pytest
from argon2 import Type

from apoio_totp import CHAVE_TESTE, codigo_do_app
from conftest import BANCO_TESTE, HASHER_DE_VERDADE
from mcp_atendimento import banco, usuarios
from mcp_atendimento.banco import _conectar_admin, criar_bancos
from mcp_atendimento.config import Config, ambiente
from mcp_atendimento.usuarios import CadastroUsuarios, UsuarioError

SENHA = "senha-ficticia-123"
RAIZ = Path(__file__).resolve().parents[1]

Conn = psycopg.Connection[tuple[object, ...]]
LIMPAR_AUTH = (
    "mcp_auth.oauth_tokens, mcp_auth.oauth_codigos, mcp_auth.oauth_pedidos, "
    "mcp_auth.oauth_clientes, mcp_auth.codigos_recuperacao, mcp_auth.links, "
    "mcp_auth.usuarios"
)


@pytest.fixture
def admin_auto(banco_teste: str) -> Iterator[Conn]:
    """Administrador só do banco de teste; limpa a tabela de usuários antes e depois."""
    with _conectar_admin(ambiente(), banco_teste) as conn:
        conn.autocommit = True
        conn.execute(f"truncate {LIMPAR_AUTH} restart identity")
        yield conn
        conn.execute(f"truncate {LIMPAR_AUTH} restart identity")


@pytest.fixture
def cadastro(config: Config, admin_auto: Conn) -> CadastroUsuarios:
    return CadastroUsuarios(replace(config, chave_totp=CHAVE_TESTE))


def _criar(cadastro: CadastroUsuarios, email: str = "maria@exemplo.test", **extra: str) -> None:
    dados = {
        "nome": "Maria Fictícia",
        "papel": "dono",
        "sistema": "empresa-ficticia",
        "senha": SENHA,
        **extra,
    }
    cadastro.criar(email=email, **dados)


def test_cria_usuario_com_senha_em_argon2id(cadastro: CadastroUsuarios, admin_auto: Conn) -> None:
    usuario = cadastro.criar(
        "  Maria@Exemplo.TEST ", "Maria Fictícia", "dono", "empresa-ficticia", SENHA
    )
    assert usuario.email == "maria@exemplo.test"
    assert usuario.papel == "dono"
    assert usuario.ativo is True
    linha = admin_auto.execute("select senha_hash from mcp_auth.usuarios").fetchone()
    assert linha is not None
    senha_hash = str(linha[0])
    assert senha_hash.startswith("$argon2id$")
    assert SENHA not in senha_hash


def test_mesma_senha_gera_hashes_diferentes(cadastro: CadastroUsuarios, admin_auto: Conn) -> None:
    _criar(cadastro, "a@exemplo.test")
    _criar(cadastro, "b@exemplo.test")
    hashes = admin_auto.execute("select senha_hash from mcp_auth.usuarios").fetchall()
    assert len({h[0] for h in hashes}) == 2


def test_email_repetido_e_recusado_mesmo_com_maiuscula(cadastro: CadastroUsuarios) -> None:
    _criar(cadastro)
    with pytest.raises(UsuarioError, match="Já existe"):
        _criar(cadastro, "MARIA@exemplo.test")


@pytest.mark.parametrize(
    ("campo", "valor", "trecho"),
    [
        ("email", "sem-arroba", "E-mail"),
        ("email", "a b@exemplo.test", "E-mail"),
        ("email", "a@semponto", "E-mail"),
        ("nome", "   ", "Nome"),
        ("nome", "Maria\nFictícia", "Nome"),
        ("nome", "x" * 121, "Nome"),
        ("papel", "admin", "Papel"),
        ("papel", "", "Papel"),
        ("sistema", "Sistema Com Espaço", "Sistema"),
        ("sistema", "", "Sistema"),
        ("senha", "curta", "pelo menos 12"),
        ("senha", "x" * 129, "no máximo"),
        ("senha", "maria@exemplo.test", "igual ao e-mail"),
    ],
)
def test_dados_invalidos_sao_recusados(
    cadastro: CadastroUsuarios, admin_auto: Conn, campo: str, valor: str, trecho: str
) -> None:
    dados = {"email": "maria@exemplo.test", **{"nome": "Maria", "papel": "dono"}}
    dados.update({"sistema": "empresa-ficticia", "senha": SENHA})
    dados[campo] = valor
    with pytest.raises(UsuarioError, match=trecho):
        cadastro.criar(**dados)
    assert admin_auto.execute("select count(*) from mcp_auth.usuarios").fetchone() == (0,)


def test_erro_de_senha_nao_mostra_a_senha(cadastro: CadastroUsuarios) -> None:
    with pytest.raises(UsuarioError) as achado:
        cadastro.criar("maria@exemplo.test", "Maria", "dono", "sistema-x", "curta")
    assert "curta" not in str(achado.value)


def test_listar_mostra_todos_sem_hash(cadastro: CadastroUsuarios) -> None:
    _criar(cadastro, "a@exemplo.test", papel="dono")
    _criar(cadastro, "b@exemplo.test", papel="leitor")
    pessoas = cadastro.listar()
    assert [(p.email, p.papel) for p in pessoas] == [
        ("a@exemplo.test", "dono"),
        ("b@exemplo.test", "leitor"),
    ]
    assert not hasattr(pessoas[0], "senha_hash")


def test_desativar_mantem_o_registro_e_bloqueia_o_login(cadastro: CadastroUsuarios) -> None:
    _criar(cadastro)
    assert cadastro.verificar_senha("maria@exemplo.test", SENHA) is not None
    assert cadastro.desativar("Maria@exemplo.test") is True
    assert [p.ativo for p in cadastro.listar()] == [False]
    assert cadastro.verificar_senha("maria@exemplo.test", SENHA) is None


def test_desativar_email_inexistente_devolve_falso(cadastro: CadastroUsuarios) -> None:
    assert cadastro.desativar("ninguem@exemplo.test") is False


def test_verificar_senha(cadastro: CadastroUsuarios) -> None:
    _criar(cadastro, papel="leitor")
    certo = cadastro.verificar_senha("MARIA@exemplo.test", SENHA)
    assert certo is not None
    assert certo.papel == "leitor"
    assert cadastro.verificar_senha("maria@exemplo.test", SENHA + "x") is None
    assert cadastro.verificar_senha("outra@exemplo.test", SENHA) is None
    assert cadastro.verificar_senha("isto-nao-e-email", SENHA) is None
    assert cadastro.verificar_senha("maria@exemplo.test", "x" * 5000) is None


def test_a_senha_de_verdade_usa_argon2id_forte(
    config: Config, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(usuarios, "PasswordHasher", HASHER_DE_VERDADE)
    hasher = CadastroUsuarios(config)._hasher
    assert hasher.type is Type.ID
    # Mínimo recomendado pela OWASP para argon2id: 19 MiB e 2 passadas.
    assert hasher.memory_cost >= 19 * 1024 and hasher.time_cost >= 2


def test_hash_antigo_e_refeito_no_login(cadastro: CadastroUsuarios, admin_auto: Conn) -> None:
    from argon2 import PasswordHasher

    _criar(cadastro)
    fraco = PasswordHasher(time_cost=1, memory_cost=8, parallelism=1).hash(SENHA)
    admin_auto.execute("update mcp_auth.usuarios set senha_hash = %s", (fraco,))
    assert cadastro.verificar_senha("maria@exemplo.test", SENHA) is not None
    linha = admin_auto.execute("select senha_hash from mcp_auth.usuarios").fetchone()
    assert linha is not None
    assert linha[0] != fraco
    assert cadastro.verificar_senha("maria@exemplo.test", SENHA) is not None


def test_hash_estragado_nao_derruba_o_login(cadastro: CadastroUsuarios, admin_auto: Conn) -> None:
    _criar(cadastro)
    admin_auto.execute("update mcp_auth.usuarios set senha_hash = 'lixo'")
    assert cadastro.verificar_senha("maria@exemplo.test", SENHA) is None


def test_banco_barra_o_que_o_codigo_deixasse_passar(admin_auto: Conn) -> None:
    ruins = [
        ("a@exemplo.test", "admin"),
        ("A@exemplo.test", "dono"),
        ("sem-arroba", "dono"),
    ]
    for email, papel in ruins:
        with pytest.raises(psycopg.errors.CheckViolation):
            admin_auto.execute(
                "insert into mcp_auth.usuarios (email, nome, papel, sistema, senha_hash) "
                "values (%s, 'n', %s, 's', 'h')",
                (email, papel),
            )


def _conectar(config: Config, usuario: str, senha: str) -> Conn:
    return psycopg.connect(
        host="localhost",
        port=config.pg_port,
        dbname=config.pg_database,
        user=usuario,
        password=senha,
        connect_timeout=5,
    )


def test_config_e_registro_nao_enxergam_o_cadastro(config: Config, admin_auto: Conn) -> None:
    for usuario, senha in (
        (config.config_usuario, config.config_senha),
        (config.registro_usuario, config.registro_senha),
    ):
        with (
            _conectar(config, usuario, senha) as conn,
            pytest.raises(psycopg.errors.InsufficientPrivilege),
        ):
            conn.execute("select * from mcp_auth.usuarios")


def test_role_auth_so_mexe_no_cadastro(config: Config, admin_auto: Conn) -> None:
    proibidos = [
        "delete from mcp_auth.usuarios",
        "truncate mcp_auth.usuarios",
        "select * from mcp_config.ligacao",
        "select * from mcp_log.consultas",
        "insert into mcp_config.regras (sistema, titulo, texto) values ('a', 'b', 'c')",
        "create table mcp_auth.extra (x int)",
        "drop table mcp_auth.usuarios",
    ]
    with _conectar(config, config.auth_usuario, config.auth_senha) as conn:
        conn.autocommit = True
        for comando in proibidos:
            with pytest.raises(
                (psycopg.errors.InsufficientPrivilege, psycopg.errors.UndefinedTable)
            ):
                conn.execute(comando)  # type: ignore[call-overload]


def test_migracao_pode_rodar_de_novo_sem_perder_usuarios(
    cadastro: CadastroUsuarios, admin_auto: Conn
) -> None:
    _criar(cadastro)
    arquivo = banco.PASTA_SQL / "03_mcp_auth.sql"
    for _ in range(2):
        admin_auto.execute(arquivo.read_text(encoding="utf-8"))  # type: ignore[call-overload]
    assert [p.email for p in cadastro.listar()] == ["maria@exemplo.test"]


def test_refazer_o_banco_mantem_os_usuarios(
    cadastro: CadastroUsuarios, banco_teste: str, admin_auto: Conn
) -> None:
    _criar(cadastro)
    criar_bancos(ambiente(), (banco_teste,), avisar=lambda _: None)
    assert [p.email for p in cadastro.listar()] == ["maria@exemplo.test"]
    assert cadastro.verificar_senha("maria@exemplo.test", SENHA) is not None


# --- comando de linha: python -m mcp_atendimento usuario ... ---


def _senhas(*valores: str) -> Callable[[str], str]:
    fila = list(valores)
    return lambda _pergunta: fila.pop(0)


def _comando(argv: list[str], senhas: Callable[[str], str] | None = None) -> tuple[int, str, str]:
    saida, erro = io.StringIO(), io.StringIO()
    codigo = usuarios.main(
        argv,
        ler_senha=senhas or _senhas(),
        ler_codigo=lambda _pergunta: codigo_do_app(saida.getvalue()),  # o "app do celular"
        saida=saida,
        erro=erro,
        env={**ambiente(), "MCP_DB_NOME": BANCO_TESTE, "MCP_CHAVE_TOTP": CHAVE_TESTE},
    )
    return codigo, saida.getvalue(), erro.getvalue()


def test_comando_criar_listar_desativar(admin_auto: Conn) -> None:
    codigo, saida, erro = _comando(
        ["criar", "--email", "ana@exemplo.test", "--nome", "Ana Fictícia", "--papel", "leitor"],
        _senhas(SENHA, SENHA),
    )
    assert (codigo, erro) == (0, "")
    assert "ana@exemplo.test" in saida
    assert SENHA not in saida

    codigo, saida, erro = _comando(["listar"])
    assert codigo == 0
    assert "ana@exemplo.test" in saida
    assert "leitor" in saida
    assert "empresa-ficticia" in saida
    assert saida.splitlines()[1].split()[-1] == "sim"  # 2fa ligado
    assert "argon2" not in saida
    assert SENHA not in saida

    codigo, _, _ = _comando(["desativar", "--email", "ana@exemplo.test"])
    assert codigo == 0
    _, saida, _ = _comando(["listar"])
    assert "não" in saida.splitlines()[1]


def test_comando_criar_com_senhas_diferentes_nao_cria(admin_auto: Conn) -> None:
    codigo, _, erro = _comando(
        ["criar", "--email", "ana@exemplo.test", "--nome", "Ana", "--papel", "dono"],
        _senhas(SENHA, SENHA + "x"),
    )
    assert codigo == 1
    assert "diferentes" in erro
    assert SENHA not in erro
    assert admin_auto.execute("select count(*) from mcp_auth.usuarios").fetchone() == (0,)


def test_comando_mostra_erro_amigavel_sem_senha(admin_auto: Conn) -> None:
    codigo, _, erro = _comando(
        ["criar", "--email", "ana@exemplo.test", "--nome", "Ana", "--papel", "dono"],
        _senhas("curta", "curta"),
    )
    assert codigo == 1
    assert "pelo menos 12" in erro
    assert "curta" not in erro
    assert "Traceback" not in erro


def test_comando_desativar_inexistente_e_listar_vazio(admin_auto: Conn) -> None:
    codigo, _, erro = _comando(["desativar", "--email", "ninguem@exemplo.test"])
    assert codigo == 1
    assert "Não existe" in erro
    codigo, saida, _ = _comando(["listar"])
    assert codigo == 0
    assert "Nenhum usuário" in saida


def test_comando_recusa_papel_fora_da_lista(admin_auto: Conn) -> None:
    with pytest.raises(SystemExit) as saida:
        _comando(["criar", "--email", "a@exemplo.test", "--nome", "A", "--papel", "admin"])
    assert saida.value.code == 2


def test_comando_sem_senha_do_cadastro_explica_o_que_falta() -> None:
    env = {k: v for k, v in ambiente().items() if k != "MCP_AUTH_SENHA"}
    erro = io.StringIO()
    codigo = usuarios.main(["listar"], saida=io.StringIO(), erro=erro, env=env)
    assert codigo == 1
    assert "MCP_AUTH_SENHA" in erro.getvalue()


def test_comando_real_python_m_mcp_atendimento(admin_auto: Conn) -> None:
    """Roda o comando de verdade (outro processo): senha sem eco, 2FA confirmado com o código."""
    env = {
        **os.environ,
        "MCP_DB_NOME": BANCO_TESTE,
        "MCP_CHAVE_TOTP": CHAVE_TESTE,
        "PYTHONUNBUFFERED": "1",
    }
    base = [sys.executable, "-m", "mcp_atendimento", "usuario"]
    criar = subprocess.Popen(  # noqa: S603 - comando fixo, só dados do próprio teste
        [
            *base,
            "criar",
            "--email",
            "rui@exemplo.test",
            "--nome",
            "Rui Fictício",
            "--papel",
            "dono",
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
        cwd=RAIZ,
    )
    assert criar.stdin is not None
    assert criar.stdout is not None
    assert criar.stderr is not None
    parar = threading.Timer(60, criar.kill)
    parar.start()
    try:
        criar.stdin.write(f"{SENHA}\n{SENHA}\n")
        criar.stdin.flush()
        impresso = ""
        while "Chave para digitar" not in impresso:
            linha = criar.stdout.readline()
            assert linha, f"o comando terminou sem mostrar a chave: {criar.stderr.read()}"
            impresso += linha
        criar.stdin.write(codigo_do_app(impresso) + "\n")
        criar.stdin.close()
        resto = criar.stdout.read()
        problemas = criar.stderr.read()
        assert criar.wait(timeout=60) == 0, problemas
    finally:
        parar.cancel()
        criar.kill()
    assert SENHA not in impresso + resto + problemas
    assert "2FA ligado" in resto
    listar = subprocess.run(  # noqa: S603
        [*base, "listar"],
        capture_output=True,
        text=True,
        env=env,
        cwd=RAIZ,
        timeout=60,
        check=False,
    )
    assert listar.returncode == 0, listar.stderr
    assert "rui@exemplo.test" in listar.stdout
