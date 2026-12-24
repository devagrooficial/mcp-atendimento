"""2FA no banco: segredo cifrado, códigos de recuperação com hash, relógio fixo e comando.

Só dados fictícios (@exemplo.test) e só o banco de teste. O relógio é controlado pelo teste.
"""

from __future__ import annotations

import io
import logging
import threading
from collections.abc import Callable, Iterator
from dataclasses import replace

import psycopg
import pytest
from cryptography.fernet import Fernet

from apoio_totp import CHAVE_TESTE, codigo_do_app, codigos_de_recuperacao, segredo_impresso
from conftest import BANCO_TESTE
from mcp_atendimento import banco, usuarios
from mcp_atendimento.banco import _conectar_admin
from mcp_atendimento.config import Config, ambiente
from mcp_atendimento.totp import CifraSegredo, TotpError, codigo_do_passo, passo_de
from mcp_atendimento.usuarios import CadastroUsuarios, PreparoTotp

SENHA = "senha-ficticia-123"
EMAIL = "maria@exemplo.test"
INICIO = 1_800_000_000.0  # um instante fixo qualquer

Conn = psycopg.Connection[tuple[object, ...]]
LIMPAR_AUTH = (
    "mcp_auth.oauth_tokens, mcp_auth.oauth_codigos, mcp_auth.oauth_pedidos, "
    "mcp_auth.oauth_clientes, mcp_auth.codigos_recuperacao, mcp_auth.links, "
    "mcp_auth.usuarios"
)


class Relogio:
    def __init__(self, agora: float = INICIO) -> None:
        self.agora = agora

    def __call__(self) -> float:
        return self.agora


@pytest.fixture
def admin_auto(banco_teste: str) -> Iterator[Conn]:
    with _conectar_admin(ambiente(), banco_teste) as conn:
        conn.autocommit = True
        conn.execute(f"truncate {LIMPAR_AUTH} restart identity")
        yield conn
        conn.execute(f"truncate {LIMPAR_AUTH} restart identity")


@pytest.fixture
def relogio() -> Relogio:
    return Relogio()


@pytest.fixture
def cadastro(config: Config, admin_auto: Conn, relogio: Relogio) -> CadastroUsuarios:
    return CadastroUsuarios(replace(config, chave_totp=CHAVE_TESTE), relogio)


def _usuario_id(cadastro: CadastroUsuarios, email: str = EMAIL) -> int:
    return next(p.id for p in cadastro.listar() if p.email == email)


def _preparado(cadastro: CadastroUsuarios, email: str = EMAIL) -> tuple[int, PreparoTotp]:
    cadastro.criar(email, "Maria Fictícia", "dono", "empresa-ficticia", SENHA)
    return _usuario_id(cadastro, email), cadastro.preparar_totp(email)


def _ligado(
    cadastro: CadastroUsuarios, relogio: Relogio, email: str = EMAIL
) -> tuple[int, PreparoTotp]:
    """Cria a pessoa com 2FA ligado e devolve o relógio um passo à frente do código usado."""
    usuario_id, preparo = _preparado(cadastro, email)
    assert cadastro.confirmar_totp(email, _codigo(preparo, relogio.agora))
    relogio.agora += 30
    return usuario_id, preparo


def _codigo(preparo: PreparoTotp, agora: float) -> str:
    return codigo_do_passo(preparo.segredo, passo_de(agora))


# --- guardar o segredo ---


def test_segredo_vai_cifrado_para_o_banco(cadastro: CadastroUsuarios, admin_auto: Conn) -> None:
    _, preparo = _preparado(cadastro)
    linha = admin_auto.execute("select totp_segredo_cifrado, totp_ativo from mcp_auth.usuarios")
    guardado, ativo = linha.fetchone() or (None, None)
    assert isinstance(guardado, str)
    assert guardado.startswith("gAAAA")  # token Fernet
    assert preparo.segredo not in guardado
    assert ativo is False
    assert CifraSegredo(CHAVE_TESTE).decifrar(guardado) == preparo.segredo
    assert preparo.endereco_otpauth.startswith("otpauth://totp/")
    assert f"secret={preparo.segredo}" in preparo.endereco_otpauth


def test_segredo_nao_aparece_em_lugar_nenhum_do_banco(
    cadastro: CadastroUsuarios, admin_auto: Conn
) -> None:
    _, preparo = _preparado(cadastro)
    texto = "".join(
        str(valor)
        for tabela in ("usuarios", "codigos_recuperacao")
        for linha in admin_auto.execute(f"select * from mcp_auth.{tabela}").fetchall()  # type: ignore[call-overload]  # noqa: S608
        for valor in linha
    )
    assert preparo.segredo not in texto
    assert preparo.endereco_otpauth not in texto
    for codigo in preparo.codigos_recuperacao:
        assert codigo not in texto
        assert codigo.replace("-", "") not in texto


def test_oito_codigos_de_recuperacao_so_com_hash(
    cadastro: CadastroUsuarios, admin_auto: Conn
) -> None:
    usuario_id, preparo = _preparado(cadastro)
    assert len(preparo.codigos_recuperacao) == 8
    assert len(set(preparo.codigos_recuperacao)) == 8
    hashes = [
        str(h[0])
        for h in admin_auto.execute(
            "select codigo_hash from mcp_auth.codigos_recuperacao where usuario_id = %s",
            (usuario_id,),
        ).fetchall()
    ]
    assert len(hashes) == 8
    assert all(h.startswith("$argon2id$") for h in hashes)
    assert len(set(hashes)) == 8
    assert cadastro.codigos_recuperacao_restantes(usuario_id) == 8


def test_repr_e_logs_nao_vazam_nada(
    cadastro: CadastroUsuarios, relogio: Relogio, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    usuario_id, preparo = _preparado(cadastro)
    cadastro.confirmar_totp(EMAIL, _codigo(preparo, relogio.agora))
    cadastro.verificar_recuperacao(usuario_id, preparo.codigos_recuperacao[0])
    segredos = [preparo.segredo, preparo.endereco_otpauth, *preparo.codigos_recuperacao]
    for texto in (repr(preparo), str(preparo), caplog.text):
        assert not any(s in texto for s in segredos)
    assert CHAVE_TESTE not in repr(replace(cadastro._config, chave_totp=CHAVE_TESTE))


# --- ligar o 2FA ---


def test_ate_confirmar_o_2fa_nao_vale_para_entrar(
    cadastro: CadastroUsuarios, relogio: Relogio
) -> None:
    usuario_id, preparo = _preparado(cadastro)
    assert cadastro.listar()[0].totp_ativo is False
    assert cadastro.verificar_totp(usuario_id, _codigo(preparo, relogio.agora)) is False
    assert cadastro.verificar_recuperacao(usuario_id, preparo.codigos_recuperacao[0]) is False
    assert cadastro.verificar_segundo_fator(usuario_id, preparo.codigos_recuperacao[0]) is False


def test_confirmar_com_codigo_errado_nao_liga(cadastro: CadastroUsuarios, relogio: Relogio) -> None:
    _, preparo = _preparado(cadastro)
    certo = _codigo(preparo, relogio.agora)
    errado = f"{(int(certo) + 1) % 1_000_000:06d}"
    assert cadastro.confirmar_totp(EMAIL, errado) is False
    assert cadastro.confirmar_totp(EMAIL, "abc") is False
    assert cadastro.confirmar_totp("ninguem@exemplo.test", certo) is False
    assert cadastro.confirmar_totp("isto-nao-e-email", certo) is False
    assert cadastro.listar()[0].totp_ativo is False


def test_confirmar_liga_e_o_mesmo_codigo_nao_serve_para_entrar(
    cadastro: CadastroUsuarios, relogio: Relogio
) -> None:
    usuario_id, preparo = _preparado(cadastro)
    codigo = _codigo(preparo, relogio.agora)
    assert cadastro.confirmar_totp(EMAIL, codigo) is True
    assert cadastro.listar()[0].totp_ativo is True
    assert cadastro.verificar_totp(usuario_id, codigo) is False  # já foi usado ao confirmar
    assert cadastro.confirmar_totp(EMAIL, codigo) is False  # e não confirma duas vezes


# --- código do celular, relógio fixo ---


def test_codigo_certo_entra(cadastro: CadastroUsuarios, relogio: Relogio) -> None:
    usuario_id, preparo = _ligado(cadastro, relogio)
    assert cadastro.verificar_totp(usuario_id, _codigo(preparo, relogio.agora)) is True


def test_codigo_errado_nao_entra(cadastro: CadastroUsuarios, relogio: Relogio) -> None:
    usuario_id, preparo = _ligado(cadastro, relogio)
    certo = _codigo(preparo, relogio.agora)
    for errado in (f"{(int(certo) + 1) % 1_000_000:06d}", "000000", "12345", "abcdef", "", " "):
        assert cadastro.verificar_totp(usuario_id, errado) is False
    assert cadastro.verificar_totp(usuario_id, certo) is True  # os erros não gastaram o certo


def test_codigo_vencido_nao_entra(cadastro: CadastroUsuarios, relogio: Relogio) -> None:
    usuario_id, preparo = _ligado(cadastro, relogio)
    velho = _codigo(preparo, relogio.agora)
    relogio.agora += 120  # 2 minutos depois
    assert cadastro.verificar_totp(usuario_id, velho) is False
    assert cadastro.verificar_totp(usuario_id, _codigo(preparo, relogio.agora)) is True


def test_codigo_reutilizado_nao_entra(cadastro: CadastroUsuarios, relogio: Relogio) -> None:
    usuario_id, preparo = _ligado(cadastro, relogio)
    codigo = _codigo(preparo, relogio.agora)
    assert cadastro.verificar_totp(usuario_id, codigo) is True
    assert cadastro.verificar_totp(usuario_id, codigo) is False
    relogio.agora += 30  # ainda dentro da janela de ±1, mas já foi gasto
    assert cadastro.verificar_totp(usuario_id, codigo) is False
    # Um código mais velho que o último aceito também não volta.
    anterior = codigo_do_passo(preparo.segredo, passo_de(relogio.agora) - 1)
    assert cadastro.verificar_totp(usuario_id, anterior) is False
    # O do passo seguinte é um código novo e vale.
    assert cadastro.verificar_totp(usuario_id, _codigo(preparo, relogio.agora)) is True


def test_janela_de_mais_ou_menos_um_passo(cadastro: CadastroUsuarios, relogio: Relogio) -> None:
    usuario_id, preparo = _ligado(cadastro, relogio)
    seguinte = codigo_do_passo(preparo.segredo, passo_de(relogio.agora) + 1)  # relógio atrasado
    assert cadastro.verificar_totp(usuario_id, seguinte) is True
    muito_a_frente = codigo_do_passo(preparo.segredo, passo_de(relogio.agora) + 3)
    assert cadastro.verificar_totp(usuario_id, muito_a_frente) is False


def test_dois_pedidos_ao_mesmo_tempo_com_o_mesmo_codigo_so_um_entra(
    cadastro: CadastroUsuarios, relogio: Relogio
) -> None:
    usuario_id, preparo = _ligado(cadastro, relogio)
    codigo = _codigo(preparo, relogio.agora)
    portao = threading.Barrier(4)
    resultados: list[bool] = []

    def tentar() -> None:
        portao.wait()
        resultados.append(cadastro.verificar_totp(usuario_id, codigo))

    fios = [threading.Thread(target=tentar) for _ in range(4)]
    for fio in fios:
        fio.start()
    for fio in fios:
        fio.join(timeout=60)
    assert sorted(resultados) == [False, False, False, True]


def test_codigo_de_outra_pessoa_nao_serve(cadastro: CadastroUsuarios, relogio: Relogio) -> None:
    id_maria, _ = _ligado(cadastro, relogio)
    _, preparo_ana = _ligado(cadastro, relogio, "ana@exemplo.test")
    assert cadastro.verificar_totp(id_maria, _codigo(preparo_ana, relogio.agora)) is False


def test_pessoa_desativada_nao_entra_nem_com_codigo_certo(
    cadastro: CadastroUsuarios, relogio: Relogio
) -> None:
    usuario_id, preparo = _ligado(cadastro, relogio)
    cadastro.desativar(EMAIL)
    assert cadastro.verificar_totp(usuario_id, _codigo(preparo, relogio.agora)) is False
    assert cadastro.verificar_recuperacao(usuario_id, preparo.codigos_recuperacao[0]) is False
    assert cadastro.verificar_segundo_fator(usuario_id, preparo.codigos_recuperacao[0]) is False


def test_usuario_que_nao_existe_nao_entra(cadastro: CadastroUsuarios) -> None:
    assert cadastro.verificar_totp(999_999, "123456") is False
    assert cadastro.verificar_recuperacao(999_999, "ABCDE-FGHJK") is False


# --- códigos de recuperação ---


def test_codigo_de_recuperacao_vale_uma_vez(cadastro: CadastroUsuarios, relogio: Relogio) -> None:
    usuario_id, preparo = _ligado(cadastro, relogio)
    primeiro, segundo = preparo.codigos_recuperacao[:2]
    assert cadastro.verificar_recuperacao(usuario_id, primeiro) is True
    assert cadastro.verificar_recuperacao(usuario_id, primeiro) is False
    assert cadastro.codigos_recuperacao_restantes(usuario_id) == 7
    assert cadastro.verificar_recuperacao(usuario_id, segundo) is True
    assert cadastro.codigos_recuperacao_restantes(usuario_id) == 6


def test_codigo_de_recuperacao_aceita_minuscula_e_sem_hifen(
    cadastro: CadastroUsuarios, relogio: Relogio
) -> None:
    usuario_id, preparo = _ligado(cadastro, relogio)
    digitado = preparo.codigos_recuperacao[0].lower().replace("-", " ")
    assert cadastro.verificar_recuperacao(usuario_id, digitado) is True


def test_codigo_de_recuperacao_errado_nao_gasta_nenhum(
    cadastro: CadastroUsuarios, relogio: Relogio
) -> None:
    usuario_id, preparo = _ligado(cadastro, relogio)
    for errado in ("ZZZZZ-ZZZZZ", "AAAAA-AAAAA", "curto", "", "081804", "\x00\x00"):
        assert cadastro.verificar_recuperacao(usuario_id, errado) is False
    assert cadastro.codigos_recuperacao_restantes(usuario_id) == 8


def test_codigo_de_recuperacao_de_outra_pessoa_nao_serve(
    cadastro: CadastroUsuarios, relogio: Relogio
) -> None:
    id_maria, _ = _ligado(cadastro, relogio)
    _, preparo_ana = _ligado(cadastro, relogio, "ana@exemplo.test")
    assert cadastro.verificar_recuperacao(id_maria, preparo_ana.codigos_recuperacao[0]) is False


def test_dois_pedidos_ao_mesmo_tempo_com_o_mesmo_codigo_de_recuperacao_so_um_entra(
    cadastro: CadastroUsuarios, relogio: Relogio
) -> None:
    usuario_id, preparo = _ligado(cadastro, relogio)
    codigo = preparo.codigos_recuperacao[0]
    portao = threading.Barrier(3)
    resultados: list[bool] = []

    def tentar() -> None:
        portao.wait()
        resultados.append(cadastro.verificar_recuperacao(usuario_id, codigo))

    fios = [threading.Thread(target=tentar) for _ in range(3)]
    for fio in fios:
        fio.start()
    for fio in fios:
        fio.join(timeout=60)
    assert sorted(resultados) == [False, False, True]


def test_segundo_fator_aceita_celular_ou_recuperacao(
    cadastro: CadastroUsuarios, relogio: Relogio
) -> None:
    usuario_id, preparo = _ligado(cadastro, relogio)
    assert cadastro.verificar_segundo_fator(usuario_id, _codigo(preparo, relogio.agora)) is True
    assert cadastro.verificar_segundo_fator(usuario_id, preparo.codigos_recuperacao[0]) is True
    assert cadastro.verificar_segundo_fator(usuario_id, preparo.codigos_recuperacao[0]) is False
    for estranho in ("", "٠٨١٨٠٤", "123456789", "' or 1=1 --", "x" * 10_000):
        assert cadastro.verificar_segundo_fator(usuario_id, estranho) is False


def test_refazer_o_2fa_invalida_segredo_e_codigos_antigos(
    cadastro: CadastroUsuarios, relogio: Relogio
) -> None:
    usuario_id, antigo = _ligado(cadastro, relogio)
    novo = cadastro.preparar_totp(EMAIL)
    assert novo.segredo != antigo.segredo
    assert not set(novo.codigos_recuperacao) & set(antigo.codigos_recuperacao)
    assert cadastro.listar()[0].totp_ativo is False  # pendente até confirmar de novo
    assert cadastro.verificar_recuperacao(usuario_id, antigo.codigos_recuperacao[0]) is False
    assert cadastro.confirmar_totp(EMAIL, _codigo(antigo, relogio.agora)) is False
    relogio.agora += 30
    assert cadastro.confirmar_totp(EMAIL, _codigo(novo, relogio.agora)) is True
    relogio.agora += 30
    assert cadastro.verificar_totp(usuario_id, _codigo(antigo, relogio.agora)) is False
    assert cadastro.verificar_recuperacao(usuario_id, novo.codigos_recuperacao[0]) is True
    assert cadastro.codigos_recuperacao_restantes(usuario_id) == 7


def test_preparar_para_quem_nao_existe(cadastro: CadastroUsuarios) -> None:
    with pytest.raises(usuarios.UsuarioError, match="Não existe"):
        cadastro.preparar_totp("ninguem@exemplo.test")


# --- sem cifra, nada é guardado ---


@pytest.mark.parametrize("chave", ["", "chave-torta"])
def test_sem_cifra_possivel_nao_guarda_nada(
    config: Config, admin_auto: Conn, relogio: Relogio, chave: str
) -> None:
    com_chave = CadastroUsuarios(replace(config, chave_totp=CHAVE_TESTE), relogio)
    com_chave.criar(EMAIL, "Maria", "dono", "empresa-ficticia", SENHA)
    sem_cifra = CadastroUsuarios(replace(config, chave_totp=chave), relogio)
    with pytest.raises(TotpError, match="MCP_CHAVE_TOTP"):
        sem_cifra.preparar_totp(EMAIL)
    linha = admin_auto.execute(
        "select totp_segredo_cifrado, totp_ativo from mcp_auth.usuarios"
    ).fetchone()
    assert linha == (None, False)
    assert admin_auto.execute("select count(*) from mcp_auth.codigos_recuperacao").fetchone() == (
        0,
    )


def test_chave_trocada_da_erro_claro_e_nao_aceita_nem_recusa_em_silencio(
    config: Config, cadastro: CadastroUsuarios, relogio: Relogio
) -> None:
    usuario_id, preparo = _ligado(cadastro, relogio)
    outra = CadastroUsuarios(replace(config, chave_totp=Fernet.generate_key().decode()), relogio)
    with pytest.raises(TotpError, match="não é a mesma"):
        outra.verificar_totp(usuario_id, _codigo(preparo, relogio.agora))


def test_banco_barra_2fa_ligado_sem_segredo(cadastro: CadastroUsuarios, admin_auto: Conn) -> None:
    cadastro.criar(EMAIL, "Maria", "dono", "empresa-ficticia", SENHA)
    with pytest.raises(psycopg.errors.CheckViolation):
        admin_auto.execute("update mcp_auth.usuarios set totp_ativo = true")


# --- permissões e migração ---


def _entrar(config: Config, usuario: str, senha: str) -> Conn:
    return psycopg.connect(
        host="localhost",
        port=config.pg_port,
        dbname=config.pg_database,
        user=usuario,
        password=senha,
        connect_timeout=5,
    )


def test_config_e_registro_nao_enxergam_codigos(config: Config, admin_auto: Conn) -> None:
    for usuario, senha in (
        (config.config_usuario, config.config_senha),
        (config.registro_usuario, config.registro_senha),
    ):
        with _entrar(config, usuario, senha) as conn:
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                conn.execute("select * from mcp_auth.codigos_recuperacao")
            conn.rollback()
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                conn.execute("select totp_segredo_cifrado from mcp_auth.usuarios")


def test_role_auth_nao_apaga_codigos(config: Config, admin_auto: Conn) -> None:
    with _entrar(config, config.auth_usuario, config.auth_senha) as conn:
        conn.autocommit = True
        for comando in (
            "delete from mcp_auth.codigos_recuperacao",
            "truncate mcp_auth.codigos_recuperacao",
            "drop table mcp_auth.codigos_recuperacao",
        ):
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                conn.execute(comando)  # type: ignore[call-overload]


def test_migracao_atualiza_banco_antigo_sem_perder_pessoas(
    cadastro: CadastroUsuarios, admin_auto: Conn
) -> None:
    """Banco da noite anterior (sem as colunas do 2FA) passa a ter tudo e mantém as pessoas."""
    cadastro.criar(EMAIL, "Maria", "dono", "empresa-ficticia", SENHA)
    admin_auto.execute("drop table mcp_auth.codigos_recuperacao")
    admin_auto.execute(
        "alter table mcp_auth.usuarios drop constraint usuarios_totp_ativo_tem_segredo, "
        "drop column totp_segredo_cifrado, drop column totp_ativo, drop column totp_ultimo_passo"
    )
    arquivo = banco.PASTA_SQL / "03_mcp_auth.sql"
    for _ in range(2):  # e pode rodar de novo
        admin_auto.execute(arquivo.read_text(encoding="utf-8"))  # type: ignore[call-overload]
    assert [p.email for p in cadastro.listar()] == [EMAIL]
    preparo = cadastro.preparar_totp(EMAIL)
    assert len(preparo.codigos_recuperacao) == 8


# --- comando de linha ---


def _comando(
    argv: list[str],
    config_extra: dict[str, str],
    senhas: Callable[[str], str] | None = None,
    codigo: Callable[[str], str] | None = None,
) -> tuple[int, str, str]:
    saida, erro = io.StringIO(), io.StringIO()
    codigo_do_celular = codigo or (lambda _p: codigo_do_app(saida.getvalue()))
    codigo_final = usuarios.main(
        argv,
        ler_senha=senhas or (lambda _p: SENHA),
        ler_codigo=codigo_do_celular,
        saida=saida,
        erro=erro,
        env={**ambiente(), "MCP_DB_NOME": BANCO_TESTE, **config_extra},
    )
    return codigo_final, saida.getvalue(), erro.getvalue()


CRIAR = ["criar", "--email", EMAIL, "--nome", "Maria Fictícia", "--papel", "dono"]
COM_CHAVE = {"MCP_CHAVE_TOTP": CHAVE_TESTE}


def test_comando_criar_mostra_o_2fa_uma_vez_e_liga(admin_auto: Conn) -> None:
    codigo, saida, erro = _comando(CRIAR, COM_CHAVE)
    assert (codigo, erro) == (0, "")
    assert saida.count("otpauth://") == 1
    assert saida.count(segredo_impresso(saida)) == 2  # no endereço e na "chave para digitar"
    assert len(codigos_de_recuperacao(saida)) == 8
    assert "2FA ligado" in saida
    assert SENHA not in saida
    linha = admin_auto.execute("select totp_ativo from mcp_auth.usuarios").fetchone()
    assert linha == (True,)
    # Nada do que apareceu uma vez volta a aparecer.
    _, listagem, _ = _comando(["listar"], COM_CHAVE)
    assert segredo_impresso(saida) not in listagem
    assert "otpauth" not in listagem
    assert not any(c in listagem for c in codigos_de_recuperacao(saida))


def test_comando_criar_sem_chave_para_e_nao_cria_ninguem(admin_auto: Conn) -> None:
    for extra in ({"MCP_CHAVE_TOTP": ""}, {"MCP_CHAVE_TOTP": "chave-torta"}):
        codigo, saida, erro = _comando(CRIAR, extra)
        assert codigo == 1
        assert "MCP_CHAVE_TOTP" in erro
        assert "Fernet.generate_key" in erro
        assert "otpauth" not in saida + erro
        assert "Traceback" not in erro
        assert admin_auto.execute("select count(*) from mcp_auth.usuarios").fetchone() == (0,)


def test_comando_listar_funciona_sem_a_chave(admin_auto: Conn) -> None:
    _comando(CRIAR, COM_CHAVE)
    codigo, saida, _ = _comando(["listar"], {"MCP_CHAVE_TOTP": ""})
    assert codigo == 0
    assert EMAIL in saida
    assert saida.splitlines()[0].split()[-1] == "2fa"


def test_comando_codigo_errado_deixa_pendente_e_totp_refaz(admin_auto: Conn) -> None:
    codigo, saida, erro = _comando(CRIAR, COM_CHAVE, codigo=lambda _p: "000000")
    assert codigo == 1
    assert erro.count("não bateu") == 3
    assert "ainda NÃO está ligado" in erro
    assert f"usuario totp --email {EMAIL}" in erro
    assert segredo_impresso(saida) not in erro
    assert admin_auto.execute("select totp_ativo from mcp_auth.usuarios").fetchone() == (False,)

    codigo, saida2, erro2 = _comando(["totp", "--email", EMAIL], COM_CHAVE)
    assert (codigo, erro2) == (0, "")
    assert segredo_impresso(saida2) != segredo_impresso(saida)
    assert admin_auto.execute("select totp_ativo from mcp_auth.usuarios").fetchone() == (True,)


def test_comando_sem_digitar_o_codigo_deixa_pendente(admin_auto: Conn) -> None:
    codigo, _, erro = _comando(CRIAR, COM_CHAVE, codigo=lambda _p: "")
    assert codigo == 1
    assert "ainda NÃO está ligado" in erro
    assert admin_auto.execute("select count(*) from mcp_auth.usuarios").fetchone() == (1,)


def test_comando_codigo_com_entrada_encerrada_deixa_pendente(admin_auto: Conn) -> None:
    def acabou(_pergunta: str) -> str:
        raise EOFError

    codigo, _, erro = _comando(CRIAR, COM_CHAVE, codigo=acabou)
    assert codigo == 1
    assert "ainda NÃO está ligado" in erro


def test_comando_totp_de_quem_nao_existe(admin_auto: Conn) -> None:
    codigo, saida, erro = _comando(["totp", "--email", "ninguem@exemplo.test"], COM_CHAVE)
    assert codigo == 1
    assert "Não existe" in erro
    assert "otpauth" not in saida


def test_comando_totp_sem_chave_para(admin_auto: Conn) -> None:
    _comando(CRIAR, COM_CHAVE)
    codigo, _, erro = _comando(["totp", "--email", EMAIL], {"MCP_CHAVE_TOTP": ""})
    assert codigo == 1
    assert "MCP_CHAVE_TOTP" in erro
    assert admin_auto.execute("select totp_ativo from mcp_auth.usuarios").fetchone() == (True,)
