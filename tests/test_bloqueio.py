"""Freio de tentativas guardado no banco: limites, tempo (relógio fixo), reinício e privacidade.

Só dados fictícios (@exemplo.test) e só o banco de teste.
"""

from __future__ import annotations

import io
import json
from collections.abc import Iterator
from dataclasses import dataclass, replace

import psycopg
import pytest

from apoio_totp import CHAVE_TESTE
from mcp_atendimento.banco import _conectar_admin
from mcp_atendimento.bloqueio import Bloqueio, main
from mcp_atendimento.config import Config, ConfigError, ambiente, carregar
from mcp_atendimento.usuarios import CadastroUsuarios

AGORA = 1_800_000_000.0
EMAIL = "maria@exemplo.test"
ORIGEM = "203.0.113.7"
MIN = 60.0

Conn = psycopg.Connection[tuple[object, ...]]


class RelogioFixo:
    def __init__(self) -> None:
        self.agora = AGORA

    def __call__(self) -> float:
        return self.agora


@dataclass
class Mundo:
    config: Config
    relogio: RelogioFixo
    bloqueio: Bloqueio
    admin: Conn


@pytest.fixture
def mundo(config: Config, banco_teste: str) -> Iterator[Mundo]:
    cfg = replace(config, chave_totp=CHAVE_TESTE)
    relogio = RelogioFixo()
    with _conectar_admin(ambiente(), banco_teste) as admin:
        admin.autocommit = True
        admin.execute("truncate mcp_log.seguranca restart identity")
        yield Mundo(cfg, relogio, Bloqueio(cfg, relogio), admin)
        admin.execute("truncate mcp_log.seguranca restart identity")


def falhar(
    mundo: Mundo, vezes: int, email: str = EMAIL, origem: str = ORIGEM, canal: str = "oauth"
) -> None:
    for _ in range(vezes):
        mundo.bloqueio.registrar_falha(email, origem, canal, "senha")  # type: ignore[arg-type]
        mundo.relogio.agora += 1


def tipos(mundo: Mundo) -> list[str]:
    linhas = mundo.admin.execute("select tipo from mcp_log.seguranca order by id").fetchall()
    return [str(linha[0]) for linha in linhas]


# --- por pessoa: 5 falhas em 15 minutos, bloqueio de 15 minutos ---


def test_quatro_falhas_nao_bloqueiam_e_a_quinta_bloqueia(mundo: Mundo) -> None:
    falhar(mundo, 4)
    assert not mundo.bloqueio.verificar(EMAIL, ORIGEM, "oauth").bloqueado
    falhar(mundo, 1)
    situacao = mundo.bloqueio.verificar(EMAIL, ORIGEM, "oauth")
    assert situacao.bloqueado
    assert situacao.motivo == "usuario"


def test_bloqueio_dura_quinze_minutos_depois_da_ultima_falha(mundo: Mundo) -> None:
    mundo.relogio.agora = AGORA
    for _ in range(5):
        mundo.bloqueio.registrar_falha(EMAIL, ORIGEM, "oauth", "senha")
    mundo.relogio.agora = AGORA + 14 * MIN + 59
    assert mundo.bloqueio.verificar(EMAIL, ORIGEM, "oauth").bloqueado
    mundo.relogio.agora = AGORA + 15 * MIN
    assert not mundo.bloqueio.verificar(EMAIL, ORIGEM, "oauth").bloqueado


def test_falhas_espalhadas_em_dois_minutos_bloqueiam_quinze_minutos_inteiros(
    mundo: Mundo,
) -> None:
    for _ in range(5):
        mundo.bloqueio.registrar_falha(EMAIL, ORIGEM, "oauth", "senha")
        mundo.relogio.agora += 30
    ultima = mundo.relogio.agora - 30
    mundo.relogio.agora = ultima + 15 * MIN - 1
    assert mundo.bloqueio.verificar(EMAIL, ORIGEM, "oauth").bloqueado
    mundo.relogio.agora = ultima + 15 * MIN
    assert not mundo.bloqueio.verificar(EMAIL, ORIGEM, "oauth").bloqueado


def test_nova_rodada_de_erros_depois_do_bloqueio_bloqueia_de_novo(mundo: Mundo) -> None:
    falhar(mundo, 5)
    mundo.relogio.agora += 16 * MIN
    assert not mundo.bloqueio.verificar(EMAIL, ORIGEM, "oauth").bloqueado
    falhar(mundo, 4)
    assert not mundo.bloqueio.verificar(EMAIL, ORIGEM, "oauth").bloqueado
    falhar(mundo, 1)
    assert mundo.bloqueio.verificar(EMAIL, ORIGEM, "oauth").bloqueado
    assert tipos(mundo).count("bloqueio") == 2


def test_espera_informada_bate_com_o_tempo_que_falta(mundo: Mundo) -> None:
    for _ in range(5):
        mundo.bloqueio.registrar_falha(EMAIL, ORIGEM, "oauth", "senha")
    assert mundo.bloqueio.verificar(EMAIL, ORIGEM, "oauth").espere_segundos == 15 * 60
    mundo.relogio.agora += 5 * MIN
    assert mundo.bloqueio.verificar(EMAIL, ORIGEM, "oauth").espere_segundos == 10 * 60


def test_falhas_espalhadas_por_mais_de_quinze_minutos_nao_bloqueiam(mundo: Mundo) -> None:
    for _ in range(8):
        mundo.bloqueio.registrar_falha(EMAIL, ORIGEM, "oauth", "senha")
        mundo.relogio.agora += 4 * MIN
    assert not mundo.bloqueio.verificar(EMAIL, ORIGEM, "oauth").bloqueado


def test_tentativa_barrada_nao_prolonga_o_bloqueio(mundo: Mundo) -> None:
    for _ in range(5):
        mundo.bloqueio.registrar_falha(EMAIL, ORIGEM, "oauth", "senha")
    for _ in range(5):
        mundo.relogio.agora += 2 * MIN
        assert mundo.bloqueio.verificar(EMAIL, ORIGEM, "oauth").bloqueado
    mundo.relogio.agora = AGORA + 15 * MIN
    assert not mundo.bloqueio.verificar(EMAIL, ORIGEM, "oauth").bloqueado


def test_bloqueio_de_uma_pessoa_nao_atrapalha_outra(mundo: Mundo) -> None:
    falhar(mundo, 5)
    assert not mundo.bloqueio.verificar("joao@exemplo.test", "198.51.100.9", "oauth").bloqueado


def test_maiuscula_e_espaco_no_email_contam_como_a_mesma_pessoa(mundo: Mundo) -> None:
    for variacao in ("Maria@Exemplo.test", " maria@exemplo.test", "MARIA@EXEMPLO.TEST ", EMAIL):
        mundo.bloqueio.registrar_falha(variacao, ORIGEM, "oauth", "senha")
    mundo.bloqueio.registrar_falha("MARIA@exemplo.test", ORIGEM, "oauth", "senha")
    assert mundo.bloqueio.verificar(EMAIL, "198.51.100.9", "oauth").bloqueado


def test_usuario_inexistente_e_senha_errada_recebem_a_mesma_situacao(mundo: Mundo) -> None:
    falhar(mundo, 5, "existe@exemplo.test", "198.51.100.1")
    falhar(mundo, 5, "ninguem@exemplo.test", "198.51.100.2")
    a = mundo.bloqueio.verificar("existe@exemplo.test", "198.51.100.3", "oauth")
    b = mundo.bloqueio.verificar("ninguem@exemplo.test", "198.51.100.4", "oauth")
    assert a.bloqueado and b.bloqueado
    assert a.motivo == b.motivo
    assert abs(a.espere_segundos - b.espere_segundos) <= 10


def test_senha_codigo_e_recuperacao_errados_contam_igual(mundo: Mundo) -> None:
    mundo.bloqueio.registrar_falha(EMAIL, ORIGEM, "oauth", "senha")
    mundo.bloqueio.registrar_falha(EMAIL, ORIGEM, "oauth", "segundo_fator")
    mundo.bloqueio.registrar_falha(EMAIL, ORIGEM, "painel", "segundo_fator")
    mundo.bloqueio.registrar_falha(EMAIL, ORIGEM, "painel", "senha")
    assert not mundo.bloqueio.verificar(EMAIL, ORIGEM, "oauth").bloqueado
    mundo.bloqueio.registrar_falha(EMAIL, ORIGEM, "painel", "segundo_fator")
    assert mundo.bloqueio.verificar(EMAIL, ORIGEM, "oauth").bloqueado
    assert mundo.bloqueio.verificar(EMAIL, ORIGEM, "painel").bloqueado


def test_entrar_com_sucesso_zera_a_contagem_da_pessoa(mundo: Mundo) -> None:
    falhar(mundo, 4)
    mundo.bloqueio.registrar_entrada(EMAIL, ORIGEM, "oauth")
    mundo.relogio.agora += 1
    falhar(mundo, 4)
    assert not mundo.bloqueio.verificar(EMAIL, ORIGEM, "oauth").bloqueado


# --- por origem ---


def test_vinte_falhas_da_mesma_origem_bloqueiam_ate_pessoas_novas(mundo: Mundo) -> None:
    for i in range(19):
        falhar(mundo, 1, f"pessoa{i}@exemplo.test")
    assert not mundo.bloqueio.verificar("nova@exemplo.test", ORIGEM, "oauth").bloqueado
    falhar(mundo, 1, "pessoa19@exemplo.test")
    situacao = mundo.bloqueio.verificar("nova@exemplo.test", ORIGEM, "oauth")
    assert situacao.bloqueado
    assert situacao.motivo == "origem"
    assert not mundo.bloqueio.verificar("nova@exemplo.test", "198.51.100.9", "oauth").bloqueado


def test_entrada_certa_de_uma_pessoa_nao_zera_a_contagem_da_origem(mundo: Mundo) -> None:
    for i in range(20):
        falhar(mundo, 1, f"pessoa{i}@exemplo.test")
    mundo.bloqueio.registrar_entrada(EMAIL, ORIGEM, "oauth")
    assert mundo.bloqueio.verificar("outra@exemplo.test", ORIGEM, "oauth").bloqueado


def test_bloqueio_da_origem_acaba_depois_de_quinze_minutos(mundo: Mundo) -> None:
    for i in range(20):
        mundo.bloqueio.registrar_falha(f"p{i}@exemplo.test", ORIGEM, "oauth", "senha")
    mundo.relogio.agora += 15 * MIN
    assert not mundo.bloqueio.verificar("outra@exemplo.test", ORIGEM, "oauth").bloqueado


def test_origem_com_limite_zero_desliga_o_bloqueio_por_origem(
    config: Config, banco_teste: str, mundo: Mundo
) -> None:
    cfg = replace(mundo.config, bloqueio_max_ip=0)
    sem_ip = Bloqueio(cfg, mundo.relogio)
    for i in range(30):
        sem_ip.registrar_falha(f"p{i}@exemplo.test", ORIGEM, "oauth", "senha")
    assert not sem_ip.verificar("nova@exemplo.test", ORIGEM, "oauth").bloqueado
    for _ in range(5):
        sem_ip.registrar_falha(EMAIL, ORIGEM, "oauth", "senha")
    assert sem_ip.verificar(EMAIL, ORIGEM, "oauth").bloqueado


def test_limites_e_tempo_vem_da_configuracao(mundo: Mundo) -> None:
    cfg = replace(mundo.config, bloqueio_max_usuario=2, bloqueio_minutos=1)
    curto = Bloqueio(cfg, mundo.relogio)
    curto.registrar_falha(EMAIL, ORIGEM, "oauth", "senha")
    assert not curto.verificar(EMAIL, ORIGEM, "oauth").bloqueado
    curto.registrar_falha(EMAIL, ORIGEM, "oauth", "senha")
    assert curto.verificar(EMAIL, ORIGEM, "oauth").espere_segundos == 60
    mundo.relogio.agora += 60
    assert not curto.verificar(EMAIL, ORIGEM, "oauth").bloqueado


# --- guardado no banco: reiniciar não zera ---


def test_bloqueio_continua_depois_de_reiniciar_o_conector(mundo: Mundo) -> None:
    falhar(mundo, 5)
    reiniciado = Bloqueio(mundo.config, mundo.relogio)
    assert reiniciado.verificar(EMAIL, ORIGEM, "oauth").bloqueado


def test_contagem_parcial_tambem_sobrevive_ao_reinicio(mundo: Mundo) -> None:
    falhar(mundo, 3)
    reiniciado = Bloqueio(mundo.config, mundo.relogio)
    reiniciado.registrar_falha(EMAIL, ORIGEM, "oauth", "senha")
    assert not reiniciado.verificar(EMAIL, ORIGEM, "oauth").bloqueado
    reiniciado.registrar_falha(EMAIL, ORIGEM, "oauth", "senha")
    assert reiniciado.verificar(EMAIL, ORIGEM, "oauth").bloqueado


# --- o que fica no log de segurança ---


def test_log_registra_falha_bloqueio_e_tentativa_barrada(mundo: Mundo) -> None:
    falhar(mundo, 5)
    mundo.bloqueio.verificar(EMAIL, ORIGEM, "oauth")
    mundo.bloqueio.registrar_entrada("joao@exemplo.test", ORIGEM, "painel")
    assert tipos(mundo) == [
        *["falha_login"] * 4,
        "falha_login",
        "bloqueio",
        "tentativa_bloqueada",
        "login_ok",
    ]


def test_tentativa_barrada_repetida_e_registrada_uma_vez_por_minuto(mundo: Mundo) -> None:
    falhar(mundo, 5)
    for _ in range(10):
        mundo.bloqueio.verificar(EMAIL, ORIGEM, "oauth")
    assert tipos(mundo).count("tentativa_bloqueada") == 1
    mundo.relogio.agora += 61
    mundo.bloqueio.verificar(EMAIL, ORIGEM, "oauth")
    assert tipos(mundo).count("tentativa_bloqueada") == 2


def test_bloqueio_so_e_registrado_quando_o_limite_fecha(mundo: Mundo) -> None:
    falhar(mundo, 4)
    assert "bloqueio" not in tipos(mundo)
    falhar(mundo, 1)
    assert tipos(mundo).count("bloqueio") == 1


def test_log_nao_guarda_email_em_texto_nem_senha_nem_codigo(mundo: Mundo) -> None:
    falhar(mundo, 5, "maria.secreta@exemplo.test", "203.0.113.50")
    mundo.bloqueio.verificar("maria.secreta@exemplo.test", "203.0.113.50", "oauth")
    linhas = mundo.admin.execute("select t::text from mcp_log.seguranca t").fetchall()
    assert linhas
    tudo = " ".join(str(linha[0]) for linha in linhas)
    assert "maria.secreta" not in tudo
    assert "@" not in tudo
    chaves = mundo.admin.execute(
        "select distinct chave_usuario from mcp_log.seguranca where chave_usuario is not null"
    ).fetchall()
    assert len(chaves) == 1
    assert len(str(chaves[0][0])) == 64


def test_hash_do_email_depende_da_chave_do_servidor(mundo: Mundo) -> None:
    outra = Bloqueio(replace(mundo.config, chave_totp="outra-chave-qualquer"), mundo.relogio)
    assert mundo.bloqueio.chave_do_usuario(EMAIL) != outra.chave_do_usuario(EMAIL)
    assert mundo.bloqueio.chave_do_usuario(EMAIL) == mundo.bloqueio.chave_do_usuario(
        "  MARIA@exemplo.test "
    )


def test_tabela_recusa_tipo_e_canal_inventados(mundo: Mundo) -> None:
    with pytest.raises(psycopg.errors.CheckViolation):
        mundo.admin.execute("insert into mcp_log.seguranca (tipo, canal) values ('xis', 'oauth')")
    with pytest.raises(psycopg.errors.CheckViolation):
        mundo.admin.execute(
            "insert into mcp_log.seguranca (tipo, canal) values ('falha_login', 'xis')"
        )


# --- permissões do banco ---


def _como(config: Config, usuario: str, senha: str) -> Conn:
    return psycopg.connect(
        host="localhost",
        port=config.pg_port,
        dbname=config.pg_database,
        user=usuario,
        password=senha,
        connect_timeout=5,
    )


def test_quem_confere_o_login_nao_altera_nem_apaga_o_log(mundo: Mundo) -> None:
    falhar(mundo, 1)
    with _como(mundo.config, mundo.config.auth_usuario, mundo.config.auth_senha) as conn:
        conn.autocommit = True
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            conn.execute("update mcp_log.seguranca set tipo = 'login_ok'")
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            conn.execute("delete from mcp_log.seguranca")
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            conn.execute("truncate mcp_log.seguranca")
    assert tipos(mundo) == ["falha_login"]


def test_registro_e_config_nao_enxergam_o_log_de_seguranca(mundo: Mundo) -> None:
    quem = [
        (mundo.config.registro_usuario, mundo.config.registro_senha),
        (mundo.config.config_usuario, mundo.config.config_senha),
    ]
    for usuario, senha in quem:
        with _como(mundo.config, usuario, senha) as conn:
            conn.autocommit = True
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                conn.execute("select * from mcp_log.seguranca")
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                conn.execute(
                    "insert into mcp_log.seguranca (tipo, canal) values ('login_ok', 'oauth')"
                )


def test_relatorio_so_le_o_log_de_seguranca(mundo: Mundo) -> None:
    falhar(mundo, 1)
    with _como(mundo.config, mundo.config.relatorio_usuario, mundo.config.relatorio_senha) as c:
        c.autocommit = True
        assert c.execute("select count(*) from mcp_log.seguranca").fetchone() == (1,)
        with pytest.raises(
            (psycopg.errors.InsufficientPrivilege, psycopg.errors.ReadOnlySqlTransaction)
        ):
            c.execute("delete from mcp_log.seguranca")


# --- lista para o painel e para o terminal ---


def test_bloqueios_recentes_mostra_so_bloqueios_do_mais_novo_ao_mais_antigo(
    mundo: Mundo,
) -> None:
    falhar(mundo, 5, "ninguem@exemplo.test", "198.51.100.1")
    mundo.bloqueio.verificar("ninguem@exemplo.test", "198.51.100.1", "oauth")
    mundo.relogio.agora += 2 * MIN
    falhar(mundo, 5, "outro@exemplo.test", "198.51.100.2", "painel")
    eventos = mundo.bloqueio.bloqueios_recentes()
    assert [e.tipo for e in eventos] == ["bloqueio", "tentativa_bloqueada", "bloqueio"]
    assert [e.canal for e in eventos] == ["painel", "oauth", "oauth"]
    assert eventos[0].origem == "198.51.100.2"
    assert eventos[0].motivo == "usuario"
    assert eventos[0].pessoa == "(e-mail não cadastrado)"
    assert eventos[0].bloqueado_ate is not None


def test_bloqueios_recentes_respeita_horas_canal_e_limite(mundo: Mundo) -> None:
    falhar(mundo, 5, "a@exemplo.test", "198.51.100.1", "oauth")
    mundo.relogio.agora += 3 * 3600
    falhar(mundo, 5, "b@exemplo.test", "198.51.100.2", "painel")
    assert len(mundo.bloqueio.bloqueios_recentes(horas=1)) == 1
    assert len(mundo.bloqueio.bloqueios_recentes(horas=24)) == 2
    assert [e.canal for e in mundo.bloqueio.bloqueios_recentes(canal="oauth")] == ["oauth"]
    assert len(mundo.bloqueio.bloqueios_recentes(limite=1)) == 1


def test_bloqueios_recentes_mostra_o_email_so_de_quem_esta_cadastrado(mundo: Mundo) -> None:
    cadastro = CadastroUsuarios(mundo.config, mundo.relogio)
    mundo.admin.execute("truncate mcp_auth.usuarios restart identity cascade")
    try:
        cadastro.criar(EMAIL, "Maria Fictícia", "dono", "empresa-ficticia", "x" * 14)
        for _ in range(5):
            mundo.bloqueio.registrar_falha(EMAIL, ORIGEM, "oauth", "senha")
        assert mundo.bloqueio.bloqueios_recentes()[0].pessoa == EMAIL
    finally:
        mundo.admin.execute("truncate mcp_auth.usuarios restart identity cascade")


def test_comando_mostra_os_bloqueios_em_texto_e_em_json(mundo: Mundo) -> None:
    env = {**ambiente(), "MCP_DB_NOME": mundo.config.pg_database}
    saida, erro = io.StringIO(), io.StringIO()
    assert main(["--horas", "1"], saida=saida, erro=erro, env=env) == 0
    assert "Nenhum bloqueio" in saida.getvalue()

    agora_real = Bloqueio(mundo.config)
    for _ in range(5):
        agora_real.registrar_falha(EMAIL, ORIGEM, "oauth", "senha")
    saida = io.StringIO()
    assert main(["--horas", "1"], saida=saida, erro=erro, env=env) == 0
    assert "bloqueou" in saida.getvalue()
    assert "e-mail não cadastrado" in saida.getvalue()
    assert EMAIL not in saida.getvalue()

    saida = io.StringIO()
    assert main(["--horas", "1", "--json"], saida=saida, erro=erro, env=env) == 0
    itens = json.loads(saida.getvalue())
    assert itens[0]["tipo"] == "bloqueio"
    assert itens[0]["canal"] == "oauth"


def test_comando_recusa_horas_fora_do_intervalo(mundo: Mundo) -> None:
    erro = io.StringIO()
    assert main(["--horas", "0"], saida=io.StringIO(), erro=erro, env=ambiente()) == 2
    assert "--horas" in erro.getvalue()


# --- configuração ---


def _env(**extra: str) -> dict[str, str]:
    return {"MCP_LEITOR_SENHA": "x" * 12, "MCP_REGISTRO_SENHA": "y" * 12, **extra}


def test_padroes_sao_cinco_por_pessoa_vinte_por_origem_e_quinze_minutos() -> None:
    cfg = carregar(_env())
    assert (cfg.bloqueio_max_usuario, cfg.bloqueio_max_ip, cfg.bloqueio_minutos) == (5, 20, 15)


def test_configuracao_aceita_valores_validos() -> None:
    cfg = carregar(
        _env(
            MCP_BLOQUEIO_MAX_POR_USUARIO="3", MCP_BLOQUEIO_MAX_POR_IP="0", MCP_BLOQUEIO_MINUTOS="30"
        )
    )
    assert (cfg.bloqueio_max_usuario, cfg.bloqueio_max_ip, cfg.bloqueio_minutos) == (3, 0, 30)


@pytest.mark.parametrize(
    ("nome", "valor"),
    [
        ("MCP_BLOQUEIO_MAX_POR_USUARIO", "0"),
        ("MCP_BLOQUEIO_MAX_POR_USUARIO", "muitas"),
        ("MCP_BLOQUEIO_MAX_POR_IP", "-1"),
        ("MCP_BLOQUEIO_MINUTOS", "0"),
        ("MCP_BLOQUEIO_MINUTOS", "99999"),
    ],
)
def test_configuracao_recusa_valores_invalidos(nome: str, valor: str) -> None:
    with pytest.raises(ConfigError, match=nome):
        carregar(_env(**{nome: valor}))


def test_sem_chave_do_2fa_o_bloqueio_nao_sobe(config: Config) -> None:
    with pytest.raises(ConfigError, match="MCP_CHAVE_TOTP"):
        Bloqueio(replace(config, chave_totp=""))
