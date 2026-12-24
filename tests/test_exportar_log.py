"""Exportação do log de consultas: período, CSV, privacidade e permissões.

Só o banco de teste (mcp_atendimento_teste) e só dados fictícios. Cada teste usa um usuário novo e
apaga o log dele no fim.
"""

from __future__ import annotations

import csv
import dataclasses
import io
import os
import stat
import subprocess
import sys
import uuid
from collections.abc import Iterator
from datetime import date
from pathlib import Path
from typing import Any

import psycopg
import pytest

from conftest import BANCO_TESTE
from mcp_atendimento import exportar_log
from mcp_atendimento.config import Config, ambiente
from mcp_atendimento.exportar_log import COLUNAS, ExportarError, montar_periodo
from mcp_atendimento.motor import Motor, Pedido
from mcp_atendimento.sistema import carregar_sistema

Conn = psycopg.Connection[tuple[Any, ...]]
RAIZ = Path(__file__).resolve().parents[1]


@pytest.fixture
def usuario(admin: Conn) -> Iterator[str]:
    nome = f"export-{uuid.uuid4().hex[:8]}@exemplo.test"
    yield nome
    admin.execute("delete from mcp_log.consultas where usuario = %s", (nome,))
    admin.commit()


def _gravar(
    admin: Conn,
    usuario: str,
    quando: str,
    periodo: str = "2026-03-01 a 2026-03-10",
    *,
    recusada: bool = False,
    motivo: str | None = None,
    linhas: int | None = 3,
    duracao_ms: int | None = 12,
    sistema: str = "empresa-ficticia",
    cache: bool = False,
) -> None:
    admin.execute(
        "insert into mcp_log.consultas "
        "(usuario, sistema, quando, ferramenta, periodo, linhas, recusada, motivo, duracao_ms, cache) "
        "values (%s, %s, %s::timestamptz, 'tempo_de_resposta', %s, %s, %s, %s, %s, %s)",
        (usuario, sistema, quando, periodo, linhas, recusada, motivo, duracao_ms, cache),
    )
    admin.commit()


def _exportar(
    config: Config,
    tmp_path: Path,
    de: str,
    ate: str,
    usuario: str | None = None,
) -> list[dict[str, str]]:
    destino = tmp_path / f"{uuid.uuid4().hex}.csv"
    exportar_log.exportar(config, montar_periodo(de, ate), destino, usuario)
    with destino.open(encoding="utf-8", newline="") as arquivo:
        return list(csv.DictReader(arquivo))


def _env_teste(**extra: str) -> dict[str, str]:
    return {**ambiente(), "MCP_DB_NOME": BANCO_TESTE, **extra}


# --- período inválido (não precisa de banco) ----------------------------------------------------


@pytest.mark.parametrize(
    "texto",
    ["2026/12/01", "01-12-2026", "2026-1-1", "2026-13-01", "2026-02-30", "", "ontem", "20261201"],
)
def test_data_invalida_explica_o_formato_certo(texto: str) -> None:
    with pytest.raises(ExportarError) as problema:
        montar_periodo(texto, "2026-12-31")
    assert "AAAA-MM-DD" in str(problema.value)
    assert "--de" in str(problema.value)


def test_data_final_invalida_aponta_a_opcao_certa() -> None:
    with pytest.raises(ExportarError) as problema:
        montar_periodo("2026-12-01", "31/12/2026")
    assert "--ate" in str(problema.value)
    assert "AAAA-MM-DD" in str(problema.value)


def test_periodo_invertido_explica() -> None:
    with pytest.raises(ExportarError) as problema:
        montar_periodo("2026-12-31", "2026-12-01")
    assert "invertido" in str(problema.value)
    assert "AAAA-MM-DD" in str(problema.value)


def test_um_dia_so_e_periodo_valido() -> None:
    periodo = montar_periodo("2026-12-10", "2026-12-10")
    assert periodo.de == periodo.ate == date(2026, 12, 10)
    assert (periodo.fim - periodo.inicio).total_seconds() == 24 * 3600


def test_comando_com_periodo_invalido_mostra_o_erro_e_nao_cria_arquivo(tmp_path: Path) -> None:
    resultado = subprocess.run(  # noqa: S603
        [
            sys.executable,
            "-m",
            "mcp_atendimento",
            "log",
            "exportar",
            "--de",
            "01/12/2026",
            "--ate",
            "2026-12-31",
        ],
        cwd=tmp_path,
        env={**os.environ, "PYTHONPATH": str(RAIZ / "src")},
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )
    assert resultado.returncode == 1
    assert "AAAA-MM-DD" in resultado.stderr
    assert "Traceback" not in resultado.stderr
    assert list(tmp_path.iterdir()) == []


def test_usuario_vazio_ou_com_controle_e_recusado() -> None:
    for ruim in ("", "   ", "a\nb@exemplo.test"):
        with pytest.raises(ExportarError):
            exportar_log._validar_usuario(ruim)
    assert exportar_log._validar_usuario(None) is None
    assert exportar_log._validar_usuario("  ana@exemplo.test ") == "ana@exemplo.test"


def test_sem_senha_do_relatorio_explica(config: Config, tmp_path: Path) -> None:
    sem_senha = dataclasses.replace(config, relatorio_senha="")
    destino = tmp_path / "x.csv"
    with pytest.raises(exportar_log.ConfigError, match="MCP_RELATORIO_SENHA"):
        exportar_log.exportar(sem_senha, montar_periodo("2026-01-01", "2026-01-02"), destino)
    assert not destino.exists()


# --- conteúdo do CSV ---------------------------------------------------------------------------


def test_csv_tem_as_colunas_combinadas_e_as_linhas(
    config: Config, admin: Conn, usuario: str, tmp_path: Path
) -> None:
    _gravar(admin, usuario, "2026-03-10 10:00:00-03", "2026-02-01 a 2026-02-28")
    _gravar(
        admin,
        usuario,
        "2026-03-10 11:30:00-03",
        "",
        recusada=True,
        motivo="O seu papel não tem acesso.",
        linhas=None,
        duracao_ms=1,
    )
    linhas = _exportar(config, tmp_path, "2026-03-10", "2026-03-10", usuario)
    assert tuple(linhas[0]) == COLUNAS
    assert COLUNAS == (
        "data",
        "usuario",
        "sistema",
        "ferramenta",
        "periodo",
        "situacao",
        "motivo",
        "linhas",
        "duracao_ms",
        "cache",
    )
    assert [linha["situacao"] for linha in linhas] == ["aceita", "recusada"]
    assert linhas[0] == {
        "data": "2026-03-10T10:00:00-03:00",
        "usuario": usuario,
        "sistema": "empresa-ficticia",
        "ferramenta": "tempo_de_resposta",
        "periodo": "2026-02-01 a 2026-02-28",
        "situacao": "aceita",
        "motivo": "",
        "linhas": "3",
        "duracao_ms": "12",
        "cache": "não",
    }
    assert linhas[1]["motivo"] == "O seu papel não tem acesso."
    assert linhas[1]["linhas"] == ""
    assert linhas[1]["duracao_ms"] == "1"


def test_csv_marca_a_consulta_respondida_pelo_cache(
    config: Config, admin: Conn, usuario: str, tmp_path: Path
) -> None:
    _gravar(admin, usuario, "2026-03-10 10:00:00-03")
    _gravar(admin, usuario, "2026-03-10 10:00:05-03", cache=True, duracao_ms=2)
    linhas = _exportar(config, tmp_path, "2026-03-10", "2026-03-10", usuario)
    assert [linha["cache"] for linha in linhas] == ["não", "sim"]


def test_os_dois_dias_do_periodo_entram_e_os_vizinhos_nao(
    config: Config, admin: Conn, usuario: str, tmp_path: Path
) -> None:
    _gravar(admin, usuario, "2026-03-09 23:59:59-03", "antes")
    _gravar(admin, usuario, "2026-03-10 00:00:00-03", "primeiro-instante")
    _gravar(admin, usuario, "2026-03-11 23:59:59-03", "ultimo-instante")
    _gravar(admin, usuario, "2026-03-12 00:00:00-03", "depois")
    linhas = _exportar(config, tmp_path, "2026-03-10", "2026-03-11", usuario)
    assert [linha["periodo"] for linha in linhas] == [
        "primeiro-instante",
        "ultimo-instante",
    ]


def test_filtro_por_usuario_traz_so_aquela_pessoa(
    config: Config, admin: Conn, usuario: str, tmp_path: Path
) -> None:
    outro = f"outro-{uuid.uuid4().hex[:8]}@exemplo.test"
    try:
        _gravar(admin, usuario, "2026-03-10 09:00:00-03", "minha")
        _gravar(admin, outro, "2026-03-10 09:05:00-03", "do-outro")
        so_dela = _exportar(config, tmp_path, "2026-03-10", "2026-03-10", usuario)
        assert [linha["usuario"] for linha in so_dela] == [usuario]
        todos = _exportar(config, tmp_path, "2026-03-10", "2026-03-10")
        assert {usuario, outro} <= {linha["usuario"] for linha in todos}
    finally:
        admin.execute("delete from mcp_log.consultas where usuario = %s", (outro,))
        admin.commit()


def test_periodo_sem_consultas_gera_so_o_cabecalho(
    config: Config, usuario: str, tmp_path: Path
) -> None:
    destino = tmp_path / "vazio.csv"
    total = exportar_log.exportar(
        config, montar_periodo("2001-01-01", "2001-01-02"), destino, usuario
    )
    assert total == 0
    assert destino.read_text(encoding="utf-8").strip() == ",".join(COLUNAS)


def test_texto_com_virgula_aspas_e_quebra_de_linha_volta_igual(
    config: Config, admin: Conn, usuario: str, tmp_path: Path
) -> None:
    texto = "a,b \"x\",\n  'ç ã'"
    _gravar(admin, usuario, "2026-03-10 09:00:00-03", texto)
    assert _exportar(config, tmp_path, "2026-03-10", "2026-03-10", usuario)[0]["periodo"] == texto


def test_texto_que_parece_formula_de_planilha_ganha_aspa(
    config: Config, admin: Conn, usuario: str, tmp_path: Path
) -> None:
    _gravar(
        admin,
        usuario,
        "2026-03-10 09:00:00-03",
        '=HYPERLINK("http://exemplo.test")',
        recusada=True,
        motivo="@motivo",
    )
    _gravar(admin, usuario, "2026-03-10 09:01:00-03", "-- comentário", recusada=True)
    linhas = _exportar(config, tmp_path, "2026-03-10", "2026-03-10", usuario)
    assert linhas[0]["periodo"].startswith("'=HYPERLINK")
    assert linhas[0]["motivo"] == "'@motivo"
    assert linhas[1]["periodo"] == "'-- comentário"
    assert all(not linha["periodo"].startswith(("=", "+", "-", "@")) for linha in linhas)


def test_nunca_inclui_o_resultado_das_perguntas(
    config: Config, usuario: str, tmp_path: Path
) -> None:
    pedido = Pedido(
        "a receber",
        lambda ler: ({"maior": ler.alcance().ultima_recebida.isoformat()}, 7),
    )
    resposta = Motor(config, carregar_sistema()).executar(
        usuario, "dono", "conversas_pendentes", lambda _: pedido
    )
    assert resposta.ok and resposta.dados["maior"]
    destino = tmp_path / "log.csv"
    exportar_log.exportar(config, montar_periodo("2000-01-01", "2100-01-01"), destino, usuario)
    conteudo = destino.read_text(encoding="utf-8")
    assert tuple(next(csv.reader(io.StringIO(conteudo)))) == COLUNAS
    assert resposta.dados["maior"] not in conteudo
    (linha,) = csv.DictReader(io.StringIO(conteudo))
    assert (linha["ferramenta"], linha["periodo"], linha["linhas"]) == (
        "conversas_pendentes",
        "a receber",
        "7",
    )


def test_pergunta_recusada_pelo_motor_aparece_como_recusada(
    config: Config, usuario: str, tmp_path: Path
) -> None:
    Motor(config, carregar_sistema()).executar(
        usuario, "operacao", "tempo_de_resposta", lambda _: Pedido("", lambda _: ({}, 0))
    )
    (linha,) = _exportar(config, tmp_path, "2000-01-01", "2100-01-01", usuario)
    assert linha["situacao"] == "recusada"
    assert linha["motivo"]


# --- arquivo ------------------------------------------------------------------------------------


def test_arquivo_so_para_o_dono_e_nao_sobrescreve(
    config: Config, usuario: str, tmp_path: Path
) -> None:
    destino = tmp_path / "log.csv"
    periodo = montar_periodo("2026-03-10", "2026-03-10")
    exportar_log.exportar(config, periodo, destino, usuario)
    assert stat.S_IMODE(destino.stat().st_mode) == 0o600
    destino.write_text("conteúdo antigo", encoding="utf-8")
    with pytest.raises(ExportarError, match="já existe"):
        exportar_log.exportar(config, periodo, destino, usuario)
    assert destino.read_text(encoding="utf-8") == "conteúdo antigo"


def test_falha_no_banco_nao_deixa_arquivo_pela_metade(config: Config, tmp_path: Path) -> None:
    errada = dataclasses.replace(config, relatorio_senha="senha-errada-123456")
    destino = tmp_path / "log.csv"
    with pytest.raises(psycopg.OperationalError):
        exportar_log.exportar(errada, montar_periodo("2026-03-10", "2026-03-10"), destino)
    assert not destino.exists()


# --- comando (main) -----------------------------------------------------------------------------


def test_comando_grava_o_arquivo_e_resume_sem_mostrar_as_linhas(
    admin: Conn, usuario: str, tmp_path: Path
) -> None:
    _gravar(admin, usuario, "2026-03-10 09:00:00-03", "periodo-de-teste")
    destino = tmp_path / "saida.csv"
    saida, erro = io.StringIO(), io.StringIO()
    codigo = exportar_log.main(
        [
            "exportar",
            "--de",
            "2026-03-10",
            "--ate",
            "2026-03-10",
            "--usuario",
            usuario,
            "--saida",
            str(destino),
        ],
        saida=saida,
        erro=erro,
        env=_env_teste(),
    )
    assert codigo == 0, erro.getvalue()
    assert "1 consulta(s)" in saida.getvalue()
    assert "periodo-de-teste" not in saida.getvalue() + erro.getvalue()
    assert "periodo-de-teste" in destino.read_text(encoding="utf-8")


def test_comando_com_banco_inalcancavel_explica_sem_mostrar_senha(tmp_path: Path) -> None:
    env = _env_teste(MCP_RELATORIO_SENHA="senha-errada-654321")
    saida, erro = io.StringIO(), io.StringIO()
    codigo = exportar_log.main(
        [
            "exportar",
            "--de",
            "2026-03-10",
            "--ate",
            "2026-03-10",
            "--saida",
            str(tmp_path / "a.csv"),
        ],
        saida=saida,
        erro=erro,
        env=env,
    )
    assert codigo == 1
    assert "atend_relatorio" in erro.getvalue()
    assert "senha-errada-654321" not in saida.getvalue() + erro.getvalue()
    assert not (tmp_path / "a.csv").exists()


def test_comando_sem_saida_usa_nome_padrao_na_pasta_atual(
    usuario: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    codigo = exportar_log.main(
        ["exportar", "--de", "2026-03-10", "--ate", "2026-03-11", "--usuario", usuario],
        saida=io.StringIO(),
        erro=io.StringIO(),
        env=_env_teste(),
    )
    assert codigo == 0
    assert (tmp_path / "log-consultas_2026-03-10_2026-03-11.csv").is_file()


# --- permissões do banco ------------------------------------------------------------------------


@pytest.fixture
def relatorio(config: Config) -> Iterator[Conn]:
    with psycopg.connect(
        host="localhost",
        port=config.pg_port,
        dbname=BANCO_TESTE,
        user=config.relatorio_usuario,
        password=config.relatorio_senha,
        connect_timeout=5,
        autocommit=True,
    ) as conn:
        yield conn


def test_role_do_relatorio_nasce_em_modo_somente_leitura(relatorio: Conn) -> None:
    linha = relatorio.execute("show default_transaction_read_only").fetchone()
    assert linha == ("on",)
    with pytest.raises(psycopg.errors.ReadOnlySqlTransaction):
        relatorio.execute("create temp table t (a int)")


def test_role_do_relatorio_so_le_o_log(relatorio: Conn) -> None:
    # Desliga o modo somente leitura só nesta sessão, para provar que as permissões também barram.
    relatorio.execute("set default_transaction_read_only = off")
    assert relatorio.execute("select count(*) from mcp_log.consultas").fetchone() is not None
    proibidos = (
        "insert into mcp_log.consultas (usuario, sistema, ferramenta, recusada) values ('x','y','z',false)",
        "update mcp_log.consultas set motivo = 'x'",
        "delete from mcp_log.consultas",
        "truncate mcp_log.consultas",
        "select * from mcp_config.ligacao",
        "select * from mcp_config.regras",
        "select * from mcp_auth.usuarios",
        "create table public.x (a int)",
    )
    for comando in proibidos:
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            relatorio.execute(comando)  # type: ignore[call-overload]


def test_o_registro_grava_mas_nao_le_o_log(registro: Conn) -> None:
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        registro.execute("select * from mcp_log.consultas")
