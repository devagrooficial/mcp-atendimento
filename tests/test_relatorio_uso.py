"""Resumo de uso (`log resumo`): números certos, sem SQL e sem dados, e período vazio.

Só o banco de teste e só log fictício. As datas ficam em 2031, longe de qualquer outro teste, e
cada teste apaga o que gravou no fim.
"""

from __future__ import annotations

import dataclasses
import io
import json
import os
import subprocess
import sys
import uuid
from collections.abc import Iterator
from datetime import datetime
from pathlib import Path
from typing import Any

import psycopg
import pytest

from conftest import BANCO_TESTE
from mcp_atendimento import relatorio_uso
from mcp_atendimento.config import Config, ambiente
from mcp_atendimento.exportar_log import FUSO
from mcp_atendimento.motor import Motor, Pedido
from mcp_atendimento.relatorio_uso import ResumoError, formatar_texto, resumir
from mcp_atendimento.sistema import carregar_sistema

Conn = psycopg.Connection[tuple[Any, ...]]
RAIZ = Path(__file__).resolve().parents[1]
AGORA = datetime(2031, 6, 15, 12, 0, tzinfo=FUSO)


@pytest.fixture
def pessoas(admin: Conn) -> Iterator[tuple[str, str]]:
    sufixo = uuid.uuid4().hex[:8]
    ana, beto = f"ana-{sufixo}@exemplo.test", f"beto-{sufixo}@exemplo.test"
    yield ana, beto
    admin.execute("delete from mcp_log.consultas where usuario in (%s, %s)", (ana, beto))
    admin.commit()


def _gravar(
    admin: Conn,
    usuario: str,
    quando: str,
    *,
    recusada: bool = False,
    duracao_ms: int | None = 100,
    periodo: str = "2031-06-01 a 2031-06-15",
    cache: bool = False,
) -> None:
    admin.execute(
        "insert into mcp_log.consultas "
        "(usuario, sistema, quando, ferramenta, periodo, linhas, recusada, motivo, duracao_ms, cache) "
        "values (%s, 'empresa-ficticia', %s::timestamptz, 'resumo_do_periodo', %s, 1, %s, %s, %s, %s)",
        (
            usuario,
            quando,
            periodo,
            recusada,
            "motivo-secreto" if recusada else None,
            duracao_ms,
            cache,
        ),
    )
    admin.commit()


def _env_teste(**extra: str) -> dict[str, str]:
    return {**ambiente(), "MCP_DB_NOME": BANCO_TESTE, **extra}


def _popular(admin: Conn, ana: str, beto: str) -> None:
    _gravar(admin, ana, "2031-06-15 09:00:00-03", duracao_ms=100)
    _gravar(admin, ana, "2031-06-15 10:00:00-03", duracao_ms=300)
    _gravar(admin, ana, "2031-06-15 11:00:00-03", recusada=True, duracao_ms=1)
    _gravar(admin, ana, "2031-06-14 09:00:00-03", duracao_ms=200)
    _gravar(admin, beto, "2031-06-14 15:00:00-03", duracao_ms=400)
    _gravar(admin, beto, "2031-06-13 15:00:00-03", recusada=True, duracao_ms=None)


def test_resposta_do_cache_conta_como_pergunta_mas_nao_no_tempo_medio(
    config: Config, admin: Conn, pessoas: tuple[str, str]
) -> None:
    ana, _ = pessoas
    _gravar(admin, ana, "2031-06-15 09:00:00-03", duracao_ms=300)
    _gravar(admin, ana, "2031-06-15 09:00:10-03", duracao_ms=1, cache=True)
    resumo = resumir(config, 1, AGORA)
    assert resumo["total"]["perguntas"] == 2
    assert resumo["total"]["tempo_medio_ms"] == 300.0


def test_conta_por_pessoa_e_por_dia_recusadas_e_tempo_medio(
    config: Config, admin: Conn, pessoas: tuple[str, str]
) -> None:
    ana, beto = pessoas
    _popular(admin, ana, beto)
    resumo = resumir(config, 3, AGORA)

    assert resumo["periodo"] == {"de": "2031-06-13", "ate": "2031-06-15", "dias": 3}
    assert resumo["total"] == {
        "perguntas": 6,
        "recusadas": 2,
        "aceitas": 4,
        "tempo_medio_ms": 250.0,  # (100 + 300 + 200 + 400) / 4; recusadas não entram
    }
    por_pessoa = {item["usuario"]: item for item in resumo["por_pessoa"]}
    assert por_pessoa[ana] == {
        "usuario": ana,
        "perguntas": 4,
        "recusadas": 1,
        "tempo_medio_ms": 200.0,
    }
    assert por_pessoa[beto]["perguntas"] == 2
    assert por_pessoa[beto]["recusadas"] == 1
    assert por_pessoa[beto]["tempo_medio_ms"] == 400.0
    assert resumo["por_dia"] == [
        {"dia": "2031-06-13", "perguntas": 1, "recusadas": 1, "tempo_medio_ms": None},
        {"dia": "2031-06-14", "perguntas": 2, "recusadas": 0, "tempo_medio_ms": 300.0},
        {"dia": "2031-06-15", "perguntas": 3, "recusadas": 1, "tempo_medio_ms": 200.0},
    ]
    cruzado = {
        (item["dia"], item["usuario"]): item["perguntas"] for item in resumo["por_pessoa_dia"]
    }
    assert cruzado == {
        ("2031-06-13", beto): 1,
        ("2031-06-14", ana): 1,
        ("2031-06-14", beto): 1,
        ("2031-06-15", ana): 3,
    }
    assert "mensagem" not in resumo


def test_so_conta_os_dias_pedidos_e_usa_o_horario_de_sao_paulo(
    config: Config, admin: Conn, pessoas: tuple[str, str]
) -> None:
    ana, _ = pessoas
    _gravar(admin, ana, "2031-06-12 23:59:59-03")  # fora: um dia antes do período
    _gravar(admin, ana, "2031-06-13 00:00:00-03")  # primeiro instante do primeiro dia
    _gravar(admin, ana, "2031-06-16 02:30:00+00")  # 23:30 do dia 15 em São Paulo
    _gravar(admin, ana, "2031-06-16 03:00:00+00")  # já é dia 16 em São Paulo: fora
    resumo = resumir(config, 3, AGORA)
    assert resumo["total"]["perguntas"] == 2
    assert [item["dia"] for item in resumo["por_dia"]] == ["2031-06-13", "2031-06-15"]


def test_resumo_nunca_traz_periodo_motivo_nem_ferramenta(
    config: Config, admin: Conn, pessoas: tuple[str, str]
) -> None:
    ana, _ = pessoas
    _gravar(admin, ana, "2031-06-15 09:00:00-03", periodo="periodo-secreto")
    _gravar(admin, ana, "2031-06-15 09:01:00-03", recusada=True)
    resumo = resumir(config, 1, AGORA)
    tudo = json.dumps(resumo, ensure_ascii=False) + formatar_texto(resumo)
    for proibido in ("periodo-secreto", "motivo-secreto", "resumo_do_periodo"):
        assert proibido not in tudo


def test_pergunta_real_entra_na_contagem_sem_vazar_os_dados(
    config: Config, pessoas: tuple[str, str]
) -> None:
    ana, _ = pessoas
    motor = Motor(config, carregar_sistema())
    pedido = Pedido("hoje", lambda ler: ({"ultima": ler.alcance().ultima_recebida.isoformat()}, 1))
    resposta = motor.executar(ana, "dono", "resumo_do_periodo", lambda _: pedido)
    assert resposta.ok
    motor.executar(ana, "operacao", "resumo_do_periodo", lambda _: pedido)
    resumo = resumir(config, 1)
    por_pessoa = {item["usuario"]: item for item in resumo["por_pessoa"]}
    assert por_pessoa[ana]["perguntas"] == 2
    assert por_pessoa[ana]["recusadas"] == 1
    texto = json.dumps(resumo, ensure_ascii=False) + formatar_texto(resumo)
    assert resposta.dados["ultima"] not in texto


def test_sem_dados_no_periodo_diz_isso_em_vez_de_dar_erro(config: Config) -> None:
    resumo = resumir(config, 30, AGORA)
    assert resumo["total"]["perguntas"] == 0
    assert resumo["por_pessoa"] == []
    assert resumo["por_dia"] == []
    assert "Nenhuma pergunta" in resumo["mensagem"]
    assert "Nenhuma pergunta" in formatar_texto(resumo)


def test_comando_em_texto_mostra_os_numeros(admin: Conn, pessoas: tuple[str, str]) -> None:
    ana, beto = pessoas
    _popular(admin, ana, beto)
    saida, erro = io.StringIO(), io.StringIO()
    codigo = relatorio_uso.main(
        ["--dias", "3"], saida=saida, erro=erro, env=_env_teste(), agora=AGORA
    )
    assert codigo == 0, erro.getvalue()
    texto = saida.getvalue()
    assert "Perguntas: 6" in texto
    assert "Recusadas: 2" in texto
    assert "Tempo médio das aceitas: 250 ms" in texto
    assert f"{ana}: 4 pergunta(s), 1 recusada(s)" in texto
    assert "2031-06-14: 2 pergunta(s)" in texto


def test_comando_em_json_e_valido(admin: Conn, pessoas: tuple[str, str]) -> None:
    ana, beto = pessoas
    _popular(admin, ana, beto)
    saida = io.StringIO()
    codigo = relatorio_uso.main(
        ["--dias", "3", "--json"], saida=saida, erro=io.StringIO(), env=_env_teste(), agora=AGORA
    )
    assert codigo == 0
    dados = json.loads(saida.getvalue())
    assert dados["total"]["perguntas"] == 6
    assert {item["usuario"] for item in dados["por_pessoa"]} == {ana, beto}


def test_comando_sem_dados_sai_com_sucesso_e_avisa() -> None:
    saida, erro = io.StringIO(), io.StringIO()
    codigo = relatorio_uso.main([], saida=saida, erro=erro, env=_env_teste(), agora=AGORA)
    assert codigo == 0
    assert "Nenhuma pergunta nos últimos 30 dia(s)" in saida.getvalue()
    assert erro.getvalue() == ""
    saida_json = io.StringIO()
    relatorio_uso.main(
        ["--json"], saida=saida_json, erro=io.StringIO(), env=_env_teste(), agora=AGORA
    )
    assert json.loads(saida_json.getvalue())["total"]["perguntas"] == 0


@pytest.mark.parametrize("dias", [0, -5, 3651])
def test_dias_fora_do_limite_explica(dias: int) -> None:
    erro = io.StringIO()
    codigo = relatorio_uso.main(
        ["--dias", str(dias)], saida=io.StringIO(), erro=erro, env=_env_teste()
    )
    assert codigo == 1
    assert "--dias" in erro.getvalue()
    with pytest.raises(ResumoError):
        resumir(None, dias)  # type: ignore[arg-type]


def test_sem_senha_do_relatorio_explica(config: Config) -> None:
    sem_senha = dataclasses.replace(config, relatorio_senha="")
    erro = io.StringIO()
    codigo = relatorio_uso.main(
        [],
        saida=io.StringIO(),
        erro=erro,
        env=_env_teste(MCP_RELATORIO_SENHA=""),
    )
    assert codigo == 1
    assert "MCP_RELATORIO_SENHA" in erro.getvalue()
    with pytest.raises(relatorio_uso.ConfigError, match="MCP_RELATORIO_SENHA"):
        resumir(sem_senha)


def test_banco_inalcancavel_explica_sem_mostrar_senha() -> None:
    saida, erro = io.StringIO(), io.StringIO()
    codigo = relatorio_uso.main(
        [], saida=saida, erro=erro, env=_env_teste(MCP_RELATORIO_SENHA="senha-errada-654321")
    )
    assert codigo == 1
    assert "atend_relatorio" in erro.getvalue()
    assert "senha-errada-654321" not in saida.getvalue() + erro.getvalue()


def test_python_m_mcp_atendimento_log_resumo_funciona_de_verdade(tmp_path: Path) -> None:
    resultado = subprocess.run(  # noqa: S603
        [sys.executable, "-m", "mcp_atendimento", "log", "resumo", "--dias", "1", "--json"],
        cwd=tmp_path,
        env={**os.environ, "PYTHONPATH": str(RAIZ / "src"), "MCP_DB_NOME": BANCO_TESTE},
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )
    assert resultado.returncode == 0, resultado.stderr
    assert json.loads(resultado.stdout)["periodo"]["dias"] == 1
    assert "Traceback" not in resultado.stderr
