"""A ligação com o WhatsApp e as regras da empresa: cifra, recusa, troca, desligar e permissões."""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from dataclasses import replace
from datetime import time

import psycopg
import pytest
from cryptography.fernet import Fernet

from mcp_atendimento.banco import ROLES
from mcp_atendimento.calculos import Atendimento
from mcp_atendimento.cofre import MAX_REGRAS, Cofre, CofreError, SemLigacaoError
from mcp_atendimento.config import Config, ConfigError

Conn = psycopg.Connection[tuple[object, ...]]
CHAVE = "FICTICIA-segredo-que-nao-pode-vazar"
CAMPOS = {"numero_id": "100000000000009", "segredo_do_app": CHAVE}


@pytest.fixture
def cfg(config: Config, admin: Conn) -> Iterator[Config]:
    """Cada teste usa uma empresa própria, para não mexer na ligação dos outros."""
    nome = f"cofre-{uuid.uuid4().hex[:8]}"
    yield replace(config, sistema=nome)
    admin.execute("delete from mcp_config.ligacao where sistema = %s", (nome,))
    admin.execute("delete from mcp_config.atendimento where sistema = %s", (nome,))
    admin.execute("delete from mcp_config.regras where sistema = %s", (nome,))
    admin.commit()


@pytest.fixture
def cofre(cfg: Config) -> Cofre:
    return Cofre(cfg)


def test_a_credencial_fica_cifrada_e_abre_so_na_hora_de_ler(
    cfg: Config, cofre: Cofre, admin: Conn
) -> None:
    with pytest.raises(SemLigacaoError):
        cofre.abrir()
    cofre.ligar("ficticia", CAMPOS, 7)
    linha = admin.execute(
        "select l::text, credencial_cifrada from mcp_config.ligacao l where sistema = %s",
        (cfg.sistema,),
    ).fetchone()
    assert linha is not None and CHAVE not in str(linha[0])
    assert CHAVE in Fernet(cfg.chave_ligacao).decrypt(str(linha[1])).decode()
    assert CHAVE not in repr(cofre.ligacao()) and cfg.chave_ligacao not in repr(cfg)
    aberta = cofre.abrir()
    assert aberta.credencial == CAMPOS and len(aberta.codigo_de_verificacao) == 40
    assert CHAVE not in repr(aberta) and aberta.codigo_de_verificacao not in repr(aberta)
    # O número também não fica legível: só um código dele, para separar as conversas.
    assert CAMPOS["numero_id"] not in str(linha[0])


def test_credencial_recusada_nao_troca_a_que_ja_valia(cofre: Cofre) -> None:
    with pytest.raises(CofreError) as erro:
        cofre.ligar("ficticia", {**CAMPOS, "segredo_do_app": "chave-errada-123"}, 7)
    assert "chave-errada" not in str(erro.value) and cofre.ligacao() is None
    cofre.ligar("ficticia", CAMPOS, 7)
    antes = cofre.ligacao()
    with pytest.raises(CofreError):
        cofre.ligar("ficticia", {**CAMPOS, "segredo_do_app": "chave-errada-123"}, 7)
    assert cofre.ligacao() == antes


@pytest.mark.parametrize("chave", ["", "   ", "FICTICIA-" + "x" * 1000, "FICTICIA-\x00"])
def test_campo_vazio_grande_ou_estranho_e_recusado(cofre: Cofre, chave: str) -> None:
    with pytest.raises(CofreError, match="Preencha"):
        cofre.ligar("ficticia", {**CAMPOS, "segredo_do_app": chave}, 7)


def test_ligacao_fora_da_lista_e_recusado_e_o_ficticio_so_entra_se_pedido(
    cfg: Config, cofre: Cofre
) -> None:
    with pytest.raises(CofreError, match="lista"):
        cofre.ligar("outro", CAMPOS, 7)
    cofre.ligar("ficticia", CAMPOS, 7)
    sem = Cofre(replace(cfg, ligacao_ficticia=False))
    assert set(sem.tipos) == {"meta"}
    with pytest.raises(SemLigacaoError):
        sem.abrir()


def test_trocar_e_desligar_mudam_a_versao_e_apagam_a_credencial(
    cfg: Config, cofre: Cofre, admin: Conn
) -> None:
    cofre.ligar("ficticia", CAMPOS, 7)
    cofre.ligar("ficticia", {**CAMPOS, "segredo_do_app": CHAVE + "2"}, 7)
    ligacao = cofre.ligacao()
    assert ligacao is not None and ligacao.versao == 2
    assert cofre.desligar() is True and cofre.desligar() is False
    assert cofre.ligacao() is None
    linha = admin.execute(
        "select credencial_cifrada, versao from mcp_config.ligacao where sistema = %s",
        (cfg.sistema,),
    ).fetchone()
    assert linha == (None, 3)


def test_se_a_chave_do_env_mudar_a_credencial_nao_abre(cfg: Config, cofre: Cofre) -> None:
    cofre.ligar("ficticia", CAMPOS, 7)
    outra = Cofre(replace(cfg, chave_ligacao=Fernet.generate_key().decode()))
    with pytest.raises(CofreError):
        outra.abrir()


@pytest.mark.parametrize("chave", ["", "curta", "ç" * 44])
def test_sem_chave_valida_o_conector_nao_sobe(config: Config, chave: str) -> None:
    with pytest.raises(ConfigError, match="MCP_CHAVE_LIGACAO"):
        Cofre(replace(config, chave_ligacao=chave))
    with pytest.raises(ConfigError, match="MCP_CONFIG_SENHA"):
        Cofre(replace(config, config_senha=""))


def test_as_tres_chaves_precisam_ser_diferentes(config: Config) -> None:
    for campo in ("chave_totp", "chave_contatos"):
        with pytest.raises(ConfigError, match="diferentes"):
            Cofre(replace(config, **{campo: config.chave_ligacao}))


# --- regras da empresa ---


def test_regra_e_criada_mudada_e_retirada_sem_apagar_o_historico(
    cfg: Config, cofre: Cofre, admin: Conn
) -> None:
    cofre.salvar_regra(None, "  Vendas   da matriz ", "Não conte.\r\nSão transferências.", 7)
    (regra,) = cofre.regras()
    assert (regra.titulo, regra.texto) == ("Vendas da matriz", "Não conte.\nSão transferências.")
    cofre.salvar_regra(regra.id, "Matriz", "Conte à parte.", 7)
    assert [(r.titulo, r.texto) for r in cofre.regras()] == [("Matriz", "Conte à parte.")]
    cofre.retirar_regra(regra.id, 7)
    assert cofre.regras() == []
    guardada = admin.execute(
        "select ativa from mcp_config.regras where sistema = %s", (cfg.sistema,)
    ).fetchall()
    assert guardada == [(False,)]
    for acao in (
        lambda: cofre.retirar_regra(regra.id, 7),
        lambda: cofre.salvar_regra(regra.id, "a", "b", 7),
    ):
        with pytest.raises(CofreError, match="não existe mais"):
            acao()


def test_regra_de_outra_empresa_nao_e_vista_nem_mudada(cfg: Config, cofre: Cofre) -> None:
    cofre.salvar_regra(None, "Minha", "Texto", 7)
    (regra,) = cofre.regras()
    vizinho = Cofre(replace(cfg, sistema=cfg.sistema + "-b"))
    assert vizinho.regras() == []
    with pytest.raises(CofreError):
        vizinho.salvar_regra(regra.id, "Invadida", "x", 8)
    with pytest.raises(CofreError):
        vizinho.retirar_regra(regra.id, 8)
    assert cofre.regras()[0].titulo == "Minha"


@pytest.mark.parametrize(
    ("titulo", "texto"),
    [("", "x"), ("x" * 121, "x"), ("a\x00b", "x"), ("a", ""), ("a", "x" * 2001)],
)
def test_regra_vazia_ou_grande_demais_e_recusada(cofre: Cofre, titulo: str, texto: str) -> None:
    with pytest.raises(CofreError):
        cofre.salvar_regra(None, titulo, texto, 7)


def test_ha_um_limite_de_regras(cofre: Cofre) -> None:
    for n in range(MAX_REGRAS):
        cofre.salvar_regra(None, f"Regra {n:02d}", "x", 7)
    with pytest.raises(CofreError, match="limite"):
        cofre.salvar_regra(None, "Mais uma", "x", 7)


def test_o_token_da_meta_serve_para_conferir_e_nao_e_guardado(cfg: Config) -> None:
    cofre, conferidos = Cofre(cfg), []
    cofre.tipos["meta"] = replace(cofre.tipos["meta"], conferir=conferidos.append)
    campos = {
        "numero_id": "100000000000009",
        "token": "EAA" + "x" * 40,
        "segredo_do_app": "0a" * 16,
    }
    cofre.ligar("meta", campos, 7)
    assert conferidos == [campos]
    assert set(cofre.abrir().credencial) == {"numero_id", "segredo_do_app"}


# --- horário e prazo de guarda ---


def test_horario_e_prazo_sao_salvos_e_o_padrao_e_90_dias(cofre: Cofre) -> None:
    assert cofre.atendimento() == Atendimento(90)
    cofre.salvar_atendimento("30", [4, 0, 0], "08:00", "18:00", 7)
    assert cofre.atendimento() == Atendimento(30, (0, 4), time(8), time(18))
    cofre.salvar_atendimento("45", [], "", "", 7)
    assert cofre.atendimento() == Atendimento(45)


@pytest.mark.parametrize(
    ("guarda", "dias", "abre", "fecha"),
    [
        ("0", [], "", ""),
        ("366", [], "", ""),
        ("", [], "", ""),
        ("٣٠", [], "", ""),
        ("-5", [], "", ""),
        ("90", [1], "", ""),
        ("90", [], "08:00", "18:00"),
        ("90", [1], "18:00", "08:00"),
        ("90", [1], "08:00", "08:00"),
        ("90", [1], "25:00", "26:00"),
        ("90", [1], "08:00+03:00", "18:00"),
    ],
)
def test_horario_ou_prazo_errado_nao_muda_nada(
    cofre: Cofre, guarda: str, dias: list[int], abre: str, fecha: str
) -> None:
    with pytest.raises(CofreError):
        cofre.salvar_atendimento(guarda, dias, abre, fecha, 7)
    assert cofre.atendimento() == Atendimento()


# --- permissões do banco ---


def test_so_a_role_da_configuracao_entra_na_configuracao(admin: Conn) -> None:
    def pode(role: str, tabela: str, acao: str) -> bool:
        linha = admin.execute(
            "select has_table_privilege(%s, %s, %s)", (role, tabela, acao)
        ).fetchone()
        return bool(linha and linha[0])

    for tabela in ("mcp_config.ligacao", "mcp_config.regras", "mcp_config.atendimento"):
        for role in ROLES:
            if role == "atend_config":
                continue
            for acao in ("select", "insert", "update", "delete"):
                assert not pode(role, tabela, acao), (role, tabela, acao)
        assert [pode("atend_config", tabela, a) for a in ("select", "insert", "update")] == [
            True
        ] * 3
        assert not pode("atend_config", tabela, "delete")
        assert not pode("atend_config", tabela, "truncate")
    for tabela in ("mcp_log.consultas", "mcp_auth.usuarios", "mcp_conversas.contatos"):
        assert not pode("atend_config", tabela, "select")
