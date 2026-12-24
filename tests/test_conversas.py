"""O que fica no banco: cifra, repetidas, mudança de telefone, prazo, apagar e permissões."""

from __future__ import annotations

import threading
import time
import uuid
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import UTC, datetime, timedelta

import psycopg
import pytest

from mcp_atendimento import conversas as modulo
from mcp_atendimento.avisos import Contato, Lado, Mensagem, Troca
from mcp_atendimento.banco import ROLES
from mcp_atendimento.config import Config, ConfigError
from mcp_atendimento.conversas import Conversas, canonico, ligar_limpeza, telefones_possiveis
from mcp_atendimento.numeros import Numeros

Conn = psycopg.Connection[tuple[object, ...]]
N = "a" * 64
ANA = Contato("BR.ana", "5500900000001", "Ana Fictício")


@pytest.fixture
def cfg(config: Config, admin: Conn) -> Iterator[Config]:
    nome = f"conv-{uuid.uuid4().hex[:8]}"
    yield replace(config, sistema=nome)
    admin.execute("delete from mcp_conversas.contatos where sistema = %s", (nome,))
    admin.execute("delete from mcp_conversas.apagados where sistema = %s", (nome,))
    admin.commit()


@pytest.fixture
def conversas(cfg: Config) -> Conversas:
    return Conversas(cfg)


def _quando(minutos: float) -> datetime:
    return datetime.fromtimestamp(int(time.time()), UTC) - timedelta(minutes=minutos)


def _m(
    ident: str,
    minutos: float,
    lado: Lado,
    c: Contato = ANA,
    nova: bool = True,
    recibo: bool = False,
) -> Mensagem:
    return Mensagem(ident, _quando(minutos), lado, c, nova, recibo)


def _apagar(conversas: Conversas, quem: str) -> int:
    achados, _ = conversas.procurar(quem)
    return sum(conversas.apagar_contato(a.contato) for a in achados)


def _linhas(admin: Conn, cfg: Config) -> list[tuple[object, ...]]:
    linhas = admin.execute(
        "select m.lado from mcp_conversas.mensagens m join mcp_conversas.contatos c "
        "on c.id = m.contato_id where c.sistema = %s order by m.quando",
        (cfg.sistema,),
    ).fetchall()
    admin.commit()
    return linhas


def _contatos(admin: Conn, cfg: Config) -> int:
    (n,) = admin.execute(
        "select count(*) from mcp_conversas.contatos where sistema = %s", (cfg.sistema,)
    ).fetchone() or (0,)
    admin.commit()
    return int(str(n))


def test_nada_legivel_fica_no_banco(cfg: Config, conversas: Conversas, admin: Conn) -> None:
    conversas.guardar(N, [_m("wamid.1", 5, "cliente")], 90)
    tudo = str(
        admin.execute(
            "select c::text, m::text from mcp_conversas.contatos c "
            "join mcp_conversas.mensagens m on m.contato_id = c.id where sistema = %s",
            (cfg.sistema,),
        ).fetchall()
    )
    for proibido in ("Ana", "900000001", "BR.ana", "wamid"):
        assert proibido not in tudo


def test_nao_existe_coluna_para_texto(admin: Conn) -> None:
    colunas = admin.execute(
        "select column_name from information_schema.columns "
        "where table_schema = 'mcp_conversas' and table_name = 'mensagens' order by 1"
    ).fetchall()
    assert [c[0] for c in colunas] == ["contato_id", "id_hash", "lado", "quando"]


def test_repetida_conta_uma_vez_e_fora_de_ordem_nao_atrapalha(
    cfg: Config, conversas: Conversas, admin: Conn
) -> None:
    conversas.guardar(N, [_m("e1", 5, "empresa")], 90)
    conversas.guardar(N, [_m("c1", 10, "cliente"), _m("c1", 10, "cliente")], 90)
    conversas.guardar(N, [_m("c1", 10, "cliente")], 90)
    assert _linhas(admin, cfg) == [("cliente",), ("empresa",)]
    lista, total, alcance = conversas.esperando(N, 90)
    assert (lista, total) == ([], 0) and alcance.ultima_resposta is not None


def test_quem_espera_conta_desde_a_primeira_sem_resposta(conversas: Conversas) -> None:
    itens = [
        _m("c1", 60, "cliente"),
        _m("e1", 50, "empresa"),
        _m("c2", 40, "cliente"),
        _m("c3", 30, "cliente"),
        _m("camp", 20, "outro"),
        _m("x", 10, "falhou"),
        _m("y", 5, "indefinido"),
    ]
    conversas.guardar(N, itens, 90)
    (e,), total, tem = conversas.esperando(N, 90)
    assert (e.nome, e.telefone, e.mensagens) == ("Ana Fictício", "5500900000001", 2)
    assert e.desde == itens[2].quando and total == 1 and tem.sem_classificar == 1


def test_classificacao_que_chega_depois_vale_e_falha_vence(
    cfg: Config, conversas: Conversas, admin: Conn
) -> None:
    conversas.guardar(N, [_m("a", 9, "indefinido"), _m("b", 8, "indefinido")], 90)
    conversas.guardar(N, [_m("a", 7, "empresa", nova=False), _m("b", 7, "falhou")], 90)
    conversas.guardar(N, [_m("b", 6, "empresa"), _m("a", 6, "outro")], 90)
    assert _linhas(admin, cfg) == [("empresa",), ("falhou",)]


def test_recibo_de_leitura_nao_recria_contato_apagado(
    cfg: Config, conversas: Conversas, admin: Conn
) -> None:
    conversas.guardar(N, [_m("a", 9, "indefinido")], 90)
    assert _apagar(conversas, "(00) 90000-0001") == 1
    conversas.guardar(N, [_m("a", 1, "empresa", nova=False)], 90)
    assert _contatos(admin, cfg) == 0


def test_contato_apagado_nao_volta_por_reenvio_nem_por_entrega_atrasada(
    cfg: Config, conversas: Conversas, admin: Conn
) -> None:
    conversas.guardar(N, [_m("a", 9, "cliente"), _m("b", 8, "indefinido")], 90)
    assert _apagar(conversas, "(00) 90000-0001") == 1
    so_usuario, so_telefone = Contato("BR.ana", None), Contato(None, "5500900000001")
    conversas.guardar(
        N,
        [
            _m("a", 9, "cliente"),
            _m("a2", 7, "cliente", so_usuario),
            _m("b2", 6, "empresa", so_telefone),
            # Entregue agora (o celular estava desligado), mas enviada antes do pedido.
            _m("b", -1, "empresa", so_telefone, recibo=True),
            _m("b", -1, "falhou", so_usuario, recibo=True),
        ],
        90,
    )
    assert _contatos(admin, cfg) == 0
    # Se a pessoa escrever de novo, volta a existir.
    conversas.guardar(N, [_m("novo", -1, "cliente")], 90)
    assert _contatos(admin, cfg) == 1
    marcas = admin.execute(
        "select a::text from mcp_conversas.apagados a where sistema = %s", (cfg.sistema,)
    ).fetchall()
    assert len(marcas) == 2 and "ana" not in str(marcas) and "90000" not in str(marcas)


def test_marca_de_quem_saiu_some_depois_de_31_dias(
    cfg: Config, conversas: Conversas, admin: Conn
) -> None:
    conversas.guardar(N, [_m("a", 9, "cliente")], 90)
    _apagar(conversas, "Ana")
    conversas.limpar(90)
    consulta = "select count(*) from mcp_conversas.apagados where sistema = %s"
    assert admin.execute(consulta, (cfg.sistema,)).fetchone() == (2,)
    Conversas(cfg, lambda: time.time() + 32 * 86400).limpar(90)
    assert admin.execute(consulta, (cfg.sistema,)).fetchone() == (0,)


def test_apagar_leva_a_pessoa_em_todos_os_numeros_da_empresa(
    cfg: Config, conversas: Conversas, admin: Conn
) -> None:
    conversas.guardar(N, [_m("a", 9, "cliente")], 90)
    conversas.guardar("b" * 64, [_m("b", 8, "cliente")], 90)
    conversas.guardar(N, [_m("c", 8, "cliente", Contato("BR.bia", "5500900000002", "Bia"))], 90)
    achados, _ = conversas.procurar("ana")
    assert len(achados) == 2 and conversas.apagar_contato(achados[0].contato) == 2
    assert _contatos(admin, cfg) == 1


def test_mesma_pessoa_com_telefone_ou_so_com_user_id_vira_um_contato(
    cfg: Config, conversas: Conversas, admin: Conn
) -> None:
    conversas.guardar(N, [_m("e", 9, "empresa", Contato(None, "5500900000001"))], 90)
    conversas.guardar(N, [_m("c", 8, "cliente", Contato("BR.ana", None))], 90)
    assert _contatos(admin, cfg) == 2
    conversas.guardar(N, [_m("c2", 7, "cliente")], 90)
    assert _contatos(admin, cfg) == 1 and len(_linhas(admin, cfg)) == 3


def test_numero_reaproveitado_por_outra_pessoa_nao_mistura(
    cfg: Config, conversas: Conversas, admin: Conn
) -> None:
    conversas.guardar(N, [_m("a", 9, "cliente")], 90)
    conversas.guardar(N, [_m("b", 8, "cliente", Contato("BR.bia", "5500900000001", "Bia"))], 90)
    lista, total, _ = conversas.esperando(N, 90)
    assert total == 2
    assert {(e.nome, e.telefone) for e in lista} == {
        ("Ana Fictício", ""),
        ("Bia", "5500900000001"),
    }


def test_troca_de_telefone_mantem_o_contato(cfg: Config, conversas: Conversas, admin: Conn) -> None:
    novo = Contato("BR.ana2", "5500900000002")
    conversas.guardar(N, [_m("a", 9, "cliente"), Troca(ANA, novo)], 90)
    conversas.guardar(N, [_m("b", 8, "cliente", novo)], 90)
    (e,), _, _ = conversas.esperando(N, 90)
    assert (e.telefone, e.mensagens, _contatos(admin, cfg)) == ("5500900000002", 2, 1)


def test_prazo_vale_na_leitura_e_a_limpeza_apaga(
    cfg: Config, conversas: Conversas, admin: Conn
) -> None:
    conversas.guardar(N, [_m("a", 60 * 24 * 40, "cliente"), _m("x", 60 * 24 * 95, "cliente")], 90)
    assert len(_linhas(admin, cfg)) == 1  # a de 95 dias nem entra
    assert conversas.esperando(N, 30)[1] == 0 and len(_linhas(admin, cfg)) == 1
    assert conversas.limpar(30) == 1
    assert _linhas(admin, cfg) == [] and _contatos(admin, cfg) == 0


def test_mensagem_do_futuro_nao_entra(cfg: Config, conversas: Conversas, admin: Conn) -> None:
    conversas.guardar(N, [_m("a", -60, "cliente")], 90)
    assert _linhas(admin, cfg) == []


def test_limpeza_e_apagar_nao_tocam_em_outra_empresa(
    cfg: Config, conversas: Conversas, admin: Conn
) -> None:
    vizinha = Conversas(replace(cfg, sistema=cfg.sistema + "-b"))
    try:
        vizinha.guardar(N, [_m("a", 60 * 24 * 40, "cliente")], 90)
        (e,), _, _ = vizinha.esperando(N, 90)
        conversas.limpar(1)
        assert _apagar(conversas, "5500900000001") == 0
        assert conversas.apagar_contato(e.contato) == 0
        assert conversas.procurar(f"Cliente {e.contato}") == ([], False)
        assert _apagar(vizinha, f"cliente {e.contato}") == 1
    finally:
        _apagar(vizinha, "5500900000001")


@pytest.mark.parametrize("digitado", ["", "a", "123", "Cliente", "Cliente -1", "%", "9" * 30])
def test_procura_vaga_nao_acha_ninguem(conversas: Conversas, digitado: str) -> None:
    conversas.guardar(N, [_m("a", 9, "cliente")], 90)
    assert conversas.procurar(digitado) == ([], False)


def test_procura_por_nome_telefone_ou_marcador(conversas: Conversas) -> None:
    conversas.guardar(N, [_m("a", 9, "cliente"), _m("e", 8, "empresa")], 90)
    (a,), _ = conversas.procurar("ana fic")  # já respondida: fora da lista de espera, mas achada
    for quem in ("(00) 90000-0001", "+55 00 90000-0001", f"CLIENTE  {a.contato}"):
        assert conversas.procurar(quem) == ([a], False)


def test_nono_digito_vale_dos_dois_jeitos_so_para_celular(
    cfg: Config, conversas: Conversas, admin: Conn
) -> None:
    assert canonico("5511987654321") == canonico("551187654321") == "551187654321"
    assert canonico("551133334444") == "551133334444"
    assert canonico("5511933334444") == "5511933334444"  # não é o fixo 3333-4444 de outra pessoa
    assert canonico("12025550100") == "12025550100"
    assert telefones_possiveis("(11) 98765-4321") == ("11987654321", "551187654321")
    com, sem = Contato(None, "5511987654321"), Contato(None, "551187654321")
    conversas.guardar(N, [_m("c", 9, "cliente", sem), _m("e", 8, "empresa", com)], 90)
    assert _contatos(admin, cfg) == 1 and conversas.esperando(N, 90)[1] == 0


BIA = Contato("BR.bia", "5500900000001", "Bia")


def test_troca_atrasada_nao_mexe_em_quem_tem_o_numero_hoje(conversas: Conversas) -> None:
    conversas.guardar(N, [_m("b", 5, "cliente", BIA)], 90)
    depois = Contato("BR.ana2", "5500900000002")
    conversas.guardar(N, [Troca(Contato("BR.ana", "5500900000001"), depois)], 90)
    (e,), _, _ = conversas.esperando(N, 90)
    assert (e.nome, e.telefone) == ("Bia", "5500900000001")


def test_aviso_velho_nao_tira_o_numero_nem_troca_o_nome(conversas: Conversas) -> None:
    conversas.guardar(N, [_m("b", 5, "cliente", BIA)], 90)
    conversas.guardar(N, [_m("a", 60, "cliente")], 90)
    velho = Contato("BR.bia", "5500900000077", "Nome Velho")
    conversas.guardar(N, [_m("b0", 90, "cliente", velho)], 90)
    lista, _, _ = conversas.esperando(N, 90)
    assert {(e.nome, e.telefone) for e in lista} == {
        ("Bia", "5500900000001"),
        ("Ana Fictício", ""),
    }


def test_mensagem_do_numero_novo_antes_do_aviso_de_troca(conversas: Conversas) -> None:
    novo = Contato("BR.ana2", "5500900000002", "Ana Fictício")
    conversas.guardar(N, [_m("a", 9, "cliente"), _m("b", 5, "empresa", novo)], 90)
    assert conversas.esperando(N, 90)[1] == 1
    conversas.guardar(N, [Troca(ANA, novo)], 90)
    assert conversas.esperando(N, 90)[1] == 0


def test_receber_limpar_e_apagar_ao_mesmo_tempo(
    cfg: Config, conversas: Conversas, admin: Conn
) -> None:
    pessoas = [Contato(f"BR.{n}", f"55009000002{n:02d}", "Zé Fictício") for n in range(8)]

    def receber(n: int) -> None:
        conversas.guardar(N, [_m(f"{n}-{i}", 5, "cliente", p) for i, p in enumerate(pessoas)], 90)

    def apagar(_: int) -> None:
        conversas.limpar(90)
        _apagar(conversas, "Zé")

    with ThreadPoolExecutor(6) as fila:
        for feito in [fila.submit(f, n) for n in range(6) for f in (receber, apagar)]:
            feito.result()
    _apagar(conversas, "Zé")
    receber(99)  # tudo isto é de antes do pedido: ninguém volta
    assert _contatos(admin, cfg) == 0


def test_limpeza_em_lotes_apaga_tudo(
    cfg: Config, conversas: Conversas, admin: Conn, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(modulo, "LOTE_DA_LIMPEZA", 3)
    conversas.guardar(N, [_m(str(n), 60 * 24 * 40 + n, "cliente") for n in range(10)], 90)
    assert conversas.limpar(30) == 10 and _contatos(admin, cfg) == 0


def test_limpeza_automatica_continua_depois_de_um_erro(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(modulo, "INTERVALO_DA_LIMPEZA", 0.01)
    vezes: list[int] = []
    parar = threading.Event()

    class Falsa:
        def limpar(self, dias: int) -> None:
            vezes.append(dias)
            if len(vezes) == 1:
                raise psycopg.OperationalError("caiu")
            parar.set()

    fio = ligar_limpeza(Falsa(), lambda: 90, parar)  # type: ignore[arg-type]
    fio.join(timeout=5)
    assert vezes == [90, 90] and not fio.is_alive()


def test_o_leitor_de_numeros_faz_as_mesmas_contas(cfg: Config, conversas: Conversas) -> None:
    itens = [
        _m("e0", 100, "empresa"),
        _m("c1", 60, "cliente"),
        _m("c2", 55, "cliente"),
        _m("e1", 50, "empresa"),
        _m("e2", 45, "empresa"),
        _m("c3", 40, "cliente"),
        _m("z", 3, "indefinido"),
    ]
    conversas.guardar(N, itens, 90)
    numeros, corte = Numeros(cfg), _quando(60 * 24 * 90)
    alcance = numeros.alcance(N, corte)
    assert (
        alcance.primeira,
        alcance.ultima_recebida,
        alcance.ultima_resposta,
        alcance.sem_classificar,
    ) == (
        itens[0].quando,
        itens[5].quando,
        itens[4].quando,
        1,
    )
    esperas = sorted(numeros.esperas(N, corte, corte, _quando(-10)), key=lambda e: e.desde)
    assert [(e.desde, e.respondida, e.mensagens) for e in esperas] == [
        (itens[1].quando, itens[3].quando, 2),
        (itens[5].quando, None, 1),
    ]
    (aberta,) = numeros.esperas(N, corte, corte, _quando(-10), so_abertas=True)
    assert aberta.desde == itens[5].quando
    # Pede só o fim: a espera que começou antes não aparece pela metade.
    (so,) = numeros.esperas(N, corte, _quando(57), _quando(-10))
    assert so.desde == itens[5].quando
    assert len(numeros.movimento(N, corte, corte, _quando(-10))) == 6
    assert numeros.alcance("b" * 64, corte).primeira is None


def test_no_mesmo_segundo_a_resposta_vem_depois(cfg: Config, conversas: Conversas) -> None:
    quando = _quando(5)
    conversas.guardar(
        N, [Mensagem("e", quando, "empresa", ANA), Mensagem("c", quando, "cliente", ANA)], 90
    )
    assert conversas.esperando(N, 90)[1] == 0
    corte = _quando(9999)
    (e,) = Numeros(cfg).esperas(N, corte, corte, _quando(-10))
    assert e.respondida == quando


def test_quem_responde_ao_claude_nao_enxerga_contato(cfg: Config, admin: Conn) -> None:
    def pode(role: str, coluna: str) -> bool:
        linha = admin.execute(
            "select has_column_privilege(%s, 'mcp_conversas.contatos', %s, 'select')",
            (role, coluna),
        ).fetchone()
        return bool(linha and linha[0])

    secretas = ("nome_cifrado", "telefone_cifrado", "telefone_hash", "usuario_hash")
    for role in ROLES:
        for coluna in secretas:
            assert pode(role, coluna) is (role == "atend_conversas"), (role, coluna)
    with psycopg.connect(
        host="localhost",
        port=cfg.pg_port,
        dbname=cfg.pg_database,
        user=cfg.numeros_usuario,
        password=cfg.numeros_senha,
    ) as conn:
        for comando in (
            "select * from mcp_conversas.contatos",
            "select id_hash from mcp_conversas.mensagens",
            "delete from mcp_conversas.mensagens",
            "select * from mcp_config.ligacao",
        ):
            # A role também é só de leitura: o DELETE pode parar por um motivo ou pelo outro.
            with pytest.raises(
                (psycopg.errors.InsufficientPrivilege, psycopg.errors.ReadOnlySqlTransaction)
            ):
                conn.execute(comando)  # type: ignore[arg-type]
            conn.rollback()


def test_sem_chave_ou_senha_nao_sobe(config: Config) -> None:
    with pytest.raises(ConfigError, match="MCP_CHAVE_CONTATOS"):
        Conversas(replace(config, chave_contatos=""))
    with pytest.raises(ConfigError, match="MCP_CONVERSAS_SENHA"):
        Conversas(replace(config, conversas_senha=""))
    with pytest.raises(ConfigError, match="MCP_NUMEROS_SENHA"):
        Numeros(replace(config, numeros_senha=""))
