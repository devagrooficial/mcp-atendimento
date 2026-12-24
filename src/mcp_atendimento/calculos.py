"""As contas do atendimento. Só datas e lados entram aqui: não há texto, nome nem telefone.

Sem dado, a resposta traz 'falta_dado' em vez de um número estimado.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from datetime import datetime, time, timedelta
from statistics import median
from typing import Any

from mcp_atendimento.exportar_log import FUSO
from mcp_atendimento.numeros import Alcance, Espera, Movimento
from mcp_atendimento.periodo import Periodo, percentual

MAX_LISTA = 50
SEM_RESPOSTA_HA_MUITO = timedelta(days=3)
DIAS = ("segunda", "terça", "quarta", "quinta", "sexta", "sábado", "domingo")
FAIXAS: tuple[tuple[str, int], ...] = (
    ("até 15 min", 15 * 60),
    ("de 15 min a 1 h", 3600),
    ("de 1 a 4 h", 4 * 3600),
    ("de 4 a 24 h", 86400),
    ("de 1 a 3 dias", 3 * 86400),
)
ULTIMA_FAIXA = "mais de 3 dias"

SEM_MENSAGENS = "Não há nenhuma mensagem guardada. Confira no painel se a ligação está recebendo."
SEM_CONVERSAS = "Não houve conversa neste período."
SEM_RESPOSTAS = (
    "A ligação com o WhatsApp ainda não trouxe nenhuma resposta enviada pela empresa. Sem isso não "
    "dá para saber quem já foi respondido nem quanto tempo levou."
)
COMO_CALCULA = {
    "conversas_pendentes": (
        "Está esperando quem mandou a última mensagem da conversa. A espera conta desde a primeira "
        "mensagem sem resposta que ainda está guardada. Reação, grupo e campanha não contam; "
        "mensagem que o cliente apagou continua contando. 'Cliente N' é um marcador: o nome e o "
        "telefone só aparecem no painel do dono."
    ),
    "resumo_do_periodo": (
        "Conversa é cada cliente que trocou mensagem com a empresa no período. Campanhas e avisos "
        "automáticos enviados não contam."
    ),
    "tempo_de_resposta": (
        "Conta da primeira mensagem sem resposta até a resposta seguinte da empresa, para esperas "
        "que começaram no período. Mediana: metade foi respondida em até esse tempo. Resposta "
        "automática do WhatsApp pode contar como resposta."
    ),
    "movimento_por_horario": (
        "Conta as mensagens recebidas de clientes, no horário de Brasília. A soma do período "
        "inteiro, e não a média por dia."
    ),
}


@dataclass(frozen=True)
class Atendimento:
    """O que o dono definiu no painel. Sem dias = horário não informado."""

    dias_de_guarda: int = 90
    dias: tuple[int, ...] = ()
    abre: time | None = None
    fecha: time | None = None

    @property
    def tem_horario(self) -> bool:
        return bool(self.dias) and self.abre is not None and self.fecha is not None

    def aberto(self, quando: datetime) -> bool:
        local = quando.astimezone(FUSO)
        if self.abre is None or self.fecha is None:
            return False
        return local.weekday() in self.dias and self.abre <= local.time() < self.fecha

    def segundos_abertos(self, inicio: datetime, fim: datetime) -> int:
        """Quanto do intervalo caiu dentro do horário de atendimento."""
        if self.abre is None or self.fecha is None:
            return 0
        inicio, fim = inicio.astimezone(FUSO), fim.astimezone(FUSO)
        dia, total = inicio.date(), 0.0
        while dia <= fim.date():
            if dia.weekday() in self.dias:
                de = max(inicio, datetime.combine(dia, self.abre, FUSO))
                ate = min(fim, datetime.combine(dia, self.fecha, FUSO))
                total += max(0.0, (ate - de).total_seconds())
            dia += timedelta(days=1)
        return int(total)


def avisos_do_alcance(alcance: Alcance) -> list[str]:
    """O que pode deixar a lista de espera maior do que é. Vale para o Claude e para o painel."""
    avisos = []
    recebida, resposta = alcance.ultima_recebida, alcance.ultima_resposta
    if recebida and resposta and recebida - resposta > SEM_RESPOSTA_HA_MUITO:
        avisos.append(
            f"A última resposta da empresa que chegou ao conector é de "
            f"{resposta.astimezone(FUSO):%d/%m/%Y}. Se a empresa respondeu depois disso, a ligação "
            "parou de trazer as respostas e há clientes contados como esperando sem estar."
        )
    if alcance.sem_classificar:
        avisos.append(
            f"{alcance.sem_classificar} mensagem(ns) enviada(s) por sistema ainda sem "
            "classificação da Meta: não contam como resposta."
        )
    return avisos


def duracao(segundos: float) -> dict[str, Any]:
    minutos = max(0, int(segundos // 60))
    dias, resto = divmod(minutos, 1440)
    horas, mins = divmod(resto, 60)
    if dias:
        texto = f"{dias} dia{'s' if dias > 1 else ''}" + (f" e {horas} h" if horas else "")
    elif horas:
        texto = f"{horas} h" + (f" {mins} min" if mins else "")
    else:
        texto = f"{mins} min" if mins else "menos de 1 min"
    return {"minutos": minutos, "texto": texto}


def _faixas(segundos: Iterable[float]) -> list[dict[str, Any]]:
    contagem: Counter[str] = Counter()
    for s in segundos:
        contagem[next((nome for nome, teto in FAIXAS if s <= teto), ULTIMA_FAIXA)] += 1
    return [{"faixa": n, "quantas": contagem[n]} for n in (*(f[0] for f in FAIXAS), ULTIMA_FAIXA)]


def _inicio(p: Periodo) -> datetime:
    return datetime.combine(p.de, time(), FUSO)


def _incompleto(p: Periodo, alcance: Alcance) -> dict[str, Any]:
    """Avisa quando o período pedido começa antes do que está guardado."""
    if alcance.primeira is None or alcance.primeira <= _inicio(p):
        return {}
    desde = alcance.primeira.astimezone(FUSO)
    return {
        "periodo_incompleto": "A mensagem mais antiga guardada é de "
        f"{desde:%d/%m/%Y %H:%M}. Antes disso não há dado."
    }


def pendentes(
    esperas: Sequence[Espera],
    alcance: Alcance,
    agora: datetime,
    *,
    minimo_minutos: int,
    limite: int,
    com_lista: bool,
) -> tuple[dict[str, Any], int]:
    if alcance.primeira is None:
        return {"falta_dado": SEM_MENSAGENS}, 0
    if alcance.ultima_resposta is None:
        return {"falta_dado": SEM_RESPOSTAS}, 0
    abertas = sorted(
        (e for e in esperas if e.respondida is None),
        key=lambda e: (e.desde, e.contato),
    )
    tempos = [(e, (agora - e.desde).total_seconds()) for e in abertas]
    tempos = [(e, s) for e, s in tempos if s >= minimo_minutos * 60]
    dados: dict[str, Any] = {
        "esperando": len(tempos),
        "por_faixa": _faixas(s for _, s in tempos),
    }
    if minimo_minutos:
        dados["espera_minima_minutos"] = minimo_minutos
    if tempos:
        dados["maior_espera"] = duracao(tempos[0][1])
    if com_lista:
        dados["lista"] = [
            {
                "cliente": f"Cliente {e.contato}",
                "esperando_ha": duracao(s),
                "mensagens_sem_resposta": e.mensagens,
            }
            for e, s in tempos[:limite]
        ]
        if len(tempos) > limite:
            dados["fora_da_lista"] = len(tempos) - limite
    return dados, len(tempos)


def _contar(movimento: Sequence[Movimento], com_respostas: bool) -> dict[str, Any]:
    recebidas = sum(m.do_cliente for m in movimento)
    return {
        "conversas": len({m.contato for m in movimento}),
        "mensagens_recebidas": recebidas,
        "mensagens_enviadas": len(movimento) - recebidas if com_respostas else None,
    }


def resumo(
    movimento: Sequence[Movimento],
    alcance: Alcance,
    periodo: Periodo,
    antes: tuple[Periodo, Sequence[Movimento]] | None,
) -> tuple[dict[str, Any], int]:
    if alcance.primeira is None:
        return {"falta_dado": SEM_MENSAGENS}, 0
    com_respostas = alcance.ultima_resposta is not None
    dados = {**_contar(movimento, com_respostas), **_incompleto(periodo, alcance)}
    if not movimento:
        dados["mensagem"] = SEM_CONVERSAS
    if not com_respostas:
        dados["falta_dado"] = SEM_RESPOSTAS
    if antes is not None:
        passado, lista = antes
        if alcance.primeira > _inicio(passado):
            dados["comparacao"] = {
                "periodo": passado.como_dict(),
                "falta_dado": "O período anterior não está todo guardado, então não comparei.",
            }
        else:
            velho = _contar(lista, com_respostas)
            dados["comparacao"] = {
                "periodo": passado.como_dict(),
                **velho,
                "variacao": {
                    c: percentual(dados[c] - velho[c], velho[c])
                    for c in velho
                    if velho[c] is not None
                },
            }
    return dados, len(movimento)


def tempo_de_resposta(
    esperas: Sequence[Espera], alcance: Alcance, periodo: Periodo, atendimento: Atendimento
) -> tuple[dict[str, Any], int]:
    if alcance.primeira is None:
        return {"falta_dado": SEM_MENSAGENS}, 0
    if alcance.ultima_resposta is None:
        return {"falta_dado": SEM_RESPOSTAS}, 0
    dados: dict[str, Any] = {"esperas": len(esperas), **_incompleto(periodo, alcance)}
    if not esperas:
        return {**dados, "mensagem": SEM_CONVERSAS}, 0
    prontas = [(e.desde, e.respondida) for e in esperas if e.respondida is not None]
    dados |= {"respondidas": len(prontas), "ainda_sem_resposta": len(esperas) - len(prontas)}
    if not prontas:
        return {**dados, "falta_dado": "Nenhuma dessas esperas foi respondida ainda."}, len(esperas)
    corridos = [(fim - inicio).total_seconds() for inicio, fim in prontas]
    dados["mediana"] = duracao(median(corridos))
    dados["maior"] = duracao(max(corridos))
    dados["por_faixa"] = _faixas(corridos)
    if atendimento.tem_horario:
        dados["mediana_no_horario_de_atendimento"] = duracao(
            median(atendimento.segundos_abertos(i, f) for i, f in prontas)
        )
    else:
        dados["horario_de_atendimento"] = (
            "Não informado no painel: o tempo conta noite, fim de semana e feriado."
        )
    return dados, len(esperas)


def movimento_por_horario(
    movimento: Sequence[Movimento], alcance: Alcance, periodo: Periodo, atendimento: Atendimento
) -> tuple[dict[str, Any], int]:
    if alcance.primeira is None:
        return {"falta_dado": SEM_MENSAGENS}, 0
    quandos = [m.quando.astimezone(FUSO) for m in movimento if m.do_cliente]
    dados: dict[str, Any] = {"mensagens_recebidas": len(quandos), **_incompleto(periodo, alcance)}
    if not quandos:
        return {**dados, "mensagem": SEM_CONVERSAS}, 0

    def por(chave: Callable[[datetime], int], nomes: Sequence[str]) -> list[dict[str, Any]]:
        contagem = Counter(chave(q) for q in quandos)
        return [{"quando": nome, "mensagens": contagem[n]} for n, nome in enumerate(nomes)]

    dados["por_hora"] = por(lambda q: q.hour, [f"{h:02d}h" for h in range(24)])
    dados["por_dia_da_semana"] = por(lambda q: q.weekday(), DIAS)
    for chave in ("por_hora", "por_dia_da_semana"):
        topo = max(i["mensagens"] for i in dados[chave])
        dados[f"pico_{chave}"] = [i["quando"] for i in dados[chave] if i["mensagens"] == topo]
    if atendimento.tem_horario:
        dados["fora_do_horario_de_atendimento"] = sum(not atendimento.aberto(q) for q in quandos)
    return dados, len(quandos)
