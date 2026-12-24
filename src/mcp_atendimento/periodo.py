"""Períodos de datas e percentuais calculados só com inteiros."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import date, timedelta
from typing import Any

MAX_DIAS = 366
_DATA = re.compile(r"\d{4}-\d{2}-\d{2}")


class ParametroError(Exception):
    """Pedido inválido, com mensagem que a pessoa pode ler. Nunca repete o que foi digitado."""


def dividir(total: int, partes: int) -> int:
    """Divisão arredondada para o inteiro mais próximo (meio sobe)."""
    if partes <= 0:
        raise ValueError("Só dá para dividir por número positivo.")
    return (2 * total + partes) // (2 * partes)


def percentual(parte: int, total: int) -> str | None:
    """'12,3%', calculado só com inteiros. None se não há base para comparar."""
    if total <= 0:
        return None
    decimos = dividir(parte * 1000, total)
    sinal = "-" if decimos < 0 else ""
    inteiro, resto = divmod(abs(decimos), 10)
    return f"{sinal}{inteiro},{resto}%"


@dataclass(frozen=True)
class Periodo:
    de: date
    ate: date

    @property
    def dias(self) -> int:
        return (self.ate - self.de).days + 1

    def anterior(self) -> Periodo:
        """Para comparar. Mês inteiro com o mês anterior inteiro; começo de mês com os mesmos dias
        do mês anterior; qualquer outro período com o de mesmo tamanho logo antes."""
        fim = self.de - timedelta(days=1)
        no_mes = self.de.day == 1 and (self.de.year, self.de.month) == (
            self.ate.year,
            self.ate.month,
        )
        if not no_mes:
            return Periodo(fim - timedelta(days=self.dias - 1), fim)
        if (self.ate + timedelta(days=1)).day == 1:
            return Periodo(fim.replace(day=1), fim)
        return Periodo(fim.replace(day=1), fim.replace(day=min(self.ate.day, fim.day)))

    def como_dict(self) -> dict[str, Any]:
        return {"de": self.de.isoformat(), "ate": self.ate.isoformat(), "dias": self.dias}

    def __str__(self) -> str:
        return f"{self.de} a {self.ate}"


def ler_data(texto: str, campo: str) -> date:
    limpo = texto.strip()
    if not _DATA.fullmatch(limpo):
        raise ParametroError(f"A data em '{campo}' precisa ter o formato AAAA-MM-DD.")
    try:
        return date.fromisoformat(limpo)
    except ValueError as erro:
        raise ParametroError(f"A data em '{campo}' não existe no calendário.") from erro


def montar_periodo(de: str | None, ate: str | None, hoje: date) -> Periodo:
    """Sem datas, vale o mês atual até hoje. No máximo um ano por vez e nada no futuro."""
    fim = ler_data(ate, "ate") if ate else hoje
    if fim > hoje:
        if ate and de and ler_data(de, "de") > hoje:
            raise ParametroError(f"O período ainda não aconteceu. Hoje é {hoje}.")
        fim = hoje
    inicio = ler_data(de, "de") if de else fim.replace(day=1)
    if inicio.year < 2000:
        raise ParametroError("O período começa cedo demais. Use uma data a partir do ano 2000.")
    if inicio > fim:
        raise ParametroError("O período está invertido: 'de' vem depois de 'ate'.")
    periodo = Periodo(inicio, fim)
    if periodo.dias > MAX_DIAS:
        raise ParametroError(
            f"O período é grande demais (máximo {MAX_DIAS} dias). Divida em pedidos menores."
        )
    return periodo
