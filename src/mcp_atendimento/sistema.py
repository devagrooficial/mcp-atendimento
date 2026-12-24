"""Quem pode ver o quê: as áreas (ferramentas) liberadas para cada papel.

Fica no código, e não em arquivo, porque é igual em toda empresa. Papel que não está aqui não vê
nada (fechado por padrão). Nome e telefone de cliente não existem em nenhuma ferramenta: só o
painel do dono mostra.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field

from mcp_atendimento.config import SISTEMA_PADRAO, ambiente

ROTULOS: dict[str, str] = {
    "conversas_pendentes": "Quem está esperando",
    "resumo_do_periodo": "Resumo do período",
    "tempo_de_resposta": "Tempo de resposta",
    "movimento_por_horario": "Movimento por horário",
    "regras_da_empresa": "Regras da empresa",
}
TODAS = frozenset(ROTULOS)
PAPEIS_PADRAO: dict[str, frozenset[str]] = {
    "dono": TODAS,
    "gestor": TODAS,
    "leitor": TODAS,
    "operacao": frozenset({"conversas_pendentes", "regras_da_empresa"}),
}
COM_LISTA = frozenset({"dono", "gestor", "operacao"})
DESCRICOES: dict[str, str] = {
    "dono": "vê tudo e entra neste painel",
    "gestor": "vê todos os números, com a lista de espera por marcador (Cliente 1)",
    "leitor": "vê os totais, sem a lista de espera",
    "operacao": "vê só quem está esperando, por marcador (Cliente 1)",
}


@dataclass(frozen=True)
class ConfigSistema:
    sistema: str
    papeis: Mapping[str, frozenset[str]] = field(default_factory=lambda: dict(PAPEIS_PADRAO))
    com_lista: frozenset[str] = COM_LISTA

    def rotulo(self, area: str) -> str:
        return ROTULOS.get(area, area.replace("_", " ").capitalize())

    def views_do_papel(self, papel: str) -> frozenset[str]:
        """Áreas liberadas para o papel. Papel desconhecido devolve vazio: não vê nada."""
        return self.papeis.get(papel, frozenset())

    def ve_lista(self, papel: str) -> bool:
        return papel in self.com_lista


def carregar_sistema(nome: str | None = None) -> ConfigSistema:
    return ConfigSistema(nome or ambiente().get("MCP_SISTEMA", "").strip() or SISTEMA_PADRAO)
