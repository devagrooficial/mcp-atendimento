"""Contagem de eventos numa janela de tempo, na memória (usada pelo login e pelo registro).

Cada chave (por exemplo o hash de um e-mail ou o endereço de quem chamou) guarda a hora dos
últimos eventos. A chave está "cheia" quando teve `maximo` eventos dentro da janela; ela volta a
valer sozinha quando os eventos antigos saem da janela. Reiniciar o servidor zera a contagem.
"""

from __future__ import annotations

import threading
import time
from collections import deque
from collections.abc import Callable

MAX_CHAVES = 10_000


class JanelaDeContagem:
    def __init__(
        self,
        maximo: int,
        janela: float,
        relogio: Callable[[], float] = time.time,
    ) -> None:
        self._maximo = maximo
        self._janela = janela
        self._relogio = relogio
        self._eventos: dict[str, deque[float]] = {}
        self._trava = threading.Lock()

    def _podar(self, chave: str, agora: float) -> deque[float] | None:
        fila = self._eventos.get(chave)
        if fila is None:
            return None
        while fila and fila[0] <= agora - self._janela:
            fila.popleft()
        if not fila:
            del self._eventos[chave]
            return None
        return fila

    def cheia(self, chave: str) -> bool:
        with self._trava:
            fila = self._podar(chave, self._relogio())
            return fila is not None and len(fila) >= self._maximo

    def registrar(self, chave: str) -> None:
        with self._trava:
            agora = self._relogio()
            if chave not in self._eventos and len(self._eventos) >= MAX_CHAVES:
                for velha in list(self._eventos):
                    self._podar(velha, agora)
                if len(self._eventos) >= MAX_CHAVES:
                    del self._eventos[next(iter(self._eventos))]
            self._eventos.setdefault(chave, deque()).append(agora)

    def limpar(self, chave: str) -> None:
        with self._trava:
            self._eventos.pop(chave, None)
