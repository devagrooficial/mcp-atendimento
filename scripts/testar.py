"""Roda todos os testes em partes ao mesmo tempo, cada parte com o seu próprio banco de teste.

    uv run python scripts/testar.py            # 6 partes
    uv run python scripts/testar.py --partes 2 # computador mais simples

Nenhum teste fica de fora: a soma das partes precisa bater com o total de testes encontrados.
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

RAIZ = Path(__file__).resolve().parents[1]
MAX_PARTES = 8  # os bancos permitidos em banco.py
PYTEST = [sys.executable, "-m", "pytest", "-o", "addopts=-q", "-p", "no:cacheprovider"]
# Testes que sobem servidor e fazem login demoram bem mais que os outros.
PESADOS = {
    "test_http_protegido": 40,
    "test_saude": 15,
    "test_ataques_login": 12,
    "test_oauth": 10,
    "test_painel": 4,
    "test_painel_atendimento": 8,
    "test_webhook": 4,
}


def funcoes() -> tuple[dict[str, int], int]:
    """Cada função de teste com o peso dela, e o total de casos."""
    lista = subprocess.run(  # noqa: S603
        [*PYTEST, "--collect-only"], cwd=RAIZ, capture_output=True, text=True, check=False
    )
    if lista.returncode:
        raise SystemExit(lista.stdout + lista.stderr)
    casos: dict[str, int] = {}
    for linha in lista.stdout.splitlines():
        achado = re.match(r"(tests/(\w+)\.py::\w+)", linha)
        if achado:
            casos[achado[1]] = casos.get(achado[1], 0) + 1
    total = sum(casos.values())
    return {n: q * PESADOS.get(n.split("/")[1].split(".")[0], 1) for n, q in casos.items()}, total


def main() -> int:
    p = argparse.ArgumentParser(description="Roda os testes em partes paralelas.")
    p.add_argument("--partes", type=int, default=6, choices=range(1, MAX_PARTES + 1))
    quantas = p.parse_args().partes
    inicio = time.monotonic()
    pesos, total = funcoes()
    partes: list[list[str]] = [[] for _ in range(quantas)]
    cargas = [0] * quantas
    for nome, peso in sorted(pesos.items(), key=lambda i: -i[1]):
        menor = cargas.index(min(cargas))
        partes[menor].append(nome)
        cargas[menor] += peso
    rodando = []
    with tempfile.TemporaryDirectory() as pasta:
        for n, nomes in enumerate(partes, 1):
            saida = (Path(pasta) / f"{n}.txt").open("w+", encoding="utf-8")
            processo = subprocess.Popen(  # noqa: S603
                [*PYTEST, "--tb=short", *sorted(nomes)],
                cwd=RAIZ,
                env={**os.environ, "MCP_TESTE_PARTE": str(n)},
                stdout=saida,
                stderr=subprocess.STDOUT,
            )
            rodando.append((n, processo, saida))
        falhou, contados = False, 0
        for n, processo, saida in rodando:
            codigo = processo.wait()
            saida.seek(0)
            texto = saida.read()
            saida.close()
            achado = re.findall(r"^.*\b(?:passed|failed|error)\b.* in [\d.]+s.*$", texto, re.M)
            resumo = achado[-1] if achado else "sem resumo"
            contados += sum(int(q) for q in re.findall(r"(\d+) (?:passed|failed|skipped)", resumo))
            print(f"parte {n}: {resumo}")
            if codigo:
                falhou = True
                print(texto)
    print(f"{contados} de {total} testes em {time.monotonic() - inicio:.0f} s")
    if contados != total:
        print("ERRO: nem todos os testes rodaram.")
        return 1
    return 1 if falhou else 0


if __name__ == "__main__":
    raise SystemExit(main())
