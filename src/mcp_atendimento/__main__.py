import sys

from mcp_atendimento import bloqueio, exportar_log, relatorio_uso, seguranca, usuarios
from mcp_atendimento.servidor import main

args = sys.argv[1:]
if args[:1] == ["usuario"]:
    raise SystemExit(usuarios.main(args[1:]))
if args[:2] == ["log", "bloqueios"]:
    raise SystemExit(bloqueio.main(args[2:]))
if args[:2] == ["log", "seguranca"]:
    raise SystemExit(seguranca.main(args[2:]))
if args[:2] == ["log", "resumo"]:
    raise SystemExit(relatorio_uso.main(args[2:]))
if args[:1] == ["log"]:
    raise SystemExit(exportar_log.main(args[1:]))
raise SystemExit(main())
