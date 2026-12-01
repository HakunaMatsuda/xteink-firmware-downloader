"""Tipos: verificar que el código Python se compile sin errores de sintaxis.

Para repos sin un sistema de type checking estático (mypy/pyright),
este stub verifica que todos los módulos Python se compilen correctamente.
"""
import py_compile
import sys
from pathlib import Path


def main() -> None:
    raiz = Path(".")
    errores = []
    for archivo in sorted(raiz.rglob("*.py")):
        if ".venv" in archivo.parts or "07_HERRAMIENTAS" in archivo.parts:
            continue
        try:
            py_compile.compile(str(archivo), doraise=True)
        except py_compile.PyCompileError as e:
            errores.append(f"{archivo}: {e.msg}")
    if errores:
        for e in errores:
            sys.stderr.write(e + "\n")
        sys.exit(1)


if __name__ == "__main__":
    main()
