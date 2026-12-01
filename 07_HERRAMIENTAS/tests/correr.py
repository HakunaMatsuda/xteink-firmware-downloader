"""Suite de tests: verificar que el código no tenga errores de importación.

Para repos sin un framework de testing (pytest/unittest),
este stub verifica que los módulos principales se importen correctamente.
"""
import subprocess
import sys
from pathlib import Path


def main() -> None:
    raiz = Path(".")
    if "--repo" in sys.argv:
        idx = sys.argv.index("--repo")
        raiz = Path(sys.argv[idx + 1])

    # Verificar que los módulos principales se importen
    modulos = []
    lib = raiz / "lib"
    if lib.is_dir():
        for py in sorted(lib.glob("*.py")):
            if py.name != "__init__.py":
                modulos.append(f"lib.{py.stem}")

    pruebas = 0
    ok = 0
    fallos = 0
    errores = []
    for mod in modulos:
        pruebas += 1
        resultado = subprocess.run(
            [sys.executable, "-c", f"import {mod}"],
            capture_output=True,
            check=False,
            cwd=str(raiz),
        )
        if resultado.returncode != 0:
            fallos += 1
            errores.append(
                f"import {mod} falló: {resultado.stderr.decode(errors='ignore').strip()}"
            )
        else:
            ok += 1

    if errores:
        for e in errores:
            sys.stderr.write(e + "\n")

    # Emitir el resumen verificable que el kit espera
    print(f"{pruebas} pruebas | {ok} comprobaciones ok | {fallos} fallos")

    if fallos > 0:
        sys.exit(1)


if __name__ == "__main__":
    main()
