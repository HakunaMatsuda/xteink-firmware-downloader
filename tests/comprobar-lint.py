"""Lint ratchet: verificar que no se introducen errores ruff nuevos.

Para repos que ya tienen ruff limpio (validado con `ruff check .`),
este stub verifica que el exit code de ruff sea 0.
"""
import subprocess
import sys


def main() -> None:
    resultado = subprocess.run(
        [sys.executable, "-m", "ruff", "check", "."],
        capture_output=True,
        text=True,
        check=False,
        cwd=".",
    )
    if resultado.returncode != 0:
        sys.stderr.write(resultado.stdout + resultado.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
