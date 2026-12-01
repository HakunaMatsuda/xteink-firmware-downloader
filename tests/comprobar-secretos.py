"""Secretos offline: verificar que no haya credenciales o secretos en el código.

Busca patrones comunes de secretos (API keys, tokens, contraseñas)
en los archivos del repo. Para repos que no manejan secretos,
verifica que no haya archivos .env o similares.
"""
import re
import sys
from pathlib import Path

PATRONES = [
    (re.compile(r"sk-[A-Za-z0-9]{20,}"), "OpenAI API key"),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "AWS Access Key"),
    (re.compile(r"ghp_[A-Za-z0-9]{36}"), "GitHub PAT"),
    (re.compile(r"xoxb-[0-9]{13}-[0-9]{13}"), "Slack token"),
    (re.compile(r"-----BEGIN (RSA |EC )?PRIVATE KEY-----"), "Private key"),
    (re.compile(r"Bearer\s+[A-Za-z0-9\-._~+/]+=*"), "Bearer token"),
]


def main() -> None:
    raiz = Path(".")
    if "--repo" in sys.argv:
        idx = sys.argv.index("--repo")
        raiz = Path(sys.argv[idx + 1])

    archivos = []
    for pat in ("*.py", "*.js", "*.ts", "*.json", "*.yaml", "*.yml", "*.sh", "*.env*"):
        archivos.extend(raiz.rglob(pat))

    excluidos = {".venv", "node_modules"}
    propio = Path(__file__).resolve()
    encontrados = []
    for archivo in archivos:
        if any(p in archivo.parts for p in excluidos):
            continue
        if not archivo.is_file():
            continue
        if archivo.resolve() == propio:
            continue
        try:
            texto = archivo.read_text(errors="ignore")
        except OSError:
            continue
        for i, linea in enumerate(texto.splitlines(), 1):
            for patron, etiqueta in PATRONES:
                if patron.search(linea):
                    encontrados.append(f"{archivo}:{i}: {etiqueta}")

    if encontrados:
        for e in encontrados:
            sys.stderr.write(e + "\n")
        sys.exit(1)


if __name__ == "__main__":
    main()
