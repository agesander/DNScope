"""Собирает папку dist/domains-ips и архив dist/domains-ips.zip для развёртывания на другом хосте.

Запуск:  python make_dist.py
Пересобирайте после каждого изменения исходников.
"""

import shutil
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DIST = ROOT / "dist"
NAME = "domains-ips"
OUT = DIST / NAME

FILES = [
    ("server.py", "server.py"),
    ("dnsclient.py", "dnsclient.py"),
    ("static/index.html", "static/index.html"),
    ("README.md", "README.md"),
    ("deploy/DEPLOY.md", "DEPLOY.md"),
    ("deploy/run.bat", "run.bat"),
    ("deploy/run.sh", "run.sh"),
    ("deploy/domains-ips.service", "domains-ips.service"),
    ("deploy/Dockerfile", "Dockerfile"),
    ("deploy/docker-compose.yml", "docker-compose.yml"),
]
EXECUTABLE = {"run.sh"}
LF_ONLY = {"run.sh", "domains-ips.service", "Dockerfile", "docker-compose.yml"}


def main() -> None:
    if OUT.exists():
        shutil.rmtree(OUT)
    for src, dst in FILES:
        target = OUT / dst
        target.parent.mkdir(parents=True, exist_ok=True)
        data = (ROOT / src).read_bytes()
        if dst in LF_ONLY:  # для Linux — без CRLF, иначе sh/systemd спотыкаются
            data = data.replace(b"\r\n", b"\n")
        target.write_bytes(data)

    zip_path = DIST / f"{NAME}.zip"
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as z:
        for path in sorted(OUT.rglob("*")):
            if path.is_file():
                rel = path.relative_to(OUT).as_posix()
                info = zipfile.ZipInfo.from_file(path, f"{NAME}/{rel}")
                info.compress_type = zipfile.ZIP_DEFLATED
                mode = 0o755 if rel in EXECUTABLE else 0o644
                info.external_attr = (0o100000 | mode) << 16  # права для unzip на Linux
                z.writestr(info, path.read_bytes())

    print(f"Папка:  {OUT}")
    print(f"Архив:  {zip_path} ({zip_path.stat().st_size // 1024} КБ)")
    for p in sorted(OUT.rglob("*")):
        if p.is_file():
            print("  ", p.relative_to(OUT).as_posix())


if __name__ == "__main__":
    main()
