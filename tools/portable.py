"""Build the CyBrew Python zip application from an explicit file list."""

from hashlib import sha256
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "dist" / "CyBrew.pyz"


def build():
    OUT.parent.mkdir(exist_ok=True)
    package = ROOT / "cybrew"
    inputs = [ROOT / "LICENSE", *package.glob("*.py"), *(package / "web").glob("*")]
    with ZipFile(OUT, "w") as archive:
        archive.writestr(
            ZipInfo("__main__.py"), "from cybrew.cli import main\nraise SystemExit(main())\n"
        )
        for path in sorted(inputs):
            if path.is_file() and not path.name.startswith("."):
                archive.writestr(
                    ZipInfo(path.relative_to(ROOT).as_posix()), path.read_bytes(), ZIP_DEFLATED
                )
    print(sha256(OUT.read_bytes()).hexdigest(), OUT.name)


if __name__ == "__main__":
    build()
