"""
Makes the archive of the engine that the app downloads: python app/scripts/build_engine.py <folder>

Only takes files known to git. The same commit always gives the same bytes, so the same checksum.
"""
import gzip
import hashlib
import io
import subprocess
import sys
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CONTENT = [
    "AutoRecon.py", "main.py", "requirements.txt", "requirements-optional.txt", "README.md", "LICENSE", ".env.example",
    "AutoRecon.sh", "install.ps1", "update.ps1", "update.sh", "core", "plugins", "personalize_pdf", "wordlists",
]


def git(*arguments, input=None) -> bytes:
    return subprocess.run(["git", *arguments], cwd=ROOT, check=True, input=input, stdout=subprocess.PIPE).stdout


def build(folder: Path) -> Path:
    listed = sorted(filter(None, git("ls-files", "-s", "-z", "--", *CONTENT).decode("utf-8").split("\0")),
                    key=lambda line: line.split("\t")[1])
    # From git, not from the disk, where Windows changes the line endings
    blobs = io.BytesIO(git("cat-file", "--batch", input="".join(line.split()[1] + "\n" for line in listed).encode()))
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w", format=tarfile.PAX_FORMAT) as archive:
        for line in listed:
            entry = tarfile.TarInfo(line.split("\t")[1])
            entry.mode = 0o755 if line.startswith("100755") else 0o644
            entry.size = int(blobs.readline().split()[2])  # "<id> blob <size>"
            archive.addfile(entry, io.BytesIO(blobs.read(entry.size)))
            blobs.read(1)
    version = (ROOT / "core" / "VERSION").read_text(encoding="utf-8").strip()
    folder.mkdir(parents=True, exist_ok=True)
    target = folder / f"autorecon-engine-{version}.tar.gz"
    with open(target, "wb") as file, gzip.GzipFile(filename="", fileobj=file, mode="wb", mtime=0) as packed:
        packed.write(data.getvalue())
    return target


if __name__ == "__main__":
    made = build(Path(sys.argv[1]))
    print(f"{hashlib.sha256(made.read_bytes()).hexdigest()}  {made.name}")
