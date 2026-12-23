import sys
import time
from pathlib import Path

BASE = Path(__file__).resolve().parent
RESULTS = BASE / "results"


def run_dir(name):
    d = RESULTS / f"{time.strftime('%Y%m%d-%H%M%S')}_{name}"
    d.mkdir(parents=True, exist_ok=True)
    return d


def target():
    if len(sys.argv) < 2:
        print(f"usage: {sys.argv[0]} <MFU_IP> [options]")
        raise SystemExit(2)
    return sys.argv[1]


def log(msg):
    print(msg, flush=True)


def save(directory, name, data):
    path = directory / name
    mode = "wb" if isinstance(data, bytes) else "w"
    with path.open(mode, encoding=None if isinstance(data, bytes) else "utf-8") as f:
        f.write(data)
    return path


def preview(data, limit=300):
    text = data[:limit].decode("latin-1", "replace")
    return "".join(c if 32 <= ord(c) < 127 or c in "\r\n\t" else "." for c in text)
