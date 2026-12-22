import argparse
import csv
import os
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path


ROOT = Path(__file__).resolve().parent
EXPORTS = ROOT / "export"


def export_counts(binary):
    marker = EXPORTS / binary.name / "counts.tsv"
    if marker.is_file():
        rows = marker.read_text(encoding="utf-8").splitlines()
        if len(rows) == 2:
            return rows[1].split("\t")
    return None


def write_index():
    binaries = sorted((ROOT / "elf").glob("*.elf"))
    binaries.extend(sorted((ROOT / "raw-elf").glob("*.elf")))
    kernel = ROOT / "images/vmlinux.elf"
    if kernel.is_file():
        binaries.append(kernel)
    with (ROOT / "analysis.csv").open("w", newline="", encoding="utf-8") as file:
        writer = csv.writer(file)
        writer.writerow(("elf", "status", "instructions", "decompiled", "unavailable",
                         "export_path", "objdump_path", "alternate_export_path"))
        for binary in binaries:
            counts = export_counts(binary)
            path = binary.relative_to(ROOT).as_posix()
            objdump = ROOT / "objdump" / f"{binary.name}.asm"
            objdump_path = objdump.relative_to(ROOT).as_posix() if objdump.is_file() else ""
            alternate = ROOT / "export-webkit" / binary.name
            alternate_path = alternate.relative_to(ROOT).as_posix() if (alternate / "counts.tsv").is_file() else ""
            if counts is None:
                writer.writerow((path, "pending", "", "", "", "", objdump_path, alternate_path))
            else:
                writer.writerow((path, "exported", *counts, f"export/{binary.name}",
                                 objdump_path, alternate_path))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("ghidra", type=Path, nargs="?")
    parser.add_argument("java_home", type=Path, nargs="?")
    parser.add_argument("--workers", type=int, default=8)
    parser.add_argument("--exclude-core", action="store_true")
    parser.add_argument("--index-only", action="store_true")
    parser.add_argument("--from-list", type=Path)
    parser.add_argument("--project-prefix", default="firmware-resume")
    parser.add_argument("--reduced", action="store_true")
    args = parser.parse_args()
    if args.index_only:
        write_index()
        return False
    if args.ghidra is None or args.java_home is None:
        parser.error("Provide the Ghidra installation and Java home")
    launcher = args.ghidra.resolve() / "support/analyzeHeadless.bat"
    if not launcher.is_file() or args.workers < 1:
        parser.error("Provide an installed Ghidra distribution and a positive worker count")
    env = os.environ.copy()
    env["JAVA_HOME"] = str(args.java_home.resolve())
    env["PATH"] = str(args.java_home.resolve() / "bin") + os.pathsep + env["PATH"]
    env["GHIDRA_HEADLESS_MAXMEM"] = "2500M"
    projects = ROOT / "projects"
    projects.mkdir(exist_ok=True)
    logs = ROOT / "logs"
    logs.mkdir(exist_ok=True)
    binaries = sorted((ROOT / "elf").glob("*.elf"), key=lambda path: path.stat().st_size, reverse=True)
    requested = set(args.from_list.read_text(encoding="utf-8").splitlines()) if args.from_list else None
    pending = [path for path in binaries if export_counts(path) is None and
               (requested is None or path.name in requested) and
               not (args.exclude_core and path.name.endswith(("_flasher.elf", "_bootloader.elf")))]
    batches = [[] for _ in range(args.workers)]
    weights = [0] * args.workers
    for binary in pending:
        index = min(range(args.workers), key=weights.__getitem__)
        batches[index].append(binary)
        weights[index] += binary.stat().st_size + 200_000

    def analyze(job):
        index, batch = job
        if not batch:
            return
        name = f"{args.project_prefix}-{index:02}"
        with tempfile.TemporaryDirectory(prefix=f"mx711-{name}-", dir=ROOT) as temp:
            worker_env = env.copy()
            settings = (Path(temp) / "settings").as_posix()
            staging = Path(temp) / "input"
            staging.mkdir()
            worker_env["JAVA_TOOL_OPTIONS"] = (
                f'{env.get("JAVA_TOOL_OPTIONS", "")} "-Dapplication.settingsdir={settings}"'
            ).strip()
            for path in batch:
                os.link(path, staging / path.name)
            with (logs / f"{name}.console.log").open("wb") as console:
                subprocess.run([
                    str(launcher), str(projects), name,
                    "-import", str(staging), "-recursive", "-overwrite",
                    "-scriptPath", str(ROOT / "scripts"), "-preScript",
                    "ConfigureReduced.java" if args.reduced else "ConfigureAnalysis.java",
                    "-postScript", "ExportAnalysis.java", str(EXPORTS),
                    "-max-cpu", "2", "-analysisTimeoutPerFile", "1200",
                    "-log", str(logs / f"{name}.log"),
                    "-scriptlog", str(logs / f"{name}.scripts.log"),
                ], env=worker_env, stdout=console, stderr=subprocess.STDOUT, check=True)

    print(f"Analyzing {len(pending)} binaries in {args.workers} workers", flush=True)
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        outcomes = list(pool.submit(analyze, job) for job in enumerate(batches))
        for outcome in outcomes:
            try:
                outcome.result()
            except subprocess.CalledProcessError as error:
                print(f"Ghidra worker exited with status {error.returncode}", flush=True)
    failed = [binary for binary in pending if export_counts(binary) is None]
    write_index()
    print(f"{len(failed)} scheduled exports incomplete")
    return bool(failed)


if __name__ == "__main__":
    raise SystemExit(main())
