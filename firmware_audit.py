import argparse
import csv
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import tomllib
import uuid
import zipfile
import zlib
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import quote

from audit.extract import extract, source_manifest


SCRIPTS = Path(__file__).resolve().parent / "audit/scripts"


def run(command, log, *, output=None):
    log.parent.mkdir(parents=True, exist_ok=True)
    with log.open("wb") as errors:
        if output is None:
            result = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=errors, stderr=subprocess.STDOUT)
        else:
            with output.open("wb") as stream:
                result = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=stream, stderr=errors)
    if result.returncode:
        raise RuntimeError(f"{command[0]} returned {result.returncode}. See {log}")


def write_csv(path, columns, rows):
    temp = path.with_suffix(".tmp")
    with temp.open("w", newline="", encoding="utf-8") as file:
        writer = csv.writer(file)
        writer.writerow(columns)
        writer.writerows(rows)
    temp.replace(path)


@contextmanager
def output_lock(directory):
    directory.mkdir(parents=True, exist_ok=True)
    with (directory / ".audit.lock").open("a+b") as lock:
        try:
            if os.name == "nt":
                import msvcrt
                lock.seek(0)
                msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as error:
            raise RuntimeError(f"Another audit is using {directory}") from error
        yield


def load_tools(config):
    with config.open("rb") as file:
        values = tomllib.load(file)["tools"]
    tools = {}
    for key in ("ghidra", "java_home", "objdump", "cfr", "ffdec", "vmlinux_to_elf"):
        if key == "vmlinux_to_elf" and key not in values:
            continue
        path = (config.parent / Path(values[key]).expanduser()).resolve()
        if not (path.is_dir() if key in ("ghidra", "java_home") else path.is_file()):
            raise ValueError(f"Invalid toolchain path for {key}: {path}")
        tools[key] = path
    suffix = ".exe" if os.name == "nt" else ""
    tools["java"] = tools["java_home"] / "bin" / f"java{suffix}"
    tools["javac"] = tools["java_home"] / "bin" / f"javac{suffix}"
    tools["launch"] = tools["ghidra"] / "support/LaunchSupport.jar"
    tools["utility"] = tools["ghidra"] / "Ghidra/Framework/Utility/lib/Utility.jar"
    tools["manifest"] = tools["ghidra"] / "Ghidra/Framework/Utility/Module.manifest"
    for key in ("java", "javac", "launch", "utility", "manifest"):
        if not tools[key].is_file():
            raise ValueError(f"Missing toolchain file: {tools[key]}")
    return tools


def prepare_inputs(source, output, manifest):
    identity = {"format": 1, "inputs": manifest}
    marker = output / ".firmware.json"
    encoded = json.dumps(identity, indent=2)
    if marker.is_file():
        if json.loads(marker.read_text(encoding="utf-8")) != json.loads(encoded):
            raise ValueError("This output belongs to different input files. Choose a new output directory.")
    else:
        if any(path.name not in (".audit.lock", ".firmware.tmp") for path in output.iterdir()):
            raise ValueError("Choose an empty output directory for the first run.")
        temp = marker.with_suffix(".tmp")
        temp.write_text(encoded, encoding="utf-8")
        temp.replace(marker)
    done = output / ".extracted"
    if not done.is_file():
        extract(source, output, manifest)
        done.touch()


def job_results(function, items, workers):
    rows = []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [(item, pool.submit(function, item)) for item in items]
        for item, future in futures:
            try:
                rows.append(future.result())
            except (OSError, ValueError, RuntimeError, zipfile.BadZipFile) as error:
                print(f"{Path(item).name}: {error}", file=sys.stderr, flush=True)
    return rows


def objdump_all(output, binaries, tools, workers):
    directory = output / "objdump"
    directory.mkdir(exist_ok=True)

    def objdump(binary):
        target = directory / (binary.name + ".asm")
        if not target.is_file() or not target.stat().st_size:
            pending = target.with_suffix(".tmp")
            run([tools["objdump"], "-drw", "--no-show-raw-insn", binary],
                output / "logs/objdump" / f"{binary.name}.log", output=pending)
            if not pending.stat().st_size:
                raise RuntimeError("objdump produced an empty listing")
            pending.replace(target)
        return target

    if len(job_results(objdump, binaries, workers)) != len(binaries):
        raise RuntimeError("Some GNU objdump listings are incomplete.")


def restore_kernel(output, tools):
    kernel = output / "images/vmlinux.elf"
    if (output / "images/kernel.Image").is_file() and not kernel.is_file():
        command = [tools["vmlinux_to_elf"]] if "vmlinux_to_elf" in tools else [
            sys.executable, "-m", "vmlinux_to_elf.scripts.vmlinux_to_elf"
        ]
        pending = kernel.with_suffix(".tmp")
        run([*command, output / "images/kernel.Image", pending], output / "logs/kernel-elf.log")
        with pending.open("rb") as stream:
            if stream.read(4) != b"\x7fELF":
                raise RuntimeError("Kernel reconstruction did not produce an ELF.")
        pending.replace(kernel)
    return kernel if kernel.is_file() else None


def counts(directory):
    marker = directory / "counts.tsv"
    if marker.is_file() and all((directory / name).is_file()
                                    for name in ("decompiled.c", "disassembly.asm", "functions.tsv")):
        lines = marker.read_text(encoding="utf-8").splitlines()
        if len(lines) == 2 and re.fullmatch(r"\d+\t\d+\t\d+", lines[1]):
            return lines[1].split("\t")
    return None


def ghidra_all(output, binaries, kernel, tools, workers, heap, timeout):
    export = output / "export"
    export.mkdir(exist_ok=True)
    projects = output / "projects"
    projects.mkdir(exist_ok=True)
    vmargs = subprocess.check_output(
        [tools["java"], "-cp", tools["launch"], "LaunchSupport", tools["ghidra"], "-vmargs"],
        text=True,
    ).splitlines()

    def batch(files, profile):
        name = f"{profile}-{uuid.uuid4().hex[:12]}"
        log = output / "logs/ghidra" / f"{name}.log"
        with tempfile.TemporaryDirectory(prefix="stage-", dir=projects) as folder:
            stage = Path(folder)
            inputs = stage / "input"
            inputs.mkdir()
            for path in files:
                target = inputs / path.name
                try:
                    os.link(path, target)
                except OSError:
                    shutil.copyfile(path, target)
            results = stage / "export"
            prescript = {"standard": "ConfigureAnalysis.java", "reduced": "ConfigureReduced.java",
                         "kernel": "ConfigureKernel.java"}[profile]
            try:
                run([
                    tools["java"], *vmargs, f"-Xmx{heap}m", "-XX:ActiveProcessorCount=2",
                    f"-Dapplication.settingsdir={stage / 'settings'}",
                    "-cp", tools["utility"], "ghidra.Ghidra", "ghidra.app.util.headless.AnalyzeHeadless",
                    projects, name, "-import", inputs, "-recursive",
                    "-scriptPath", SCRIPTS, "-preScript", prescript,
                    "-postScript", "ExportAnalysis.java", results,
                    "exec-only" if profile == "kernel" else "all", "reject-timeout",
                    "-max-cpu", "2", "-analysisTimeoutPerFile", str(timeout),
                    "-log", log,
                ], log.with_suffix(".console.log"))
            except RuntimeError as error:
                print(error, file=sys.stderr, flush=True)
            text = log.read_text(encoding="utf-8", errors="replace") if log.is_file() else ""
            import_logs = re.split(r"(?m)^.*\(HeadlessAnalyzer\) IMPORTING: file:", text)
            saved_count = 0
            for path in files:
                result = results / path.name
                section = next((entry for entry in import_logs[1:]
                                if entry.splitlines()[0].split("?")[0].rstrip().endswith("/" + path.name)), "")
                saved = re.search(r"REPORT: Save succeeded for: [^\r\n]*/" +
                                  re.escape(path.name) + r" \(", section)
                failed = re.search(r"OutOfMemoryError|REPORT: Analysis timed out|"
                                   r"REPORT: (?:Error|Script execution failed).*script", section, re.I)
                if saved and not failed and counts(result):
                    (result / "profile.txt").write_text(f"{profile}\n{name}.gpr\n", encoding="utf-8")
                    result.replace(export / path.name)
                    saved_count += 1
            print(f"Ghidra {name}: {saved_count}/{len(files)} exported", flush=True)

    def submit(jobs):
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = [pool.submit(batch, files, profile) for files, profile in jobs]
            for future in futures:
                future.result()

    standard = []
    jobs = []
    for binary in sorted(binaries, key=lambda path: path.stat().st_size, reverse=True):
        if counts(export / binary.name):
            continue
        if binary == kernel:
            jobs.append(([binary], "kernel"))
        elif binary.stat().st_size >= 20 * 1024 * 1024:
            jobs.append(([binary], "reduced"))
        else:
            standard.append(binary)
    batches = (len(standard) + 11) // 12
    jobs.extend((standard[i::batches], "standard") for i in range(batches))
    submit(jobs)
    pending = [path for path in standard if not counts(export / path.name)]
    if pending:
        print(f"Retrying {len(pending)} ARM modules with reduced analysis", flush=True)
        submit([([path], "reduced") for path in pending])
    index = []
    for binary in sorted(binaries):
        directory = export / binary.name
        values = counts(directory)
        listing = output / "objdump" / f"{binary.name}.asm"
        profile = (directory / "profile.txt").read_text(encoding="utf-8").splitlines() if values else ["", ""]
        index.append((binary.relative_to(output).as_posix(), "exported" if values else "pending",
                      *(values or ("", "", "")), *profile,
                      directory.relative_to(output).as_posix() if values else "",
                      listing.relative_to(output).as_posix() if listing.is_file() else ""))
    write_csv(output / "analysis.csv", ("elf", "status", "instructions", "decompiled", "unavailable",
              "profile", "project", "export_path", "objdump_path"), index)
    if any(row[1] == "pending" for row in index):
        raise RuntimeError("Some Ghidra exports are incomplete. See analysis.csv and logs/ghidra.")


def jvm_all(output, tools, workers):
    archives = sorted((output / "jvm").glob("*"))
    directory = output / "jvm-export"
    directory.mkdir(exist_ok=True)

    def jvm(archive):
        target = directory / archive.name
        if (target / "result.json").is_file():
            return json.loads((target / "result.json").read_text(encoding="utf-8"))
        logs = output / "logs/jvm" / archive.name
        with tempfile.TemporaryDirectory(prefix="stage-", dir=directory) as folder:
            stage = Path(folder)
            with zipfile.ZipFile(archive) as source:
                names = [name for name in source.namelist()
                         if name.endswith(".class") and not name.startswith("META-INF/")]
            args = stage / "javap.args"
            args.write_text("\n".join([
                "-XX:ActiveProcessorCount=2", "--module", "jdk.jdeps/com.sun.tools.javap.Main",
                "-c", "-p", "-s",
                *(json.dumps(f"jar:{archive.as_uri()}!/{quote(name)}") for name in names),
            ]), encoding="utf-8")
            result = stage / "result"
            result.mkdir()
            run([tools["java"], "@" + str(args)], logs / "javap.log", output=result / "bytecode.txt")
            jar = stage / "classes.jar"
            shutil.copyfile(archive, jar)
            run([tools["java"], "-XX:ActiveProcessorCount=2", "-Xmx768m", "-jar", tools["cfr"], jar,
                 "--silent", "true", "--outputdir", result / "src"], logs / "cfr.log")
            java_files = sum(1 for _ in (result / "src").rglob("*.java"))
            if not java_files or not (result / "bytecode.txt").stat().st_size:
                raise RuntimeError(f"No JVM output. See {logs}")
            row = (archive.name, len(names), java_files)
            (result / "result.json").write_text(json.dumps(row), encoding="utf-8")
            result.replace(target)
            return row

    rows = job_results(jvm, archives, min(2, workers))
    write_csv(output / "jvm-analysis.csv", ("archive", "classes", "java_files"), rows)
    if len(rows) != len(archives):
        raise RuntimeError("Some JVM archives are incomplete. See logs/jvm.")


def flash_all(output, tools):
    movies = sorted((output / "swf").glob("*.swf"))
    for fmt, name in (("as", "swf-source"), ("pcode", "swf-pcode")):
        target = output / name
        if movies and not target.is_dir():
            log = output / "logs" / f"{name}.log"
            with tempfile.TemporaryDirectory(prefix="flash-", dir=output) as temp:
                staging = Path(temp) / "export"
                run([tools["java"], "-Djava.awt.headless=true", "-XX:ActiveProcessorCount=2", "-Xmx1g",
                     "-jar", tools["ffdec"], "-onerror", "abort", "-format", f"script:{fmt}",
                     "-export", "script", staging, output / "swf"], log)
                text = log.read_text(encoding="utf-8", errors="replace")
                if not staging.is_dir() or any(f"Export finished: {movie.name}" not in text for movie in movies):
                    raise RuntimeError(f"Incomplete Flash export. See {log}")
                staging.replace(target)
    rows = [
        (movie.name, sum(1 for _ in (output / "swf-source" / movie.name).rglob("*.as")),
         sum(1 for _ in (output / "swf-pcode" / movie.name).rglob("*.pcode")))
        for movie in movies
    ]
    write_csv(output / "swf-analysis.csv", ("movie", "actionscript_files", "pcode_files"), rows)


def main():
    parser = argparse.ArgumentParser(description="Disassemble and decompile a Lexmark service firmware image.")
    subcommands = parser.add_subparsers(dest="command", required=True)
    command = subcommands.add_parser("run")
    command.add_argument("--input", type=Path, required=True)
    command.add_argument("--output", type=Path, required=True)
    command.add_argument("--toolchain", type=Path, required=True)
    command.add_argument("--workers", type=int, default=min(4, os.cpu_count() or 1))
    command.add_argument("--ghidra-heap-mb", type=int, default=3072)
    command.add_argument("--analysis-timeout", type=int, default=1800, help="Analysis time per ARM image, in seconds")
    args = parser.parse_args()
    if min(args.workers, args.ghidra_heap_mb, args.analysis_timeout) < 1:
        parser.error("Worker count, heap, and timeout must be positive.")
    source, output = args.input.resolve(), args.output.resolve()
    if output.is_relative_to(source):
        parser.error("Choose an output directory outside the firmware input directory.")
    try:
        tools = load_tools(args.toolchain.resolve())
        manifest = source_manifest(source)
        with output_lock(output):
            prepare_inputs(source, output, manifest)
            elf = sorted((output / "elf").glob("*.elf"))
            raw = sorted((output / "raw-elf").glob("*.elf"))
            print(f"Analyzing {len(elf)} ELF files and {len(raw)} boot images in {output}", flush=True)
            failures = []

            def native():
                try:
                    kernel = restore_kernel(output, tools)
                except (OSError, RuntimeError) as error:
                    failures.append(str(error))
                    print(error, file=sys.stderr, flush=True)
                    kernel = None
                binaries = elf + raw + ([kernel] if kernel else [])
                ghidra_all(output, binaries, kernel, tools, args.workers, args.ghidra_heap_mb,
                           args.analysis_timeout)

            stages = (
                ("GNU objdump", lambda: objdump_all(output, elf, tools, args.workers)),
                ("Ghidra and Linux kernel", native),
                ("JVM", lambda: jvm_all(output, tools, args.workers)),
                ("Flash", lambda: flash_all(output, tools)),
            )
            for name, stage in stages:
                try:
                    print(f"{name}...", flush=True)
                    stage()
                except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
                    failures.append(str(error))
                    print(error, file=sys.stderr, flush=True)
            if failures:
                return 1
            print(f"Audit complete. Indexes and artifacts: {output}", flush=True)
    except (OSError, ValueError, KeyError, TypeError, RuntimeError, struct.error,
            zipfile.BadZipFile, zlib.error) as error:
        print(error, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
