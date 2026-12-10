from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import platform
import signal
import subprocess
import tarfile
import tempfile
import time
from urllib.request import Request, urlopen
import zipfile

from behaviors import CALL_SITE_APIS

HERE = Path(__file__).resolve().parent
SMALL_EXE_JVM_LIMIT = 1024 * 1024
SMALL_EXE_JVM_OPTIONS = "-XX:TieredStopAtLevel=1 -XX:CICompilerCount=1 -XX:+UseSerialGC"
GHIDRA_RELEASE = (
    "https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_12.2_build/ghidra_12.2_PUBLIC_20261016.zip",
    "2c2cd776db3c1f6a097ba418922378ac3649cadd5e844a6f5f088ae628a7be67",
)
JAVA_RELEASE = (
    "https://github.com/adoptium/temurin25-binaries/releases/download/jdk-25.0.5.1%2B2/OpenJDK25U-jdk_x64_linux_hotspot_25.0.5.1_2.tar.gz",
    "760f91b22c3efc9bd1b64ff950598231be82928cc807e30691a0e7a2995a62c0",
)


def download(destination, url, expected_hash):
    digest = hashlib.sha256()
    deadline = time.monotonic() + 150
    request = Request(url, headers={"User-Agent": "WindowsFileReview/1.0"})
    with urlopen(request, timeout=28) as response, destination.open("wb") as target:
        for chunk in iter(lambda: response.read(1024 * 1024), b""):
            if time.monotonic() > deadline:
                raise TimeoutError("Runtime download exceeded its time limit.")
            digest.update(chunk)
            target.write(chunk)
    if digest.hexdigest() != expected_hash:
        raise ValueError("Runtime checksum did not match the official release.")


def install_runtime(target, release, zipped, *, omit_top_level=()):
    if target.is_dir():
        return
    with tempfile.TemporaryDirectory(prefix="install-", dir=target.parent) as temporary:
        archive = Path(temporary) / "archive"
        unpacked = Path(temporary) / "unpacked"
        unpacked.mkdir()
        download(archive, *release)
        if zipped:
            with zipfile.ZipFile(archive) as package:
                for member in package.infolist():
                    output = (unpacked / member.filename).resolve()
                    if not output.is_relative_to(unpacked):
                        raise ValueError("Runtime archive entry points outside the install directory.")
                    path_parts = output.relative_to(unpacked).parts
                    if len(path_parts) > 1 and path_parts[1] in omit_top_level:
                        continue
                    package.extract(member, unpacked)
                    if not member.is_dir() and (member.external_attr >> 16) & 0o111:
                        output.chmod(0o755)
        else:
            with tarfile.open(archive) as package:
                package.extractall(unpacked, filter="data")
        roots = list(unpacked.iterdir())
        if len(roots) != 1 or not roots[0].is_dir():
            raise ValueError("Unexpected runtime archive layout.")
        roots[0].rename(target)


def find_runtime():
    if os.name == "nt" or os.environ.get("PE_GHIDRA_HOME"):
        return Path(os.environ.get("PE_GHIDRA_HOME", Path.home() / "Downloads/ghidra_12.2_PUBLIC")), os.environ.get("JAVA_HOME")
    if platform.system() != "Linux" or platform.machine() not in {"x86_64", "AMD64"}:
        raise RuntimeError("Automatic Ghidra setup requires Linux x86-64.")
    import fcntl

    root = Path(os.environ.get("PE_RUNTIME_ROOT", Path.home() / ".cache/pe-review/runtime"))
    root.mkdir(parents=True, exist_ok=True)
    java, ghidra = root / "temurin-25.0.5.1", root / "ghidra-12.2"
    if not (java.is_dir() and ghidra.is_dir()):
        with (root / ".install.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            if not java.is_dir() and not ghidra.is_dir():
                with ThreadPoolExecutor(max_workers=2, thread_name_prefix="ghidra-install") as executor:
                    java_install = executor.submit(install_runtime, java, JAVA_RELEASE, zipped=False)
                    install_headless_ghidra(ghidra)
                    java_install.result()
            else:
                install_runtime(java, JAVA_RELEASE, zipped=False)
                install_headless_ghidra(ghidra)
    return ghidra, str(java)


def install_headless_ghidra(target):
    # Keep all analysis modules under Ghidra/. The top-level extension ZIPs and
    # desktop documentation are unused by the headless launcher.
    install_runtime(target, GHIDRA_RELEASE, zipped=True, omit_top_level={"docs", "Extensions"})


def run_headless(samples, job, report, *, batch=False):
    ghidra, java = find_runtime()
    launcher = ghidra / "support" / ("analyzeHeadless.bat" if os.name == "nt" else "analyzeHeadless")
    if not launcher.is_file():
        raise RuntimeError("Ghidra Headless was not found.")
    env = dict(os.environ, GHIDRA_HEADLESS_MAXMEM="512M", GHIDRA_JAVA_OPTIONS="-Djava.awt.headless=true -XX:ActiveProcessorCount=2")
    if (not batch and len(samples) == 1 and not env.get("GHIDRA_HEADLESS_JAVA_OPTIONS")
            and samples[0].stat().st_size <= SMALL_EXE_JVM_LIMIT):
        # Short-lived jobs benefit from less JIT compilation and fewer JVM threads.
        env["GHIDRA_HEADLESS_JAVA_OPTIONS"] = SMALL_EXE_JVM_OPTIONS
    if java:
        env["JAVA_HOME"] = java
        env["PATH"] = str(Path(java) / "bin") + os.pathsep + env.get("PATH", "")
    # The Windows batch launcher treats commas as argument separators.
    monitored_imports = ":".join(sorted(CALL_SITE_APIS))
    script = "ExportZipEvidence.java" if batch else "ExportHelloEvidence.java"
    command = [
        str(launcher), str(job), "inspection", "-import", *map(str, samples), "-readOnly",
        *([] if batch else ["-loader", "PeLoader"]),
        "-analysisTimeoutPerFile", "10" if batch else "28", "-max-cpu", "2", "-log", str(job / "ghidra.log"),
        "-scriptPath", str(HERE / "ghidra_scripts"), "-postScript", script, str(report), monitored_imports,
    ]
    with (job / "console.log").open("wb") as log:
        process = subprocess.Popen(
            command, cwd=job, env=env, stdin=subprocess.DEVNULL, stdout=log,
            stderr=subprocess.STDOUT, start_new_session=os.name != "nt",
        )
        try:
            return process.wait(timeout=50)
        except subprocess.TimeoutExpired:
            if os.name == "nt":
                subprocess.run(["taskkill", "/PID", str(process.pid), "/T", "/F"], capture_output=True, check=False)
            else:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            process.wait()
            return None


def read_report(report):
    if not report.is_file() or report.stat().st_size > 512_000:
        raise RuntimeError("Ghidra did not produce evidence within the export limit.")
    evidence = json.loads(report.read_text(encoding="utf-8"))
    if not isinstance(evidence, dict):
        raise ValueError("Ghidra did not export a report object.")
    return evidence


def analyze_pe(sample):
    with tempfile.TemporaryDirectory(prefix="ghidra-job-") as temporary:
        job = Path(temporary)
        report = job / "evidence.json"
        exit_code = run_headless([sample], job, report)
        if exit_code is None:
            raise RuntimeError("Ghidra exceeded its analysis timeout.")
        if exit_code:
            raise RuntimeError("Ghidra did not produce evidence for this PE file.")
        return read_report(report)


def analyze_pe_batch(samples):
    with tempfile.TemporaryDirectory(prefix="ghidra-zip-") as temporary:
        job = Path(temporary)
        reports = job / "reports"
        reports.mkdir()
        exit_code = run_headless(samples, job, reports, batch=True)
        files = {}
        for sample in samples:
            try:
                evidence = read_report(reports / (sample.name + ".json"))
            except (OSError, RuntimeError, ValueError):
                files[sample.name] = {"status": "timeout" if exit_code is None else "failure"}
                continue
            if evidence.get("analysis_timed_out"):
                files[sample.name] = {"status": "timeout"}
            else:
                files[sample.name] = {"status": "completed", "evidence": evidence}
        return {"files": files}
