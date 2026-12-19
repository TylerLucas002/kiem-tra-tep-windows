from concurrent.futures import ThreadPoolExecutor
from importlib.util import find_spec
import json
import logging
import os
from pathlib import Path
import platform
import re
from shutil import which
import signal
import subprocess
import tempfile

from core.behaviors import CALL_SITE_APIS
from deploy.runtime.pe_review_runtime.install import GHIDRA_DIRECTORY, JAVA_RELEASE, install_headless_ghidra, install_runtime
from scanners.windows.pe_scan import open_exe
from core.scan_limits import MAX_GHIDRA_IMAGE_BYTES, MAX_PE_ANALYSIS_BYTES, MAX_PE_HEADER_BYTES, MIB

HERE = Path(__file__).resolve().parent
logger = logging.getLogger(__name__)
SMALL_EXE_JVM_LIMIT = 1024 * 1024
SMALL_EXE_JVM_OPTIONS = "-XX:TieredStopAtLevel=1 -XX:CICompilerCount=1 -XX:+UseSerialGC"


class GhidraImageLimit(ValueError):
    pass


def preinstalled_java():
    compiler = which("javac")
    if compiler:
        home = Path(compiler).resolve().parent.parent
        try:
            properties = (home / "release").read_text(encoding="utf-8")
        except OSError:
            return None
        if (home / "bin" / "java").is_file() and re.search(r'^JAVA_VERSION="25(?:[."]|$)', properties, re.MULTILINE):
            return home
    return None


def find_runtime():
    if os.name == "nt" or os.environ.get("PE_GHIDRA_HOME"):
        return Path(os.environ.get("PE_GHIDRA_HOME", Path.home() / "Downloads/ghidra_12.2_PUBLIC")), os.environ.get("JAVA_HOME")
    if platform.system() != "Linux" or platform.machine() not in {"x86_64", "AMD64"}:
        raise RuntimeError("Automatic Ghidra setup requires Linux x86-64.")
    import fcntl

    installed_ghidra = None
    if package := find_spec("pe_review_runtime"):
        bundled = Path(package.origin).with_name(GHIDRA_DIRECTORY)
        if (bundled / "support" / "analyzeHeadless").is_file():
            installed_ghidra = bundled
    installed_java = preinstalled_java()
    if installed_ghidra and installed_java:
        logger.info("Using preinstalled Ghidra Headless and Java 25")
        return installed_ghidra, str(installed_java)

    root = Path(os.environ.get("PE_RUNTIME_ROOT", Path.home() / ".cache/pe-review/runtime"))
    root.mkdir(parents=True, exist_ok=True)
    java = installed_java or root / "temurin-25.0.5.1"
    ghidra = installed_ghidra or root / GHIDRA_DIRECTORY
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


def stage_pe_image(sample, destination, size):
    # Copy only the headers and file-backed PE sections for the disassembler.
    # Authenticity checks and antivirus continue to use the original upload.
    with open_exe(filename=str(sample)) as executable:
        header_end = executable.OPTIONAL_HEADER.SizeOfHeaders
        if not 0 < header_end <= min(size, MAX_PE_HEADER_BYTES):
            raise ValueError("The PE header size is outside the expected bounds.")
        declared = executable.FILE_HEADER.NumberOfSections
        if not 0 < declared <= 96 or declared != len(executable.sections):
            raise ValueError("The PE section table is incomplete.")
        end = header_end
        for section in executable.sections:
            if not section.SizeOfRawData:
                continue
            start = section.PointerToRawData
            if start < header_end or start + section.SizeOfRawData > size:
                raise ValueError("A PE section refers to data outside the file.")
            end = max(end, start + section.SizeOfRawData)
        if max(end, executable.OPTIONAL_HEADER.SizeOfImage) > MAX_GHIDRA_IMAGE_BYTES:
            raise GhidraImageLimit("The mapped PE image exceeds the analysis budget.")
    if end == size:
        return sample, end
    with sample.open("rb") as source, destination.open("wb") as target:
        remaining = end
        while remaining:
            chunk = source.read(min(MIB, remaining))
            if not chunk:
                raise OSError("The staged upload ended before the last PE section.")
            target.write(chunk)
            remaining -= len(chunk)
    return destination, end


def run_headless(samples, job, report, *, batch=False, focused=False):
    ghidra, java = find_runtime()
    launcher = ghidra / "support" / ("analyzeHeadless.bat" if os.name == "nt" else "analyzeHeadless")
    if not launcher.is_file():
        raise RuntimeError("Ghidra Headless was not found.")
    env = dict(os.environ, GHIDRA_HEADLESS_MAXMEM="512M", GHIDRA_JAVA_OPTIONS="-Djava.awt.headless=true -XX:ActiveProcessorCount=2")
    if (not env.get("GHIDRA_HEADLESS_JAVA_OPTIONS")
            and (focused or sum(sample.stat().st_size for sample in samples) <= SMALL_EXE_JVM_LIMIT)):
        # Short-lived jobs benefit from less JIT compilation and fewer JVM threads.
        env["GHIDRA_HEADLESS_JAVA_OPTIONS"] = SMALL_EXE_JVM_OPTIONS
    if java:
        env["JAVA_HOME"] = java
        env["PATH"] = str(Path(java) / "bin") + os.pathsep + env.get("PATH", "")
    # The Windows batch launcher treats commas as argument separators.
    monitored_imports = ":".join(sorted(CALL_SITE_APIS))
    script = "ExportZipEvidence.java" if batch else "ExportHelloEvidence.java"
    per_file_seconds = 10 if batch else 28
    command = [
        str(launcher), str(job), "inspection", "-import", *map(str, samples), "-readOnly",
        *([] if batch else ["-loader", "PeLoader"]),
        *(["-noanalysis", "-loader-loadLibraries", "false", "-loader-libraryLoadDepth", "0"] if focused
          else ["-analysisTimeoutPerFile", str(per_file_seconds)]),
        "-max-cpu", "1" if focused else "2", "-log", str(job / "ghidra.log"),
        "-scriptPath", str(HERE / "ghidra_scripts"),
        *(["-preScript", script, "configure-call-analysis"] if batch else []),
        "-postScript", script, str(report), monitored_imports,
        *(["focused"] if focused else []),
    ]
    with (job / "console.log").open("wb") as log:
        process = subprocess.Popen(
            command, cwd=job, env=env, stdin=subprocess.DEVNULL, stdout=log,
            stderr=subprocess.STDOUT, start_new_session=os.name != "nt",
        )
        try:
            # A ZIP batch needs time to start the JVM in addition to the per-file work.
            timeout = 40 if focused else max(50, per_file_seconds * len(samples) + 10)
            return process.wait(timeout=timeout)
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
        size = sample.stat().st_size
        focused = size > MAX_PE_ANALYSIS_BYTES
        image, image_bytes = stage_pe_image(sample, job / "mapped-image.exe", size) if focused else (sample, size)
        exit_code = run_headless([image], job, report, focused=focused)
        if exit_code is None:
            raise TimeoutError("Ghidra exceeded its analysis timeout.")
        if exit_code:
            raise RuntimeError("Ghidra did not produce evidence for this PE file.")
        evidence = read_report(report)
        if focused:
            evidence.update(image_bytes=image_bytes, overlay_bytes=size - image_bytes)
        return evidence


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
