import hashlib
from pathlib import Path
import tarfile
import tempfile
import time
from urllib.request import Request, urlopen
import zipfile


GHIDRA_DIRECTORY = "ghidra-12.2"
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


def install_headless_ghidra(target):
    # Keep all analysis modules under Ghidra/. Top-level extension ZIPs and
    # desktop documentation are unused by the headless launcher.
    install_runtime(target, GHIDRA_RELEASE, zipped=True, omit_top_level={"docs", "Extensions"})
