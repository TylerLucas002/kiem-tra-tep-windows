from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from functools import lru_cache
import json
import logging
from pathlib import Path
import re
import subprocess
import sys
import time
from urllib.error import HTTPError
from urllib.parse import quote
from urllib.request import Request, urlopen

import yaml


logger = logging.getLogger(__name__)
GITHUB_REPO = "https://github.com/microsoft/winget-pkgs/blob"
GITHUB_CONTENTS = "https://api.github.com/repos/microsoft/winget-pkgs/contents"
GITHUB_RAW = "https://raw.githubusercontent.com/microsoft/winget-pkgs/master"
RECENT_VERSIONS = 6
OCCT_PACKAGE = "OCBase.OCCT.Personal"
OCCT_DOCS = "https://ocbase.com/occt"


@dataclass(frozen=True)
class WingetPackage:
    identifier: str
    display_name: str
    publisher: str
    reference_version: str

    @property
    def manifest_path(self):
        publisher_path = "/".join(quote(part, safe="") for part in self.identifier.split("."))
        return f"manifests/{self.identifier[0].lower()}/{publisher_path}"


WINGET_PACKAGES = (
    WingetPackage(OCCT_PACKAGE, "OCCT Personal", "OCBASE", "17.2.7.0"),
    WingetPackage("Notepad++.Notepad++", "Notepad++", "Notepad++", "8.9.9.1"),
    WingetPackage("VideoLAN.VLC", "VLC", "VideoLAN", "3.0.24"),
    WingetPackage("Python.Python.3.14", "Python 3.14", "Python Software Foundation", "3.14.10"),
)


def verify_authenticode(sample, *, timeout=25):
    try:
        check = subprocess.run(
            [sys.executable, str(Path(__file__).resolve()), str(sample)],
            capture_output=True, timeout=timeout, check=True,
        )
        return json.loads(check.stdout)
    except subprocess.TimeoutExpired:
        return {"status": "timeout"}
    except (OSError, subprocess.SubprocessError, ValueError) as error:
        logger.warning("Authenticode verifier unavailable (%s)", type(error).__name__)
        return {"status": "unavailable"}


def inspect_authenticode(sample):
    from signify.authenticode.signed_file import SignedPEFile
    from signify.exceptions import AuthenticodeInvalidDigestError, AuthenticodeNotSignedError, ParseError, VerificationError

    try:
        with sample.open("rb") as source:
            signed = SignedPEFile(source)
            verified = signed.verify(signature_types="embedded")
            for _, _, chains in verified:
                for chain in chains:
                    subject = chain[-1].subject
                    publisher = next(subject.get_components("organization_name"), None)
                    publisher = publisher or next(subject.get_components("common_name"), "")
                    return {"status": "valid", "publisher": " ".join(publisher.split())[:120]}
    except AuthenticodeNotSignedError:
        return {"status": "unsigned"}
    except AuthenticodeInvalidDigestError:
        return {"status": "bad_digest"}
    except (OSError, ValueError, ParseError, VerificationError):
        return {"status": "unverified"}
    return {"status": "unverified"}


def reference_bytes(url, maximum):
    request = Request(url, headers={"User-Agent": "pe-review-winget-reference"})
    with urlopen(request, timeout=5) as response:
        body = response.read(maximum + 1)
    if len(body) > maximum:
        raise ValueError("Reference response exceeds its size limit")
    return body


def installer_manifest_path(package, version):
    file_name = quote(f"{package.identifier}.installer.yaml", safe="")
    return f"{package.manifest_path}/{version}/{file_name}"


def release_reference(package, version, revision):
    path = installer_manifest_path(package, version)
    return {
        "status": "matched", "package": package.identifier, "version": version,
        "publisher": package.publisher, "source": f"{GITHUB_REPO}/{revision}/{path}",
    }


def manifest_hashes(package, version):
    relative_path = installer_manifest_path(package, version)
    try:
        document = yaml.safe_load(reference_bytes(f"{GITHUB_RAW}/{relative_path}", 64 * 1024))
    except HTTPError as error:
        if error.code == 404:
            return {}
        raise
    if document["PackageIdentifier"] != package.identifier or str(document["PackageVersion"]) != version:
        raise ValueError("Unexpected WinGet manifest")
    release = release_reference(package, version, "master")
    return {
        digest.casefold(): release
        for installer in document["Installers"]
        if isinstance(digest := installer.get("InstallerSha256"), str) and re.fullmatch(r"[0-9a-fA-F]{64}", digest)
    }


def version_key(version):
    return tuple(map(int, version.split(".")))


def recent_versions(package):
    versions = {package.reference_version}
    try:
        folders = json.loads(reference_bytes(f"{GITHUB_CONTENTS}/{package.manifest_path}", 1024 * 1024))
        discovered = [
            item["name"] for item in folders
            if item["type"] == "dir" and re.fullmatch(r"[0-9]+(?:\.[0-9]+){1,4}", item["name"])
        ]
        versions.update(sorted(discovered, key=version_key, reverse=True)[:RECENT_VERSIONS])
    except (OSError, KeyError, TypeError, ValueError):
        return [package.reference_version], False
    return sorted(versions, key=version_key, reverse=True), True


@lru_cache(maxsize=2)
def winget_catalog(window):
    catalog = {}
    complete = True
    with ThreadPoolExecutor(max_workers=8) as pool:
        jobs = []
        for package, (versions, discovered) in zip(WINGET_PACKAGES, pool.map(recent_versions, WINGET_PACKAGES)):
            complete = complete and discovered
            jobs.extend(pool.submit(manifest_hashes, package, version) for version in versions)
        for job in jobs:
            try:
                hashes = job.result()
            except (OSError, KeyError, TypeError, ValueError, yaml.YAMLError):
                complete = False
            else:
                if not hashes:
                    complete = False
                for digest, release in hashes.items():
                    catalog.setdefault(digest, release)
    return catalog, complete


@lru_cache(maxsize=1)
def pinned_winget_releases():
    # Exact fingerprints from the selected WinGet manifests at the recorded commit.
    snapshot = json.loads(Path(__file__).with_name("winget_reference.json").read_text(encoding="utf-8"))
    catalog = {}
    for package in WINGET_PACKAGES:
        entry = snapshot["packages"][package.identifier]
        release = release_reference(package, entry["version"], snapshot["revision"])
        for digest in entry["sha256"]:
            catalog[digest] = release
    return catalog


def lookup_winget_release(digest):
    # Only public package metadata is fetched. The file and digest stay on this server.
    digest = digest.casefold()
    if release := pinned_winget_releases().get(digest):
        return release.copy()
    catalog, complete = winget_catalog(int(time.time()) // 3600)
    return catalog.get(digest) or {
        "status": "no_match" if complete else "unavailable",
        "catalog_scope": ", ".join(package.display_name for package in WINGET_PACKAGES),
    }


def verified_release(result):
    signature = result.get("authenticode") or {}
    release = result.get("winget") or {}
    publisher = signature.get("publisher") or ""
    return (
        signature.get("status") == "valid"
        and release.get("status") == "matched"
        and bool(publisher)
        and publisher.casefold() == (release.get("publisher") or "").casefold()
    )


def occt_purpose(result):
    if verified_release(result) and result["winget"].get("package") == OCCT_PACKAGE:
        return "Theo OCBASE, OCCT có thể tạo tải cao cho CPU, GPU hoặc RAM để thử độ ổn định của máy."
    return None


if __name__ == "__main__":
    sys.stdout.buffer.write(json.dumps(inspect_authenticode(Path(sys.argv[1]))).encode("utf-8"))
