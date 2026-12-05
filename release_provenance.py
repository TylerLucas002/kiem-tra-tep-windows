from concurrent.futures import ThreadPoolExecutor
from functools import lru_cache
import json
import logging
from pathlib import Path
import re
import subprocess
import sys
import time
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import yaml


logger = logging.getLogger(__name__)
PACKAGE = "OCBase.OCCT.Personal"
PUBLISHER = "OCBASE"
REFERENCE_VERSION = "17.2.7.0"
MANIFEST_PATH = "manifests/o/OCBase/OCCT/Personal"
GITHUB_REPO = "https://github.com/microsoft/winget-pkgs/blob/master"
GITHUB_CONTENTS = "https://api.github.com/repos/microsoft/winget-pkgs/contents"
GITHUB_RAW = "https://raw.githubusercontent.com/microsoft/winget-pkgs/master"
RECENT_VERSIONS = 6


def verify_authenticode(sample):
    try:
        check = subprocess.run(
            [sys.executable, str(Path(__file__).resolve()), str(sample)],
            capture_output=True, timeout=25, check=True,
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


def manifest_hashes(version):
    relative_path = f"{MANIFEST_PATH}/{version}/{PACKAGE}.installer.yaml"
    try:
        document = yaml.safe_load(reference_bytes(f"{GITHUB_RAW}/{relative_path}", 64 * 1024))
    except HTTPError as error:
        if error.code == 404:
            return {}
        raise
    if document["PackageIdentifier"] != PACKAGE or str(document["PackageVersion"]) != version:
        raise ValueError("Unexpected WinGet manifest")
    release = {
        "status": "matched", "package": PACKAGE, "version": version,
        "publisher": PUBLISHER, "source": f"{GITHUB_REPO}/{relative_path}",
    }
    return {
        digest.casefold(): release
        for installer in document["Installers"]
        if isinstance(digest := installer.get("InstallerSha256"), str) and re.fullmatch(r"[0-9a-fA-F]{64}", digest)
    }


@lru_cache(maxsize=2)
def winget_catalog(window):
    complete = True
    versions = {REFERENCE_VERSION}
    try:
        folders = json.loads(reference_bytes(f"{GITHUB_CONTENTS}/{MANIFEST_PATH}", 1024 * 1024))
        discovered = [
            item["name"] for item in folders
            if item["type"] == "dir" and re.fullmatch(r"[0-9]+(?:\.[0-9]+){1,4}", item["name"])
        ]
        versions.update(sorted(discovered, key=lambda value: tuple(map(int, value.split("."))), reverse=True)[:RECENT_VERSIONS])
    except (OSError, KeyError, TypeError, ValueError):
        complete = False

    catalog = {}
    with ThreadPoolExecutor(max_workers=4) as pool:
        jobs = [pool.submit(manifest_hashes, version) for version in sorted(versions)]
        for job in jobs:
            try:
                hashes = job.result()
            except (OSError, KeyError, TypeError, ValueError, yaml.YAMLError):
                complete = False
            else:
                if not hashes:
                    complete = False
                catalog.update(hashes)
    return catalog, complete


def lookup_winget_release(digest):
    # Only public package metadata is fetched. The file and digest stay on this server.
    catalog, complete = winget_catalog(int(time.time()) // 3600)
    return catalog.get(digest) or {
        "status": "no_match" if complete else "unavailable",
        "package": PACKAGE,
    }


def verified_release(result):
    signature = result.get("authenticode") or {}
    release = result.get("winget") or {}
    return (
        signature.get("status") == "valid"
        and release.get("status") == "matched"
        and signature["publisher"].casefold() == release["publisher"].casefold()
    )


if __name__ == "__main__":
    sys.stdout.buffer.write(json.dumps(inspect_authenticode(Path(sys.argv[1]))).encode("utf-8"))
