from collections import OrderedDict
from datetime import datetime, timezone
import hashlib
import logging
import os
from pathlib import Path
from platform import system
import re
import shutil
import subprocess
from threading import Lock
import time
from urllib.request import urlopen

from clamd_runtime import clamd
from scan_limits import (
    CLAMAV_EXTENDED_FILES, CLAMAV_EXTENDED_SCAN_MB, CLAMAV_EXTENDED_SCAN_SECONDS, CLAMAV_SCAN_SECONDS,
    MAX_CLAMAV_FILES, MAX_CLAMAV_SCAN_MB, MAX_UPLOAD_MB,
)


logger = logging.getLogger(__name__)
EICAR_URL = "https://secure.eicar.org/eicar.com.txt"
EICAR_SHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
ENGINE_MESSAGES = {
    "clear": "ClamAV đã quét tệp và chưa phát hiện mã độc trong lần này.",
    "detected": "ClamAV phát hiện dấu hiệu mã độc và trả về tên nhận diện.",
    "pua": "ClamAV cảnh báo ứng dụng có thể không mong muốn (PUA). Cần xác minh thêm trước khi mở.",
    "test": "ClamAV nhận ra EICAR, tệp lành chuẩn dùng để thử bộ quét virus.",
    "partial": "ClamAV chưa kiểm tra được toàn bộ nội dung do tệp có phần bị khóa hoặc vượt giới hạn đọc.",
    "unavailable": "ClamAV chưa quét xong tệp. Chưa có kết quả từ bộ quét virus.",
    "skipped": "Web dừng trước bước ClamAV vì SHA-256 đã khớp mẫu ZIP bomb.",
}
CLAMAV_LIMIT_REASONS = {
    "maxfiles": "file_count",
    "maxfilesize": "file_size",
    "maxscansize": "scan_size",
    "maxrecursion": "recursion",
}
INCOMPLETE_ALERT_PREFIXES = ("heuristics.limits.", "heuristics.encrypted.")
PUBLIC_SCAN_TTL_SECONDS = 10 * 60
MAX_PUBLIC_SCAN_RESULTS = 16
public_scan_results = OrderedDict()
public_scan_lock = Lock()


def fetch_eicar():
    with urlopen(EICAR_URL, timeout=15) as response:
        data = response.read(69)
    if len(data) != 68 or hashlib.sha256(data).hexdigest() != EICAR_SHA256:
        raise ValueError("Unexpected EICAR test data")
    return data


def has_database(directory):
    return all(
        any((directory / f"{name}.{extension}").is_file() for extension in ("cvd", "cld"))
        for name in ("main", "daily", "bytecode")
    )


def select_database():
    if configured := os.environ.get("PE_CLAM_DB"):
        directory = Path(configured).resolve()
        return (directory, None) if has_database(directory) else (None, None)

    update = shutil.which("freshclam")
    if update:
        directory = (Path.home() / ".cache" / "pe-review" / "clamav").resolve()
        directory.mkdir(parents=True, exist_ok=True)
        checked = directory / "last-checked"
        attempted = directory / "last-attempt"
        recent_check = checked.exists() and time.time() - checked.stat().st_mtime < 86400
        recent_attempt = attempted.exists() and time.time() - attempted.stat().st_mtime < 1800
        if not (recent_check and has_database(directory)) and not recent_attempt:
            attempted.touch()
            config = directory / "freshclam.conf"
            config.write_text(
                "DatabaseMirror database.clamav.net\nConnectTimeout 12\nReceiveTimeout 45\nMaxAttempts 1\n",
                encoding="utf-8",
            )
            try:
                result = subprocess.run(
                    [update, f"--config-file={config}", f"--datadir={directory}", "--stdout"],
                    capture_output=True, text=True, errors="replace", timeout=180, check=False,
                )
                if result.returncode == 0 and has_database(directory):
                    checked.touch()
                    logger.info("ClamAV official database ready")
                else:
                    logger.warning("ClamAV signature update failed (%s) %s", result.returncode, result.stdout[-1300:])
            except (OSError, subprocess.TimeoutExpired) as error:
                logger.warning("ClamAV signature update failed (%s)", type(error).__name__)
        if has_database(directory):
            timestamp = datetime.fromtimestamp(checked.stat().st_mtime, timezone.utc).isoformat() if checked.exists() else None
            return directory, timestamp

    system_database = Path("/var/lib/clamav")
    return (system_database, None) if has_database(system_database) else (None, None)


def clamav_cache_key(scanner, database, digest, options):
    def file_identity(path):
        info = path.stat()
        return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns

    try:
        definitions = tuple((entry.name, file_identity(entry)) for entry in sorted(database.iterdir()) if entry.is_file())
        return digest, scanner, file_identity(Path(scanner)), str(database), definitions, tuple(options)
    except OSError:
        return None


def scan_antivirus(sample, sha256, *, extended=False, detect_pua=False, cache_public_release=False,
                   fresh_scan=False, prefer_resident=False):
    result = {"engine": "ClamAV", "status": "unavailable", "signature": None, "database_checked_at": None}
    scan_seconds = CLAMAV_EXTENDED_SCAN_SECONDS if extended else CLAMAV_SCAN_SECONDS
    scan_mb = CLAMAV_EXTENDED_SCAN_MB if extended else MAX_CLAMAV_SCAN_MB
    max_files = CLAMAV_EXTENDED_FILES if extended else MAX_CLAMAV_FILES
    scanner = shutil.which("clamscan")
    if not scanner:
        logger.warning("ClamAV executable not installed")
        result["reason"] = "runtime"
        return result
    try:
        database, checked = select_database()
        if not database:
            result["reason"] = "database"
            return result
        result["database_checked_at"] = checked
        result.update(time_limit_seconds=scan_seconds, scan_limit_mb=scan_mb, file_count_limit=max_files)
        pua_options = ["--detect-pua=yes", "--heuristic-scan-precedence=no"] if detect_pua else []
        options = [
            f"--max-filesize={MAX_UPLOAD_MB}M", f"--max-scansize={scan_mb}M", f"--max-files={max_files}",
            f"--max-scantime={scan_seconds * 1000}", "--alert-exceeds-max=yes", "--alert-encrypted=yes", *pua_options,
        ]
        cache_key = clamav_cache_key(scanner, database, sha256, options) if cache_public_release and not fresh_scan else None
        if cache_key is not None:
            with public_scan_lock:
                previous = public_scan_results.get(cache_key)
                if previous:
                    deadline, cached = previous
                    if time.monotonic() < deadline:
                        public_scan_results.move_to_end(cache_key)
                        return {**cached, "cached": True, "database_checked_at": checked}
                    del public_scan_results[cache_key]
        result["pua_enabled"] = detect_pua
        result["fresh_scan"] = fresh_scan
        process = None
        use_daemon = prefer_resident and not (extended or detect_pua) and system() == "Linux"
        if use_daemon and (daemon := shutil.which("clamd")):
            identity = clamav_cache_key(daemon, database, "", options)
            if identity is not None:
                try:
                    outcome, reused = clamd.scan(daemon, database, identity, sample)
                except (OSError, UnicodeError) as error:
                    logger.warning("Resident ClamAV unavailable (%s), using clamscan", type(error).__name__)
                else:
                    result.update(runner="clamd", engine_reused=reused)
                    process = subprocess.CompletedProcess([daemon], int(outcome != "OK"), f"{sample}: {outcome}\n", "")
        if process is None:
            clamd.close()
            cache_options = ["--disable-cache"] if fresh_scan else []
            process = subprocess.run(
                [scanner, f"--database={database}", "--stdout", "--infected", *options, *cache_options, "--", str(sample)],
                capture_output=True, text=True, errors="replace", timeout=scan_seconds + 60, check=False,
                env={**os.environ, "LC_ALL": "C"},
            )
            if fresh_scan:
                result["runner"] = "clamscan"
        statistics = re.search(r"^Data scanned:\s+(\d+(?:\.\d+)? (?:[KMGT]i?)?B)\s*$", process.stdout, re.MULTILINE)
        if statistics:
            result["data_scanned"] = statistics.group(1)
        if process.returncode == 0:
            count = re.search(r"^Scanned files:[ \t]+(\d+)\s*$", process.stdout, re.MULTILINE)
            completed = result.get("runner") == "clamd" or (count and int(count.group(1)) > 0)
            result["status"] = "clear" if completed else "partial"
            if result["status"] == "partial":
                result["reason"] = "empty_scan"
        elif process.returncode == 1:
            findings = re.findall(r"^.*: ([A-Za-z0-9_.-]+) FOUND\r?$", process.stdout, re.MULTILINE)
            pua = next((name for name in findings if name.casefold().startswith("pua.")), None)
            incomplete = next((name for name in findings if name.casefold().startswith(INCOMPLETE_ALERT_PREFIXES)), None)
            alert = next((name for name in findings if not name.casefold().startswith((*INCOMPLETE_ALERT_PREFIXES, "pua."))), None)
            if alert:
                result["signature"] = alert
                result["status"] = "test" if sha256 == EICAR_SHA256 and "eicar" in alert.casefold() else "detected"
            elif pua:
                result.update(status="pua", signature=pua)
            if incomplete:
                limit_name = incomplete.rsplit(".", 1)[-1].casefold()
                if incomplete.casefold().startswith("heuristics.encrypted."):
                    reason = "encrypted"
                elif "time" in limit_name:
                    reason = "timeout"
                else:
                    reason = CLAMAV_LIMIT_REASONS.get(limit_name, "scan_limit")
                if alert or pua:
                    result["coverage_reason"] = reason
                else:
                    result.update(status="partial", signature=incomplete, reason=reason)
        else:
            logger.warning("ClamAV scan failed (%s) %s", process.returncode, (process.stderr or process.stdout)[-800:])

        if (cache_key is not None and result["status"] == "clear" and statistics
                and float(statistics.group(1).split()[0]) > 0
                and cache_key == clamav_cache_key(scanner, database, sha256, options)):
            result["scanned_at"] = datetime.now(timezone.utc).isoformat()
            with public_scan_lock:
                public_scan_results[cache_key] = (time.monotonic() + PUBLIC_SCAN_TTL_SECONDS, result.copy())
                public_scan_results.move_to_end(cache_key)
                if len(public_scan_results) > MAX_PUBLIC_SCAN_RESULTS:
                    public_scan_results.popitem(last=False)
    except (OSError, subprocess.TimeoutExpired) as error:
        if isinstance(error, subprocess.TimeoutExpired):
            result["reason"] = "timeout"
        logger.warning("ClamAV scan unavailable (%s)", type(error).__name__)
    return result
