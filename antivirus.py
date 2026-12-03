from datetime import datetime, timezone
import hashlib
import logging
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import time
from urllib.request import urlopen


logger = logging.getLogger(__name__)
EICAR_URL = "https://secure.eicar.org/eicar.com.txt"
EICAR_SHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
ENGINE_MESSAGES = {
    "clear": "ClamAV đã quét tệp và chưa phát hiện mã độc trong lần này.",
    "detected": "ClamAV phát hiện dấu hiệu mã độc và trả về tên nhận diện.",
    "test": "ClamAV nhận ra EICAR, tệp lành chuẩn dùng để thử bộ quét virus.",
    "partial": "ClamAV chưa kiểm tra được toàn bộ nội dung do tệp có phần bị khóa hoặc vượt giới hạn đọc.",
    "unavailable": "ClamAV chưa quét xong tệp. Chưa có kết quả từ bộ quét virus.",
}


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


def scan_antivirus(data):
    result = {"engine": "ClamAV", "status": "unavailable", "signature": None, "database_checked_at": None}
    scanner = shutil.which("clamscan")
    if not scanner:
        logger.warning("ClamAV executable not installed")
        return result
    try:
        database, checked = select_database()
        if not database:
            return result
        result["database_checked_at"] = checked
        with tempfile.TemporaryDirectory(prefix="clam-upload-") as directory:
            sample = Path(directory) / "sample.bin"
            sample.write_bytes(data)
            process = subprocess.run(
                [scanner, f"--database={database}", "--stdout", "--no-summary", "--infected",
                 "--max-filesize=10M", "--max-scansize=30M", "--max-files=1000",
                 "--alert-exceeds-max=yes", "--alert-encrypted=yes", "--", str(sample)],
                capture_output=True, text=True, errors="replace", timeout=60, check=False,
            )
        if process.returncode == 0:
            result["status"] = "clear"
        elif process.returncode == 1:
            findings = re.findall(r"^.*: ([A-Za-z0-9_.-]+) FOUND\r?$", process.stdout, re.MULTILINE)
            alert = next((name for name in findings if not name.startswith(("Heuristics.Limits.", "Heuristics.Encrypted."))), None)
            if alert:
                result["signature"] = alert
                result["status"] = "test" if hashlib.sha256(data).hexdigest() == EICAR_SHA256 and "eicar" in alert.casefold() else "detected"
            elif findings:
                result.update(status="partial", signature=findings[0])
        else:
            logger.warning("ClamAV scan failed (%s) %s", process.returncode, (process.stderr or process.stdout)[-800:])
    except (OSError, subprocess.TimeoutExpired) as error:
        logger.warning("ClamAV scan unavailable (%s)", type(error).__name__)
    return result
