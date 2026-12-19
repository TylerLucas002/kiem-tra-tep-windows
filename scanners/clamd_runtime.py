import atexit
import logging
import os
from pathlib import Path
import socket
import subprocess
from tempfile import TemporaryDirectory
from threading import Lock, Timer
from time import monotonic, sleep

from core.scan_limits import CLAMAV_SCAN_SECONDS, MAX_CLAMAV_FILES, MAX_CLAMAV_SCAN_MB, MAX_UPLOAD_MB


logger = logging.getLogger(__name__)
START_TIMEOUT = 45
IDLE_SECONDS = 120


def daemon_config(database, address, *, detect_pua=False):
    return (
        "Foreground yes\n"
        f"DatabaseDirectory {database}\n"
        f"LocalSocket {address}\n"
        "LocalSocketMode 600\n"
        "DisableCache yes\n"
        "ConcurrentDatabaseReload no\n"
        "MaxThreads 1\n"
        f"DetectPUA {'yes' if detect_pua else 'no'}\n"
        f"MaxFileSize {MAX_UPLOAD_MB}M\n"
        f"MaxScanSize {MAX_CLAMAV_SCAN_MB}M\n"
        f"MaxFiles {MAX_CLAMAV_FILES}\n"
        f"MaxScanTime {CLAMAV_SCAN_SECONDS * 1000}\n"
        "HeuristicScanPrecedence no\n"
        "AlertExceedsMax yes\n"
        "AlertEncrypted yes\n"
    )


def request(address, command, timeout):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(timeout)
        connection.connect(str(address))
        connection.sendall(command + b"\0")
        response = bytearray()
        while len(response) < 4096:
            chunk = connection.recv(4096 - len(response))
            if not chunk:
                break
            response.extend(chunk)
            if response.endswith(b"\0") and response.count(0) == 1:
                return bytes(response[:-1])
    raise OSError("Invalid clamd response")


class ClamdRuntime:
    def __init__(self):
        self.lock = Lock()
        self.directory = None
        self.process = None
        self.address = None
        self.identity = None
        self.idle_timer = None
        self.idle_deadline = 0

    def _start(self, executable, database, identity, *, detect_pua):
        self.directory = TemporaryDirectory(prefix="review-clamd-")
        directory = Path(self.directory.name)
        self.address = directory / "clamd.sock"
        configuration = directory / "clamd.conf"
        configuration.write_text(daemon_config(database, self.address, detect_pua=detect_pua), encoding="utf-8")
        with (directory / "clamd.log").open("wb") as output:
            self.process = subprocess.Popen(
                [executable, f"--config-file={configuration}"], stdout=output, stderr=output,
            )
        deadline = monotonic() + START_TIMEOUT
        while self.process.poll() is None and monotonic() < deadline:
            try:
                if request(self.address, b"zPING", 0.5) == b"PONG":
                    self.identity = identity
                    return
            except OSError:
                sleep(0.2)
        if self.process.poll() is not None:
            with (directory / "clamd.log").open("rb") as output:
                logger.warning("clamd startup log: %s", output.read(1500).decode(errors="replace"))
        raise OSError("clamd did not become ready")

    def _close(self):
        if self.idle_timer:
            self.idle_timer.cancel()
            self.idle_timer = None
        if self.process is not None and self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait()
        self.process = None
        self.identity = None
        if self.directory:
            self.directory.cleanup()
            self.directory = None

    def close(self):
        with self.lock:
            self._close()

    def _close_if_idle(self):
        with self.lock:
            if monotonic() >= self.idle_deadline:
                self._close()

    def _ensure_running(self, executable, database, identity, *, detect_pua=False):
        if self.identity == identity and self.process is not None and self.process.poll() is None:
            return True
        self._close()
        self._start(executable, database, identity, detect_pua=detect_pua)
        return False

    def _keep_alive(self):
        if self.idle_timer:
            self.idle_timer.cancel()
        self.idle_deadline = monotonic() + IDLE_SECONDS
        self.idle_timer = Timer(IDLE_SECONDS, self._close_if_idle)
        self.idle_timer.daemon = True
        self.idle_timer.start()

    def prepare(self, executable, database, identity, *, detect_pua=False):
        with self.lock:
            try:
                self._ensure_running(executable, database, identity, detect_pua=detect_pua)
            except OSError:
                self._close()
                raise
            self._keep_alive()

    def scan(self, executable, database, identity, sample, *, detect_pua=False):
        with self.lock:
            try:
                reused = self._ensure_running(executable, database, identity, detect_pua=detect_pua)
                path = os.fsencode(sample.resolve())
                try:
                    response = request(self.address, b"zSCAN " + path, CLAMAV_SCAN_SECONDS + 15)
                except TimeoutError as error:
                    raise subprocess.TimeoutExpired("clamd", CLAMAV_SCAN_SECONDS + 15) from error
                prefix = path + b": "
                if not response.startswith(prefix):
                    raise OSError("Unexpected clamd response")
                outcome = response[len(prefix):].decode("ascii")
                if outcome != "OK" and not outcome.endswith(" FOUND"):
                    raise OSError("clamd could not scan the sample")
            except (OSError, UnicodeError, subprocess.TimeoutExpired):
                self._close()
                raise
            self._keep_alive()
            return outcome, reused


clamd = ClamdRuntime()
atexit.register(clamd.close)
