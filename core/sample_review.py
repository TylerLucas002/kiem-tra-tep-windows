from concurrent.futures import ThreadPoolExecutor
import logging
import platform
from threading import Lock
from time import monotonic

from ai.cloud_model import prepare_model
from plugins.ghidra_runtime import find_runtime
from core.paths import SAMPLES_DIR
from core.scan_service import check_upload, start_clamav_preload
from scanners.yara_forge import start_preload as start_forge_preload


SAMPLE_NAME = "demo_can_kiem_tra.exe"
WAIT_SECONDS = 75
FILE = SAMPLES_DIR / SAMPLE_NAME
logger = logging.getLogger(__name__)
executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="sample-review")
runtime_executor = ThreadPoolExecutor(max_workers=4, thread_name_prefix="demo-runtime")
lock = Lock()
current_review = None
runtime_preparation_started = False


class SampleReview:
    def __init__(self, options):
        self.started_at = monotonic()
        self.step = "Đang chuẩn bị tệp mẫu…"
        self.future = executor.submit(self.scan, options)

    def elapsed(self):
        return monotonic() - self.started_at

    def advance(self, step):
        logger.info("Sample scan after %.1fs: %s", self.elapsed(), step)
        self.step = step

    def scan(self, options):
        return check_upload(FILE.read_bytes(), **options, progress=self.advance, verify_publisher=False)


def start_sample_review(options):
    global current_review
    with lock:
        if current_review is None or current_review.future.done():
            current_review = SampleReview(options)
        return current_review


def prepare_demo_runtime(*, use_cpu_model):
    global runtime_preparation_started
    with lock:
        if runtime_preparation_started:
            return
        start_forge_preload(runtime_executor)
        if platform.system() == "Linux" and platform.machine() in {"x86_64", "AMD64"}:
            start_clamav_preload(runtime_executor)
            runtime_executor.submit(prepare_asset, "Ghidra", find_runtime)
            if use_cpu_model:
                runtime_executor.submit(prepare_cpu_models)
        runtime_preparation_started = True


def prepare_cpu_models():
    prepare_asset("Qwen 0.5B", prepare_model)
    prepare_asset("Qwen 1.5B", prepare_model, narrative=True)


def prepare_asset(name, prepare, **options):
    started_at = monotonic()
    try:
        prepare(**options)
    except (OSError, RuntimeError, ValueError):
        logger.warning("Couldn't prepare %s before the first scan", name, exc_info=True)
    else:
        logger.info("Prepared %s in %.1fs", name, monotonic() - started_at)
