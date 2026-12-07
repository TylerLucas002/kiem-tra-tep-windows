from concurrent.futures import ThreadPoolExecutor
import logging
from pathlib import Path
from threading import Lock
from time import monotonic

from scan_service import check_upload


SAMPLE_NAME = "demo_can_kiem_tra.exe"
WAIT_SECONDS = 75
FILE = Path(__file__).resolve().parent / "samples" / SAMPLE_NAME
logger = logging.getLogger(__name__)
executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="sample-review")
lock = Lock()
current_review = None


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
