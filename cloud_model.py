import json
import os
from pathlib import Path
import subprocess
import tempfile
from threading import Lock

from deploy.runtime.pe_review_runtime.install import download, install_runtime

MODEL_NAME = "Qwen2.5-0.5B-Instruct · CPU Streamlit"
REVIEW_MODEL_NAME = "Qwen2.5-1.5B-Instruct · CPU Streamlit"
REVIEW_TOKENS = 300
LLAMA_RELEASE = (
    "https://github.com/ggml-org/llama.cpp/releases/download/b12927/llama-b12927-bin-ubuntu-x64.tar.gz",
    "fcd6eb9f13aec787d1e506a8e6425abd08c97f38096faec8c537fdcee06146a0",
)
MODEL_RELEASE = (
    "https://huggingface.co/Qwen/Qwen2.5-0.5B-Instruct-GGUF/resolve/9217f5db79a29953eb74d5343926648285ec7e67/qwen2.5-0.5b-instruct-q4_k_m.gguf",
    "74a4da8c9fdbcd15bd1f6d01d621410d31c6fc00986f5eb687824e7b93d7a9db",
)
REVIEW_MODEL_RELEASE = (
    "https://huggingface.co/Qwen/Qwen2.5-1.5B-Instruct-GGUF/resolve/91cad51170dc346986eccefdc2dd33a9da36ead9/qwen2.5-1.5b-instruct-q4_k_m.gguf",
    "6a1a2eb6d15622bf3c96857206351ba97e1af16c30d7a74ee38970e434e9407e",
)
asset_lock = Lock()


def prepare_model(*, narrative=False):
    root = Path(os.environ.get("PE_RUNTIME_ROOT", Path.home() / ".cache/pe-review/runtime"))
    root.mkdir(parents=True, exist_ok=True)
    engine = root / "llama-b12927"
    release = REVIEW_MODEL_RELEASE if narrative else MODEL_RELEASE
    model = root / release[0].rsplit("/", 1)[-1]
    if engine.is_dir() and model.is_file():
        return engine, model
    with asset_lock:
        install_runtime(engine, LLAMA_RELEASE, zipped=False)
        if not model.is_file():
            with tempfile.TemporaryDirectory(prefix="model-", dir=root) as directory:
                pending = Path(directory) / "model.gguf"
                download(pending, *release)
                pending.rename(model)
    return engine, model


def run_model(messages, schema, *, narrative=False, max_tokens=None):
    engine, model = prepare_model(narrative=narrative)
    output_tokens = max_tokens if max_tokens is not None else (REVIEW_TOKENS if narrative else 96)
    with tempfile.TemporaryDirectory(prefix="report-", dir=model.parent) as directory:
        prompt = Path(directory) / "prompt.txt"
        grammar = Path(directory) / "response.json"
        prompt.write_text("".join(f"<|im_start|>{item['role']}\n{item['content']}<|im_end|>\n" for item in messages) + "<|im_start|>assistant\n", encoding="utf-8")
        grammar.write_text(json.dumps(schema), encoding="utf-8")
        process = subprocess.run([
            str(engine / "llama-completion"), "--model", str(model), "--file", str(prompt),
            "--json-schema-file", str(grammar), "--ctx-size", "2048", "--n-predict", str(output_tokens),
            "--threads", "2", "--n-gpu-layers", "0", "--temp", "0", "--no-display-prompt", "--no-conversation",
        ], cwd=engine, env={"PATH": os.environ.get("PATH", ""), "LD_LIBRARY_PATH": str(engine), "HOME": str(Path.home())},
            capture_output=True, timeout=60 if narrative else 45, encoding="utf-8", errors="replace")
        if process.returncode:
            raise RuntimeError(process.stderr[-900:].strip() or "llama-completion exited without a result")
        output = process.stdout.strip()
        report = json.JSONDecoder().raw_decode(output[output.index("{"):])[0]
        return report, REVIEW_MODEL_NAME if narrative else MODEL_NAME
