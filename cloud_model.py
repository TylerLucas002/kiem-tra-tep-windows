import json
import os
from pathlib import Path
import subprocess
import tempfile

from ghidra_runtime import download, install_runtime

MODEL_NAME = "Qwen2.5-0.5B-Instruct · CPU Streamlit"
LLAMA_RELEASE = (
    "https://github.com/ggml-org/llama.cpp/releases/download/b12927/llama-b12927-bin-ubuntu-x64.tar.gz",
    "fcd6eb9f13aec787d1e506a8e6425abd08c97f38096faec8c537fdcee06146a0",
)
MODEL_RELEASE = (
    "https://huggingface.co/Qwen/Qwen2.5-0.5B-Instruct-GGUF/resolve/9217f5db79a29953eb74d5343926648285ec7e67/qwen2.5-0.5b-instruct-q4_k_m.gguf",
    "74a4da8c9fdbcd15bd1f6d01d621410d31c6fc00986f5eb687824e7b93d7a9db",
)


def select_evidence(messages, schema):
    root = Path(os.environ.get("PE_RUNTIME_ROOT", Path.home() / ".cache/pe-review/runtime"))
    root.mkdir(parents=True, exist_ok=True)
    engine = root / "llama-b12927"
    model = root / "qwen2.5-0.5b-instruct-q4_k_m.gguf"
    install_runtime(engine, LLAMA_RELEASE, zipped=False)

    with tempfile.TemporaryDirectory(prefix="report-", dir=root) as directory:
        if not model.is_file():
            pending = Path(directory) / "model.gguf"
            download(pending, *MODEL_RELEASE)
            pending.rename(model)
        prompt = Path(directory) / "prompt.txt"
        grammar = Path(directory) / "response.json"
        prompt.write_text("".join(f"<|im_start|>{item['role']}\n{item['content']}<|im_end|>\n" for item in messages) + "<|im_start|>assistant\n", encoding="utf-8")
        grammar.write_text(json.dumps(schema), encoding="utf-8")
        process = subprocess.run([
            str(engine / "llama-completion"), "--model", str(model), "--file", str(prompt),
            "--json-schema-file", str(grammar), "--ctx-size", "2048", "--n-predict", "96",
            "--threads", "2", "--n-gpu-layers", "0", "--temp", "0", "--no-display-prompt", "--no-conversation",
        ], cwd=engine, env={"PATH": os.environ.get("PATH", ""), "LD_LIBRARY_PATH": str(engine), "HOME": str(Path.home())},
            capture_output=True, timeout=45, encoding="utf-8", errors="replace")
        if process.returncode:
            raise RuntimeError(process.stderr[-900:].strip() or "llama-completion exited without a result")
        output = process.stdout.strip()
        return json.JSONDecoder().raw_decode(output[output.index("{"):])[0]
