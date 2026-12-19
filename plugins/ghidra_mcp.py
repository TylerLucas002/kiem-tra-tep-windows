import os
from pathlib import Path
import re
import sys

from mcp.server.fastmcp import FastMCP

from plugins.ghidra_runtime import GhidraImageLimit, analyze_pe, analyze_pe_batch
from core.scan_limits import MAX_PE_ANALYSIS_BYTES, MAX_UPLOAD_BYTES, MAX_ZIP_PE_FILES

server = FastMCP("Ghidra PE Evidence")


@server.tool()
def analyze_uploaded_pe() -> dict:
    """Read the PE entry point, imports, and bounded static call sites for selected Windows APIs."""
    sample = Path(os.environ["PE_MCP_INPUT"])
    if not sample.is_file() or sample.stat().st_size > MAX_UPLOAD_BYTES:
        raise ValueError("The selected upload is unavailable or too large.")
    try:
        return analyze_pe(sample)
    except GhidraImageLimit:
        return {"status": "limited"}
    except TimeoutError:
        return {"status": "timeout"}
    except (OSError, RuntimeError, ValueError) as error:
        print(f"Ghidra evidence unavailable: {type(error).__name__}: {error}", file=sys.stderr)
        raise ValueError("Ghidra did not return evidence for this file.") from None


@server.tool()
def analyze_uploaded_zip_pe() -> dict:
    """Return separate static Ghidra evidence for the staged Windows files in one ZIP."""
    folder = Path(os.environ["PE_MCP_INPUT"])
    if not folder.is_dir():
        raise ValueError("The selected ZIP batch is unavailable.")
    samples = sorted(folder.iterdir())
    if not 0 < len(samples) <= MAX_ZIP_PE_FILES or any(
        not re.fullmatch(r"member-[0-9]{4}\.exe", sample.name)
        or sample.is_symlink() or not sample.is_file() or sample.stat().st_size > MAX_PE_ANALYSIS_BYTES
        for sample in samples
    ):
        raise ValueError("The selected ZIP batch is invalid or too large.")
    try:
        return analyze_pe_batch(samples)
    except (OSError, RuntimeError, ValueError) as error:
        print(f"Ghidra ZIP evidence unavailable: {type(error).__name__}: {error}", file=sys.stderr)
        raise ValueError("Ghidra did not return evidence for the ZIP batch.") from None


if __name__ == "__main__":
    server.run(transport="stdio")
