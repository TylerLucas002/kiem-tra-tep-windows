import os
from pathlib import Path
import sys

from mcp.server.fastmcp import FastMCP

from ghidra_runtime import analyze_pe
from pe_scan import MAX_FILE_SIZE

server = FastMCP("Ghidra PE Evidence")


@server.tool()
def analyze_uploaded_pe() -> dict:
    """Read entry point, declared imports and selected-function calls from the authorized Windows PE."""
    sample = Path(os.environ["PE_MCP_INPUT"])
    if not sample.is_file() or sample.stat().st_size > MAX_FILE_SIZE:
        raise ValueError("The selected upload is unavailable or too large.")
    try:
        return analyze_pe(sample)
    except (OSError, RuntimeError, ValueError) as error:
        print(f"Ghidra evidence unavailable: {type(error).__name__}: {error}", file=sys.stderr)
        raise ValueError("Ghidra did not return evidence for this file.") from None


if __name__ == "__main__":
    server.run(transport="stdio")
