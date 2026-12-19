"""Resolve repository resources independently of the Streamlit working directory."""

from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SAMPLES_DIR = PROJECT_ROOT / "samples"
ASSETS_DIR = PROJECT_ROOT / "assets"
