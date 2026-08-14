"""Application configuration.

Centralizes all configuration settings, loaded from environment variables
with sensible defaults.
"""

import os
from pathlib import Path


class Config:
    """Application configuration loaded from environment variables.

    All configuration values can be overridden via environment variables.

    Attributes:
        APP_NAME: Application name, from APP_NAME env var (default: "weblog-visualizer").
        VERSION: Application version string.
        DEBUG: Enable debug logging, from DEBUG env var (default: False).
        INPUT_DIR: Path to input log files, from INPUT_DIR env var (default: "inputs").
        OUTPUT_DIR: Path for output files, from OUTPUT_DIR env var (default: "outputs").
    """

    # Application info
    APP_NAME = os.getenv("APP_NAME", "weblog-visualizer")
    VERSION = "1.0.0"

    # Runtime settings
    DEBUG = os.getenv("DEBUG", "false").lower() == "true"

    # Directory paths (relative to working directory)
    INPUT_DIR = Path(os.getenv("INPUT_DIR", "inputs"))
    OUTPUT_DIR = Path(os.getenv("OUTPUT_DIR", "outputs"))
