"""Web Log Visualizer - Entry Point

Processes Apache/NGINX log files and generates:
1. Parquet files (columnar, compressed) with attack detection flags
2. HTML dashboards with DuckDB WASM for interactive SQL filtering
"""

import logging
from pathlib import Path

from app.config import Config
from app.utils import get_version
from app.parser import parse_log_file, COLUMNS
from app.parquet_generator import entries_to_dataframe, save_parquet
from app.html_generator import generate_html

# Configure logging
logging.basicConfig(
    level=logging.DEBUG if Config.DEBUG else logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)


def process_log_file(log_path: Path, output_dir: Path) -> None:
    """
    Process a single log file: parse, detect attacks, generate Parquet and HTML.

    Args:
        log_path: Path to the input log file
        output_dir: Directory for output files (Parquet + HTML)
    """
    logger.info(f"Processing: {log_path.name}")

    # Parse log file
    entries = list(parse_log_file(str(log_path)))
    if not entries:
        logger.warning(f"No valid entries found in {log_path.name}")
        return

    logger.info(f"Parsed {len(entries)} entries from {log_path.name}")

    # Convert to DataFrame
    df = entries_to_dataframe(entries)

    # Generate output filenames
    base_name = log_path.stem
    parquet_path = output_dir / f"{base_name}.parquet"
    html_path = output_dir / f"{base_name}.html"

    # Save Parquet file
    save_parquet(df, parquet_path)
    logger.info(f"Created: {parquet_path.name}")

    # Generate HTML dashboard
    generate_html(
        parquet_filename=f"{base_name}.parquet",
        title=f"Log Analysis: {base_name}",
        output_path=html_path,
        columns=COLUMNS
    )
    logger.info(f"Created: {html_path.name}")


def main() -> None:
    """Run the log visualization application."""
    print(f"{Config.APP_NAME} v{get_version()}")

    # Ensure directories exist
    Config.INPUT_DIR.mkdir(exist_ok=True)
    Config.OUTPUT_DIR.mkdir(exist_ok=True)

    # Find all .log files
    log_files = list(Config.INPUT_DIR.glob("*.log"))

    if not log_files:
        logger.warning(f"No .log files found in {Config.INPUT_DIR}")
        return

    logger.info(f"Found {len(log_files)} log file(s)")

    # Process each log file
    for log_path in log_files:
        try:
            process_log_file(log_path, Config.OUTPUT_DIR)
        except Exception as e:
            logger.error(f"Error processing {log_path.name}: {e}")

    logger.info("Processing complete")


if __name__ == "__main__":
    main()
