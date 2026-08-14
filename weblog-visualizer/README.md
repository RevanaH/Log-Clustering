# Web Log Visualizer

## Overview

Web Log Visualizer converts Apache/NGINX server log files into interactive HTML dashboards with built-in security attack detection. It uses DuckDB WASM for in-browser SQL queries, enabling analysis of millions of log entries without loading entire datasets into memory.

## Features

- **Log Parsing**: Parses Apache/NGINX combined log format with URL-decoding and Base64 detection
- **Attack Detection**: Identifies 9 types of web attacks (SQL injection, XSS, path traversal, command injection, RCE, LFI, RFI, scanner activity, webshell probing)
- **Columnar Storage**: Outputs compressed Parquet files for efficient querying
- **Interactive Dashboard**: Browser-based visualization with DuckDB WASM for SQL filtering
- **Memory-Safe Pagination**: Uses `LIMIT/OFFSET` queries to handle large datasets without browser crashes
- **WHERE Clause Filtering**: Custom SQL WHERE expressions with real-time validation
- **CSV Export**: Export filtered results respecting column visibility settings
- **Column Controls**: Show/hide columns and resize column widths
- **Non-HTTP Request Handling**: Gracefully handles empty requests and binary protocol data (e.g., BitTorrent)

## Requirements

- **Python**: 3.11+
- **Dependencies**:
  - `pandas>=2.0.0`
  - `pyarrow>=14.0.0`
- **Docker**: 20.10+ (optional, for containerized deployment)
- **Browser**: Modern browser with WebAssembly support (Chrome, Firefox, Safari, Edge)

## Installation

### Using pip

```bash
git clone https://github.com/mahendradata/weblog-visualizer
cd weblog-visualizer
pip install -r requirements.txt
```

### Using Docker

```bash
git clone https://github.com/mahendradata/weblog-visualizer
cd weblog-visualizer
docker compose build
```

## Usage

### Option A: Python (Development)

```bash
# Place log files in inputs/
cp your-access.log inputs/

# Process logs
python main.py

# Serve the dashboard (required for WASM to fetch Parquet)
cd outputs
python -m http.server 8000

# Open http://localhost:8000/your-access.html
```

### Option B: Docker Compose (Recommended)

```bash
# Place log files in inputs/
cp your-access.log inputs/

# Build and run (processes logs + starts HTTP server)
docker compose up --build

# Open http://localhost:8000/your-access.html
```

The container automatically processes all `.log` files and starts an HTTP server on port 8000.

## Project Structure

```
weblog-visualizer/
├── main.py                  # Entry point - orchestrates the pipeline
├── requirements.txt         # Python dependencies
├── Dockerfile               # Container definition
├── docker-compose.yml       # Multi-container orchestration
├── entrypoint.sh            # Docker entrypoint script
├── inputs/                  # Place .log files here
├── outputs/                 # Generated .parquet and .html files
└── app/
    ├── __init__.py          # Package marker
    ├── config.py            # Configuration from environment variables
    ├── parser.py            # Log parser with dual-format support
    ├── attack_detector.py   # Regex-based attack pattern detection
    ├── parquet_generator.py # DataFrame to Parquet conversion
    ├── html_generator.py    # Interactive dashboard generator
    └── utils.py             # Utility functions
```

## API / Functions Reference

### main.py

| Function | Description |
|----------|-------------|
| `main()` | Discovers `.log` files in input directory and processes each one |
| `process_log_file(log_path, output_dir)` | Processes a single log file through the full pipeline |

### app/parser.py

| Function/Class | Description |
|----------------|-------------|
| `LogEntry` | Dataclass representing a parsed log entry with 22 fields |
| `parse_log_file(filepath)` | Generator yielding `LogEntry` for each line in the file |
| `parse_line(line, line_number)` | Parses a single log line into a `LogEntry` |
| `decode_value(value)` | URL-decodes and optionally Base64-decodes a string |
| `is_likely_base64(s)` | Checks if a string appears to be Base64-encoded |

### app/attack_detector.py

| Function/Class | Description |
|----------------|-------------|
| `AttackDetectionResult` | Dataclass containing detection results for 9 attack types |
| `detect_attacks(url)` | Analyzes a URL for common web attack patterns |

### app/parquet_generator.py

| Function | Description |
|----------|-------------|
| `entries_to_dataframe(entries)` | Converts list of `LogEntry` to pandas DataFrame |
| `save_parquet(df, output_path)` | Saves DataFrame to Parquet with Snappy compression |

### app/html_generator.py

| Function | Description |
|----------|-------------|
| `generate_html(parquet_filename, title, output_path, columns)` | Generates interactive HTML dashboard with DuckDB WASM |

## Configuration

### Environment Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `DEBUG` | `false` | Enable debug logging |
| `INPUT_DIR` | `inputs` | Directory containing input `.log` files |
| `OUTPUT_DIR` | `outputs` | Directory for output `.parquet` and `.html` files |
| `APP_NAME` | `weblog-visualizer` | Application name displayed in logs |

### Supported Log Format

**Apache/NGINX Combined Format** (standard HTTP requests):
```
host ident authuser [timestamp] "method url protocol" status size "referrer" "user-agent"
```

Example:
```
192.168.1.1 - - [01/Jan/2024:12:00:00 +0000] "GET /index.html HTTP/1.1" 200 1234 "-" "Mozilla/5.0"
```

**Non-HTTP Requests** (empty or binary data):
```
157.230.42.58 - - [29/Dec/2025:13:58:22 +0700] "" 400 0 "-" "-"
74.82.60.74 - - [22/Jan/2019:08:27:26 +0330] "\x13BitTorrent protocol..." 400 166 "-" "-"
```

### Output Columns

| Column | Description |
|--------|-------------|
| `line_number` | Original line number in log file |
| `host` | Client IP address |
| `ident` | Client identity (usually `-`) |
| `authuser` | Authenticated user (usually `-`) |
| `timestamp` | Request timestamp |
| `method` | HTTP method (GET, POST, etc.) or `-` for non-HTTP |
| `url` | Requested URL (URL-decoded) or raw request content |
| `protocol` | HTTP protocol version or `-` for non-HTTP |
| `status` | HTTP response status code |
| `size` | Response size in bytes |
| `referrer` | Referrer URL |
| `user_agent` | Client user agent string |
| `extra` | Additional log fields |

### Attack Detection Columns

Each column contains `o` (detected) or `-` (not detected):

| Column | Attack Type |
|--------|-------------|
| `is_sqli` | SQL Injection (UNION/SELECT, OR 1=1, sleep(), etc.) |
| `is_xss` | Cross-Site Scripting (`<script>`, event handlers, javascript:) |
| `is_path_traversal` | Path Traversal (`../`, URL-encoded variants) |
| `is_cmd_injection` | Command Injection (`;`, `|`, `&&`, command substitution) |
| `is_rce` | Remote Code Execution (PHP streams, system(), exec()) |
| `is_lfi` | Local File Inclusion (`/etc/passwd`, `/proc/self`) |
| `is_rfi` | Remote File Inclusion (remote PHP/ASP/JSP files) |
| `is_scanner` | Scanner/Reconnaissance (nikto, nmap, `.git/`, `.env`) |
| `is_webshell` | WebShell Probing (c99, r57, `cmd=` parameters) |

## Examples

### Example WHERE Queries in Dashboard

```sql
-- Find all error responses
status >= 400

-- Find potential SQL injection attempts
is_sqli = 'o'

-- Find requests from a specific IP
host = '192.168.1.1'

-- Find large responses (>10KB)
CAST(size AS INTEGER) > 10000

-- Combine multiple conditions
status = 404 AND is_scanner = 'o'

-- Filter by timestamp pattern
timestamp LIKE '%Jan/2024%'

-- Find POST requests to admin pages
method = 'POST' AND url LIKE '%admin%'

-- Find all detected attacks
is_sqli = 'o' OR is_xss = 'o' OR is_path_traversal = 'o' OR is_cmd_injection = 'o'
```

### Dashboard Features

1. **WHERE Filter Panel**: Enter custom DuckDB WHERE clauses with real-time validation
2. **Example Queries**: Click pre-built filters for common analysis tasks
3. **Column Names**: Click column names to insert them into your query
4. **Column Visibility**: Toggle individual columns with checkboxes
5. **Column Resizing**: Drag column borders to adjust widths
6. **Sorting**: Click column headers to sort ascending/descending
7. **Pagination**: Choose 10, 25, 50, or 100 rows per page
8. **CSV Export**: Download filtered data (respects column visibility)
9. **Keyboard Shortcut**: Press `Ctrl+Enter` to apply WHERE filter

## Disclaimer

This project is provided as-is for educational and security research purposes.
