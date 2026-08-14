"""Web server log parser for Apache/NGINX combined log format.

Parses log files line by line and extracts structured fields into LogEntry objects.
Every line produces exactly one LogEntry - malformed lines are represented with
placeholder '-' values to ensure consistent output schema. Includes attack detection
for security analysis.

Supported Log Formats:

1. Standard Apache/NGINX combined format:
   host ident authuser [timestamp] "method url protocol" status size "referrer" "user_agent"
   Example: 192.168.1.1 - - [01/Jan/2024:12:00:00 +0000] "GET /index.html HTTP/1.1" 200 1234 "-" "Mozilla/5.0"

2. Non-standard raw request format (non-HTTP requests from bots/scanners/protocols):
   host ident authuser [timestamp] "raw_content" status size "referrer" "user_agent" [extra...]

   This handles:
   - Empty requests: "" (no content)
   - Binary/protocol data: "\x13BitTorrent protocol..."
   - Other non-HTTP content

   Examples:
     157.230.42.58 - - [29/Dec/2025:13:58:22 +0700] "" 400 0 "-" "-" "_" "-"
     74.82.60.74 - - [22/Jan/2019:08:27:26 +0330] "\x13BitTorrent protocol..." 400 166 "-" "-"

   Note: method and protocol are set to '-', raw request content is stored in url field.
"""

import re
import base64
import logging
from dataclasses import dataclass, fields
from typing import Generator
from urllib.parse import unquote

# from app.attack_detector import detect_attacks

logger = logging.getLogger(__name__)

# Apache/NGINX combined log format regex pattern (standard request)
LOG_PATTERN = re.compile(
    r'^(?P<host>\S+)\s+'
    r'(?P<ident>\S+)\s+'
    r'(?P<authuser>\S+)\s+'
    r'\[(?P<timestamp>[^\]]+)\]\s+'
    r'"(?P<method>\S+)\s+'
    r'(?P<url>\S+)\s+'
    r'(?P<protocol>[^"]+)"\s+'
    r'(?P<status>\d+)\s+'
    r'(?P<size>\S+)\s*'
    r'(?:"(?P<referrer>[^"]*)"\s*)?'
    r'(?:"(?P<user_agent>[^"]*)"\s*)?'
    r'(?P<extra>.*?)\s*'
    r'(?P<cluster>\d+)?\s*$'
)

# Non-standard log format with raw/non-HTTP request content
# Handles empty requests ("") and binary/non-HTTP data (e.g., BitTorrent protocol)
# Examples:
#   157.230.42.58 - - [29/Dec/2025:13:58:22 +0700] "" 400 0 "-" "-" "_" "-"
#   74.82.60.74 - - [22/Jan/2019:08:27:26 +0330] "\x13BitTorrent protocol..." 400 166 "-" "-"
LOG_PATTERN_RAW_REQUEST = re.compile(
    r'^(?P<host>\S+)\s+'
    r'(?P<ident>\S+)\s+'
    r'(?P<authuser>\S+)\s+'
    r'\[(?P<timestamp>[^\]]+)\]\s+'
    r'"(?P<raw_request>[^"]*)"\s+'  # Capture any content (including empty) as raw_request
    r'(?P<status>\d+)\s+'
    r'(?P<size>\S+)\s*'
    r'(?:"(?P<referrer>[^"]*)"\s*)?'
    r'(?:"(?P<user_agent>[^"]*)"\s*)?'
    r'(?P<extra>.*?)\s*'
    r'(?P<cluster>\d+)?\s*$'
)

# Pattern to detect likely Base64 strings (only alphanumeric, +, /, =)
BASE64_PATTERN = re.compile(r'^[A-Za-z0-9+/]+=*$')


@dataclass
class LogEntry:
    """Represents a single parsed log entry with all extracted fields and attack detection."""

    # Core log fields
    line_number: int
    host: str
    ident: str
    authuser: str
    timestamp: str
    method: str
    url: str
    protocol: str
    status: str
    size: str
    referrer: str
    user_agent: str
    extra: str
    cluster: str

    # # Attack detection columns (o = detected, - = not detected)
    # is_sqli: str
    # is_xss: str
    # is_path_traversal: str
    # is_cmd_injection: str
    # is_rce: str
    # is_lfi: str
    # is_rfi: str
    # is_scanner: str
    # is_webshell: str


# Column names derived from LogEntry fields (for DataFrame/Parquet output)
COLUMNS = [field.name for field in fields(LogEntry)]


def is_likely_base64(s: str) -> bool:
    """
    Check if a string appears to be Base64-encoded.

    Args:
        s: String to check

    Returns:
        True if the string looks like valid Base64
    """
    if len(s) < 4:
        return False

    if not BASE64_PATTERN.match(s):
        return False

    padding = s.count('=')
    if padding > 2:
        return False
    if padding > 0 and not s.endswith('=' * padding):
        return False

    return True


def decode_value(value: str) -> str:
    """
    Decode a URL-encoded and potentially Base64-encoded string.

    Decoding order:
    1. URL decode (percent-encoding)
    2. If result looks like Base64, attempt Base64 decode

    Args:
        value: The encoded string

    Returns:
        Decoded string, or original value if decoding fails
    """
    if not value or value == '-':
        return value

    try:
        decoded = unquote(value)

        if is_likely_base64(decoded):
            try:
                b64_decoded = base64.b64decode(decoded).decode('utf-8', errors='replace')
                if b64_decoded.isprintable() or '\n' in b64_decoded or '\t' in b64_decoded:
                    return b64_decoded
            except Exception:
                pass

        return decoded
    except Exception:
        return value


def _create_fallback_entry(line_number: int) -> LogEntry:
    """
    Create a fallback LogEntry with placeholder values for non-matching lines.

    Args:
        line_number: The line number in the original file

    Returns:
        LogEntry with all fields set to '-' except line_number
    """
    return LogEntry(
        line_number=line_number,
        host='-',
        ident='-',
        authuser='-',
        timestamp='-',
        method='-',
        url='-',
        protocol='-',
        status='-',
        size='-',
        referrer='-',
        user_agent='-',
        extra='-',
        cluster='-',
        # is_sqli='-',
        # is_xss='-',
        # is_path_traversal='-',
        # is_cmd_injection='-',
        # is_rce='-',
        # is_lfi='-',
        # is_rfi='-',
        # is_scanner='-',
        # is_webshell='-',
    )


def _parse_standard_log(groups: dict, line_number: int) -> LogEntry:
    """
    Create a LogEntry from standard log format match groups.

    Args:
        groups: Regex match groups from LOG_PATTERN
        line_number: The line number in the original file

    Returns:
        LogEntry with all parsed fields
    """
    # Decode URL and referrer for readability
    url = decode_value(groups['url'])
    referrer = decode_value(groups.get('referrer') or '-')

    # # Perform attack detection on the URL
    # attacks = detect_attacks(url)

    return LogEntry(
        line_number=line_number,
        host=groups['host'],
        ident=groups['ident'],
        authuser=groups['authuser'],
        timestamp=groups['timestamp'],
        method=groups['method'],
        url=url,
        protocol=groups['protocol'],
        status=groups['status'],
        size=groups['size'],
        referrer=referrer,
        user_agent=groups.get('user_agent') or '-',
        extra=groups.get('extra') or '',
        cluster=groups.get('cluster') or '',
        # # Attack detection results
        # is_sqli=attacks.is_sqli,
        # is_xss=attacks.is_xss,
        # is_path_traversal=attacks.is_path_traversal,
        # is_cmd_injection=attacks.is_cmd_injection,
        # is_rce=attacks.is_rce,
        # is_lfi=attacks.is_lfi,
        # is_rfi=attacks.is_rfi,
        # is_scanner=attacks.is_scanner,
        # is_webshell=attacks.is_webshell,
    )


def _parse_raw_request_log(groups: dict, line_number: int) -> LogEntry:
    """
    Create a LogEntry from non-HTTP request log format match groups.

    Handles log lines where the request field contains non-HTTP content:
    - Empty requests ("")
    - Binary data (e.g., BitTorrent protocol)
    - Other non-HTTP protocol data

    The raw request content is preserved in the `url` field. Method and
    protocol are set to '-' since this is not a valid HTTP request.

    Args:
        groups: Regex match groups from LOG_PATTERN_RAW_REQUEST
        line_number: The line number in the original file

    Returns:
        LogEntry with available fields parsed, raw request stored in url
    """
    referrer = decode_value(groups.get('referrer') or '-')
    raw_request = groups.get('raw_request') or ''

    # Store raw request content in url field (empty string becomes '-')
    url = raw_request if raw_request else '-'

    # # Perform attack detection on raw request content (may contain attack patterns)
    # attacks = detect_attacks(url) if url != '-' else None

    return LogEntry(
        line_number=line_number,
        host=groups['host'],
        ident=groups['ident'],
        authuser=groups['authuser'],
        timestamp=groups['timestamp'],
        method='-',    # Non-HTTP request - no method
        url=url,       # Raw request content preserved here
        protocol='-',  # Non-HTTP request - no protocol
        status=groups['status'],
        size=groups['size'],
        referrer=referrer,
        user_agent=groups.get('user_agent') or '-',
        extra=groups.get('extra') or '',
        cluster=groups.get('cluster') or '',
    #     # Attack detection on raw request content
    #     is_sqli=attacks.is_sqli if attacks else '-',
    #     is_xss=attacks.is_xss if attacks else '-',
    #     is_path_traversal=attacks.is_path_traversal if attacks else '-',
    #     is_cmd_injection=attacks.is_cmd_injection if attacks else '-',
    #     is_rce=attacks.is_rce if attacks else '-',
    #     is_lfi=attacks.is_lfi if attacks else '-',
    #     is_rfi=attacks.is_rfi if attacks else '-',
    #     is_scanner=attacks.is_scanner if attacks else '-',
    #     is_webshell=attacks.is_webshell if attacks else '-',
    # 
    )


def parse_line(line: str, line_number: int) -> LogEntry:
    """
    Parse a single log line into a LogEntry with attack detection.

    Attempts to match the line against known log formats in order:
    1. Standard Apache/NGINX combined format with full HTTP request
    2. Non-standard format with raw/non-HTTP request content (empty, binary, etc.)

    For non-HTTP requests, the raw content is preserved in the url field,
    while method and protocol are set to '-'.

    Always returns a valid LogEntry. If no pattern matches, returns a
    fallback entry with all fields set to '-'.

    Args:
        line: Raw log line string
        line_number: The line number in the original file

    Returns:
        LogEntry with parsed fields, or fallback entry with '-' values if parsing fails
    """
    line = line.strip()
    if not line:
        return _create_fallback_entry(line_number)

    # Try standard log format first
    match = LOG_PATTERN.match(line)
    if match:
        return _parse_standard_log(match.groupdict(), line_number)

    # Try raw/non-HTTP request format (empty, binary, or other non-HTTP content)
    match = LOG_PATTERN_RAW_REQUEST.match(line)
    if match:
        return _parse_raw_request_log(match.groupdict(), line_number)

    # No pattern matched - return fallback
    return _create_fallback_entry(line_number)


def parse_log_file(filepath: str) -> Generator[LogEntry, None, None]:
    """
    Parse a log file and yield LogEntry objects for each line.

    Every line produces exactly one LogEntry. Lines that do not match the
    expected log format are represented with placeholder '-' values.

    Args:
        filepath: Path to the log file

    Yields:
        LogEntry for each line in the file
    """
    with open(filepath, 'r', encoding='utf-8', errors='replace') as f:
        for line_num, line in enumerate(f, start=1):
            entry = parse_line(line, line_num)
            # Log warning for non-matching lines (identified by '-' in host field)
            if entry.host == '-' and line.strip():
                logger.warning(f"Malformed line at {filepath}:{line_num}")
            yield entry
