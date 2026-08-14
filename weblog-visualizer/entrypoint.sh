#!/bin/bash
# Entrypoint script: process logs then serve outputs

set -e

echo "=== Processing log files ==="
python main.py

echo "=== Starting HTTP server on port 8000 ==="
cd /app/outputs
exec python -m http.server 8000
