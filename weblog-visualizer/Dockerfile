# Web Log Visualizer
# Converts Apache/NGINX logs to Parquet + interactive HTML dashboards

FROM python:3.11-slim

# Set working directory
WORKDIR /app

# Install dependencies first (better layer caching)
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application code
COPY main.py .
COPY app/ ./app/
COPY entrypoint.sh .

# Make entrypoint executable
RUN chmod +x entrypoint.sh

# Create input/output directories
RUN mkdir -p inputs outputs

# Expose HTTP server port
EXPOSE 8000

# Run entrypoint: process logs then serve outputs
CMD ["./entrypoint.sh"]
