# Production-grade Dockerfile for Zenith Security System
FROM python:3.11-slim

LABEL maintainer="Zenith Security Team"
LABEL description="Zenith Network Intrusion Detection System with Ryu SDN Controller"

# Set environment variables
ENV PYTHONUNBUFFERED=1
ENV PYTHONDONTWRITEBYTECODE=1
ENV APP_HOME=/app

# Install system dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    libffi-dev \
    libssl-dev \
    git \
    curl \
    net-tools \
    tcpdump \
    && rm -rf /var/lib/apt/lists/*

# Create application directory
WORKDIR $APP_HOME

# Copy requirements
COPY requirements.txt .

# Install Python dependencies
RUN pip install --no-cache-dir -r requirements.txt

# Copy application files
COPY ryu_controller.py .
COPY adaptive_threshold.py .
COPY gemini_client.py .
COPY signature_db.py .
COPY hybrid_engine.py .
COPY packet_processor.py .
COPY threshold_config.yaml .

# Copy Ryu mock modules
COPY ryu/ ./ryu/
COPY google/ ./google/

# Create necessary directories
RUN mkdir -p logs captured_packets metrics

# Expose ports
EXPOSE 6633 8080 9000

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD curl -f http://localhost:8080/ || exit 1

# Create non-root user
RUN useradd -m -u 1000 zenith && chown -R zenith:zenith $APP_HOME
USER zenith

# Run Ryu controller
CMD ["ryu-manager", "ryu_controller.py", "--ofp-listen-host", "0.0.0.0", "--ofp-listen-port", "6633"]
