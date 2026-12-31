# ProveIt-SAST Golden-Path Flask Sandbox
FROM python:3.11-slim

WORKDIR /app

# Install dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application
COPY . .

# Run as non-root user
RUN useradd -m -u 1000 non-root && chown -R non-root:non-root /app
USER non-root

# Expose Flask port
EXPOSE 5000

CMD ["python", "app.py"]
