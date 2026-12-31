# ProveIt-SAST Python Application Sandbox
FROM sandbox:base

# Install Python-specific dependencies
RUN pip install --no-cache-dir \
    flask \
    requests \
    semgrep \
    || true

# Copy Python application
COPY ./app /app

RUN useradd -m -u 1000 non-root && chown -R non-root:non-root /app
USER non-root

# Health check for Python app
HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD curl -f http://localhost:5000/health || exit 1

EXPOSE 5000

CMD ["python", "app.py"]