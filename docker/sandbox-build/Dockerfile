FROM python:3.11-slim

WORKDIR /app

RUN pip install --no-cache-dir fastapi uvicorn mcp pydantic structlog docker

COPY main.py .
COPY mcp_servers ./mcp_servers/

RUN useradd -m -u 1000 non-root && chown -R non-root:non-root /app
USER non-root

EXPOSE 8102

CMD ["python", "-c", "from main import sandbox_build_mcp; sandbox_build_mcp.run()"]