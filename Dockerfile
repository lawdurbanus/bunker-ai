FROM python:3.12-slim
WORKDIR /app
COPY requirements-ledger.txt .
RUN pip install --no-cache-dir -r requirements-ledger.txt
COPY bunker_chain_ledger.py .
COPY static ./static
ENV LEDGER_DB_PATH=/tmp/bunker_chain.db
CMD ["sh", "-c", "uvicorn bunker_chain_ledger:app --host 0.0.0.0 --port ${PORT:-8002}"]
