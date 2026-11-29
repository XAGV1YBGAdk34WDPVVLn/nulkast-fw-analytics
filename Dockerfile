FROM python:3.12-slim

WORKDIR /app
RUN pip install --no-cache-dir duckdb==1.2.1 tornado==6.4.2

COPY app ./app
COPY web ./web

ENV DATA_DIR=/data
ENV NULKAST_FW_API=http://10.100.0.1:8265
ENV PORT=8290

EXPOSE 8290
CMD ["python3", "-m", "app.server"]
