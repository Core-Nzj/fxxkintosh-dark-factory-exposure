# Exposure Stage 1 — offline image.
# Base is the locally cached python:3.12-slim; no packages are installed
# and nothing is fetched at build or run time.
FROM python:3.12-slim

WORKDIR /app

COPY server.py core.py ./

# State file lives here so it survives a container restart on the same
# filesystem; the directory must be writable by the runtime user.
RUN mkdir -p /data && chown -R nobody:nogroup /data /app

USER nobody
ENV EXPOSURE_DB=/data/exposure.db
EXPOSE 8000

CMD ["python", "server.py"]
