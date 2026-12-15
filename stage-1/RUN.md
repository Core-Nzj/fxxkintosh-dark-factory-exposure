# Exposure Stage 1 — build and run

Start the service with Docker (builds offline from the cached
`python:3.12-slim` base; no network is needed at run time). From the
`stage-1/` directory:

```sh
docker build -t exposure-stage1 .
docker run --rm -e PORT=8000 -p 8000:8000 exposure-stage1
```

Then check health:

```sh
curl http://127.0.0.1:8000/health
```

Without Docker, from this directory:

```sh
python server.py            # listens on $PORT (default 8000)
```

State is kept in `exposure.db` next to `server.py` (or at
`$EXPOSURE_DB` when set, as the image does with `/data/exposure.db`),
so responses already sent stay true across a restart.
