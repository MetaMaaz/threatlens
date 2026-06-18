# Single-image build for the public ThreatLens demo.
# One container serves BOTH the FastAPI API and the built React app from the
# same origin, so the demo is reachable at a single URL with no CORS setup.
#
#   docker build -t threatlens-demo .
#   docker run -p 8000:8000 -e DEMO_MODE=true threatlens-demo
#   -> http://localhost:8000

# --- stage 1: build the React frontend ---
FROM node:20-alpine AS frontend
WORKDIR /fe
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run build            # outputs to /fe/dist

# --- stage 2: Python API that also serves the built frontend ---
FROM python:3.11-slim
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=8000
WORKDIR /app

COPY backend/requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY backend/ ./
# FastAPI auto-detects ./static (see app/main.py _find_frontend_dist()).
COPY --from=frontend /fe/dist ./static

EXPOSE 8000
# Hosts (Render/Railway/Fly) inject $PORT; default to 8000 locally.
# The app seeds the synthetic dataset on first boot via its startup hook.
CMD ["sh", "-c", "uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8000}"]
