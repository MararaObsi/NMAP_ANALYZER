
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from collections import defaultdict, deque
from threading import Lock
from time import monotonic
import os

from app.core.database import client, db
from app.routes.scan_routes import router as scan_router
from app.routes.auth_routes import router as auth_router
from app.routes.recon_routes import router as recon_router


@asynccontextmanager
async def lifespan(app: FastAPI):

    signing_key = os.getenv("JWT_SECRET_KEY", "")
    if len(signing_key) < 32:
        raise RuntimeError("JWT_SECRET_KEY must be configured with at least 32 characters.")

    # Test MongoDB connection
    client.admin.command("ping")

    app.state.db = db
    db.users.create_index("email", unique=True)

    print("MongoDB connected successfully!")

    yield

    # Close database connection
    client.close()


app = FastAPI(
    title="NMAP ANALYZER",
    description="AI-Powered Nmap Report Analyzer",
    version="1.0.0",
    lifespan=lifespan
)

_rate_events = defaultdict(deque)
_rate_lock = Lock()


@app.middleware("http")
async def limit_sensitive_requests(request, call_next):
    path = request.url.path
    limit = 10 if path.startswith("/api/auth/") else (5 if path.endswith("/live") else 20 if path.endswith("/upload") else 10 if path.endswith(("/explain", "/ask")) else 8 if path.startswith("/api/recon/") else None)
    if limit:
        client_ip = request.client.host if request.client else "unknown"
        bucket = "auth" if path.startswith("/api/auth/") else "live" if path.endswith("/live") else "upload" if path.endswith("/upload") else "ai" if path.endswith(("/explain", "/ask")) else "recon"
        key = (client_ip, bucket)
        now = monotonic()
        with _rate_lock:
            events = _rate_events[key]
            while events and now - events[0] > 60:
                events.popleft()
            if len(events) >= limit:
                return JSONResponse(status_code=429, content={"detail": "Request limit reached. Try again in a minute."})
            events.append(now)
    return await call_next(request)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[origin.strip() for origin in os.getenv("FRONTEND_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173").split(",") if origin.strip()],
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["Authorization", "Content-Type"],
)


# Register scan routes
app.include_router(scan_router)
app.include_router(auth_router)
app.include_router(recon_router)


@app.get("/")
def home():
    return {
        "message": "Welcome to NMAP ANALYZER",
        "status": "running"
    }


@app.get("/health")
def health_check():
    return {
        "status": "healthy",
        "database": "connected"
    }
