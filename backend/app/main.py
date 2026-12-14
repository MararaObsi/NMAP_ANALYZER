
from contextlib import asynccontextmanager

from fastapi import FastAPI

from app.core.database import client, db
from app.routes.scan_routes import router as scan_router


@asynccontextmanager
async def lifespan(app: FastAPI):

    # Test MongoDB connection
    client.admin.command("ping")

    app.state.db = db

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


# Register scan routes
app.include_router(scan_router)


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
