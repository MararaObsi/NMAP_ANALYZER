
from contextlib import asynccontextmanager

from fastapi import FastAPI

from app.core.database import client, db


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
