from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import FileResponse

from app.api.routes import router
from app.database.connection import Base, engine
from app.database import models


Base.metadata.create_all(
    bind=engine
)


app = FastAPI(
    title="Zero Trust Enterprise Security API",
    description="Zero Trust Architecture simulation for enterprise security",
    version="1.0.0"
)


app.include_router(
    router
)


@app.get("/")
def home():

    frontend_file = (
        Path(__file__)
        .resolve()
        .parents[1]
        / "frontend"
        / "index.html"
    )

    return FileResponse(
        frontend_file
    )


@app.get("/health")
def health():

    return {
        "status": "healthy",
        "database": "ready",
        "security": "zero-trust"
    }