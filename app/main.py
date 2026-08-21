"""
app/main.py

Entry point that wires together the database, auth routes, and scan
routes into one running FastAPI application.

TO RUN THIS SERVER:
  cd trojan_detector
  uvicorn app.main:app --reload

Then visit http://127.0.0.1:8000/docs for FastAPI's auto-generated,
interactive API documentation - you can register a user, log in, and
test file scanning directly from that page, no frontend needed yet.
"""

import os
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.models.database import init_db
from app.routes import auth_routes, scan_routes

app = FastAPI(
    title="Trojan Horse Intelligent Detection System",
    description="Hybrid static + ML based detection API",
    version="0.1.0",
)

# CORS lets a separate frontend (a different origin/port) make requests
# to this API. We use Bearer tokens in the Authorization header (not
# cookies), so allow_credentials=False is correct and lets us safely use
# a wildcard origin. Set the ALLOWED_ORIGINS environment variable
# (comma-separated) to restrict this to your real frontend's domain once
# deployed, e.g. "https://your-frontend.onrender.com".
allowed_origins_env = os.environ.get("ALLOWED_ORIGINS", "*")
allowed_origins = [o.strip() for o in allowed_origins_env.split(",")] if allowed_origins_env != "*" else ["*"]

app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.on_event("startup")
def on_startup():
    init_db()
    print("[+] Database ready.")


app.include_router(auth_routes.router)
app.include_router(scan_routes.router)


@app.get("/")
def root():
    return {"status": "online", "service": "Trojan Horse Intelligent Detection System API"}
