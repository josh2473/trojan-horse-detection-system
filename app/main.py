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

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.models.database import init_db
from app.routes import auth_routes, scan_routes

app = FastAPI(
    title="Trojan Horse Intelligent Detection System",
    description="Hybrid static + ML based detection API",
    version="0.1.0",
)

# CORS lets a separate frontend (running on a different port, e.g. a React
# dev server on :3000) make requests to this API. In production, restrict
# allow_origins to your actual frontend's domain instead of "*".
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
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
