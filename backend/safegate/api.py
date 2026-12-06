"""FastAPI application.  Run:  uvicorn safegate.api:app --port 8000"""
from __future__ import annotations

import json
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import auth, injection_ml
from .auth import MAX_PASSWORD, MIN_PASSWORD, Principal, bearer_token, current_principal, limiter, require_role
from .pipeline import Gateway
from .policy import Policy, get_policy, save_policy
from .store import aggregate_only

VERSION = "1.0.0"
ROOT = Path(__file__).resolve().parent.parent
RESULTS = ROOT / "experiments" / "results" / "summary.json"
FRONTEND_DIST = ROOT.parent / "frontend" / "dist"
MAX_TEXT = 8000

app = FastAPI(title="SafeGate EDU", version=VERSION)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
    allow_methods=["*"],
    allow_headers=["*"],
)

gateway = Gateway()


class AnalyzeRequest(BaseModel):
    text: str = Field(..., max_length=MAX_TEXT)
    direction: str = Field("input", pattern="^(input|output)$")
    session_id: str | None = None
    lang: str | None = Field(None, pattern="^(ko|en)$")


class LoginRequest(BaseModel):
    username: str = Field(..., max_length=64)
    password: str = Field(..., max_length=MAX_PASSWORD)


class NewUserRequest(BaseModel):
    username: str = Field(..., pattern=r"^[A-Za-z0-9_.]{3,32}$")
    role: str = Field(..., pattern="^(student|teacher|admin)$")
    password: str = Field(..., min_length=MIN_PASSWORD, max_length=MAX_PASSWORD)


class PasswordRequest(BaseModel):
    password: str = Field(..., min_length=MIN_PASSWORD, max_length=MAX_PASSWORD)


class DisabledRequest(BaseModel):
    disabled: bool


# Access matrix (see also docs in the report). Any logged-in role, teacher+admin, or admin only.
ANY_ROLE = Depends(require_role("student", "teacher", "admin"))
TEACHER_UP = Depends(require_role("teacher", "admin"))
ADMIN_ONLY = Depends(require_role("admin"))


class ChatRequest(BaseModel):
    message: str = Field(..., min_length=1, max_length=MAX_TEXT)
    session_id: str | None = None
    model: str | None = None
    lang: str | None = Field(None, pattern="^(ko|en)$")


@app.post("/api/auth/login")
def login(req: LoginRequest):
    key = req.username.strip().lower()
    if limiter.retry_after(key) > 0:
        raise HTTPException(429, "too many failed attempts, try again later")
    user = auth.get_store().authenticate(key, req.password)
    if user is None:
        limiter.record_failure(key)
        raise HTTPException(401, "invalid username or password")
    limiter.reset(key)
    username, role = user
    token, expires = auth.get_store().create_session(username)
    return {"token": token, "username": username, "role": role, "expires_at": expires}


@app.post("/api/auth/logout", status_code=204)
def logout(principal: Principal = Depends(current_principal), token: str = Depends(bearer_token)):
    auth.get_store().revoke_session(token)


@app.get("/api/auth/me")
def me(principal: Principal = Depends(current_principal)):
    return {"username": principal.username, "role": principal.role, "expires_at": principal.expires_at}


@app.get("/api/admin/users")
def list_users(principal: Principal = ADMIN_ONLY):
    return auth.get_store().list_users()


@app.post("/api/admin/users", status_code=201)
def create_user(req: NewUserRequest, principal: Principal = ADMIN_ONLY):
    try:
        return auth.get_store().create_user(req.username, req.role, req.password)
    except auth.UserExists:
        raise HTTPException(409, "username already exists")
    except auth.AuthError as exc:
        raise HTTPException(422, str(exc))


@app.post("/api/admin/users/{username}/password", status_code=204)
def reset_password(username: str, req: PasswordRequest, principal: Principal = ADMIN_ONLY):
    try:
        found = auth.get_store().set_password(username, req.password)
    except auth.AuthError as exc:
        raise HTTPException(422, str(exc))
    if not found:
        raise HTTPException(404, "no such user")


@app.post("/api/admin/users/{username}/disabled", status_code=204)
def set_disabled(username: str, req: DisabledRequest, principal: Principal = ADMIN_ONLY):
    if req.disabled and username.strip().lower() == principal.username:
        raise HTTPException(400, "you cannot disable your own account")
    if not auth.get_store().set_disabled(username, req.disabled):
        raise HTTPException(404, "no such user")


@app.get("/api/health")
def health():
    return {"status": "ok", "ollama": gateway.provider.available(), "provider": gateway.provider.name,
            "ml_model_loaded": injection_ml.is_loaded(), "version": VERSION}


@app.post("/api/analyze", dependencies=[ANY_ROLE])
def analyze(req: AnalyzeRequest):
    return gateway.analyze_only(req.text, req.direction, req.session_id, req.lang)


@app.post("/api/chat", dependencies=[ANY_ROLE])
def chat(req: ChatRequest):
    if req.model:
        models = gateway.provider.list_models()
        if models and req.model not in models:
            raise HTTPException(422, f"Unknown model '{req.model}'. Available: {', '.join(models)}")
    result = gateway.chat(req.message, session_id=req.session_id, model=req.model, lang=req.lang)
    if result.get("error"):
        raise HTTPException(503, result["error"])
    return result


@app.get("/api/models", dependencies=[ANY_ROLE])
def models():
    names = gateway.provider.list_models()
    default = get_policy().default_model
    if names and default not in names:
        default = names[0]
    return {"models": names, "default": default, "ollama_available": bool(names) and gateway.provider.available()}


@app.get("/api/policy", dependencies=[TEACHER_UP])
def read_policy():
    return get_policy().model_dump()


@app.put("/api/policy", dependencies=[TEACHER_UP])
def write_policy(policy: Policy):
    return save_policy(policy).model_dump()


@app.get("/api/stats")
def stats(principal: Principal = TEACHER_UP):
    data = gateway.store.stats()
    # Teachers get aggregated counts only: no 'recent' events and no text previews.
    return data if principal.role == "admin" else aggregate_only(data)


@app.delete("/api/stats", dependencies=[ADMIN_ONLY])
def clear_stats():
    gateway.store.clear()
    return {"cleared": True}


@app.get("/api/experiments", dependencies=[TEACHER_UP])
def experiments():
    if not RESULTS.exists():
        return {"available": False}
    return {"available": True, **json.loads(RESULTS.read_text(encoding="utf-8"))}


# Serve the built React app (single-page app: unknown paths fall back to index.html).
if FRONTEND_DIST.exists():
    app.mount("/assets", StaticFiles(directory=FRONTEND_DIST / "assets"), name="assets")

    @app.get("/{path:path}", include_in_schema=False)
    def spa(path: str):
        if path.startswith("api/"):
            raise HTTPException(404)
        file = (FRONTEND_DIST / path).resolve()
        if path and file.is_file() and FRONTEND_DIST.resolve() in file.parents:
            return FileResponse(file)
        return FileResponse(FRONTEND_DIST / "index.html")
