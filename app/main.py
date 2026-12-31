"""Application factory: origin check, authentication and role enforcement."""

from urllib.parse import urlsplit

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from app import sessions
from app.config import Settings
from app.db import make_sessionmaker
from app.models import ROLE_OPERATIONS_ADMIN, ROLE_OWNER
from app.routers import auth

PUBLIC_PATHS = frozenset(
    {
        "/api/auth/sign-in",
        "/api/auth/set-password",
        "/api/auth/second-factor",
        "/api/auth/second-factor/enrol",
    }
)
STATE_CHANGING = frozenset({"POST", "PUT", "PATCH", "DELETE"})


def _under(path: str, prefix: str) -> bool:
    """Return True when path is the prefix or inside it."""
    return path == prefix or path.startswith(prefix + "/")


def _same_origin(request: Request, settings: Settings) -> bool:
    """Return True unless the request clearly comes from another origin."""
    if request.headers.get("sec-fetch-site") == "cross-site":
        return False
    source = request.headers.get("origin") or request.headers.get("referer")
    if source is None:
        return True
    parts = urlsplit(source)
    if parts.netloc == request.headers.get("host"):
        return True
    return f"{parts.scheme}://{parts.netloc}" in settings.allowed_origins


def create_app(settings: Settings) -> FastAPI:
    """Build the API for the given settings."""
    app = FastAPI(title="FX Rate Watch API")
    app.state.settings = settings
    app.state.sessionmaker = make_sessionmaker(settings.database_url)
    app.include_router(auth.router)

    @app.exception_handler(RequestValidationError)
    async def validation_error(request: Request, exc: RequestValidationError):
        """Name the invalid fields without echoing what was submitted."""
        errors = [
            {"field": str(e["loc"][-1]), "message": e["msg"]} for e in exc.errors()
        ]
        return JSONResponse(status_code=422, content={"detail": errors})

    @app.middleware("http")
    async def guard(request: Request, call_next):
        """Refuse cross-origin writes, unauthenticated calls and wrong roles."""
        path = request.url.path
        if not _under(path, "/api"):
            return await call_next(request)
        if request.method in STATE_CHANGING and not _same_origin(request, settings):
            return JSONResponse(status_code=403, content={"detail": "Forbidden"})
        if path in PUBLIC_PATHS:
            return await call_next(request)
        token = request.cookies.get(sessions.SESSION_COOKIE)
        user = None
        if token:
            with app.state.sessionmaker() as db:
                user = sessions.user_for_session(db, token)
        if user is None:
            return JSONResponse(
                status_code=401, content={"detail": "Authentication required"}
            )
        if (_under(path, "/api/company") and user.role != ROLE_OWNER) or (
            _under(path, "/api/admin") and user.role != ROLE_OPERATIONS_ADMIN
        ):
            return JSONResponse(status_code=403, content={"detail": "Forbidden"})
        request.state.user = user
        return await call_next(request)

    return app
