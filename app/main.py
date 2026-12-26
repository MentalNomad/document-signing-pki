from __future__ import annotations

import base64
import secrets
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from starlette.middleware.sessions import SessionMiddleware
from starlette.middleware.trustedhost import TrustedHostMiddleware

from app.config import Settings
from app.crypto import PKIIdentity, SignerIdentity, wipe
from app.security import (
    LoginLimiter,
    authenticated,
    csrf_token,
    require_admin,
    require_loopback_or_test_mode,
    verify_admin_password,
    verify_csrf,
)
from app.service import MAX_BUNDLE_BYTES, IssueRequest, OperationError, PKIService, SetupRequest

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_REQUEST_BODY_BYTES = 512 * 1024


class RequestBodyTooLarge(Exception):
    """Raised when a request exceeds the application body limit while streaming."""


class RequestBodyLimitMiddleware:
    def __init__(self, app, *, default_limit: int, bundle_limit: int):
        self.app = app
        self.default_limit = default_limit
        self.bundle_limit = bundle_limit

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        path = scope.get("path", "")
        limit = (
            self.bundle_limit
            if path.startswith("/maintenance/import") or path == "/maintenance/preview/full"
            else self.default_limit
        )
        received_bytes = 0
        response_started = False

        async def limited_receive():
            nonlocal received_bytes
            message = await receive()
            if message.get("type") == "http.request":
                received_bytes += len(message.get("body", b""))
                if received_bytes > limit:
                    raise RequestBodyTooLarge
            return message

        async def tracked_send(message):
            nonlocal response_started
            if message.get("type") == "http.response.start":
                response_started = True
            await send(message)

        try:
            await self.app(scope, limited_receive, tracked_send)
        except RequestBodyTooLarge:
            if response_started:
                raise
            await HTMLResponse("Request body is too large", status_code=413)(scope, receive, send)


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings.from_env()
    service = PKIService(settings)
    application = FastAPI(
        title="Document Signing PKI Administration",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    application.add_middleware(
        RequestBodyLimitMiddleware,
        default_limit=DEFAULT_REQUEST_BODY_BYTES,
        bundle_limit=MAX_BUNDLE_BYTES,
    )
    session_secret = settings.session_secret or secrets.token_urlsafe(48)
    application.add_middleware(
        SessionMiddleware,
        secret_key=session_secret,
        session_cookie="corpsec_admin_session",
        max_age=30 * 60,
        same_site="strict",
        https_only=bool(settings.external_url),
    )
    if settings.trusted_hosts:
        application.add_middleware(
            TrustedHostMiddleware,
            allowed_hosts=list(settings.trusted_hosts),
        )
    application.mount("/static", StaticFiles(directory=BASE_DIR / "static"), name="static")
    application.state.settings = settings
    application.state.service = service
    application.state.login_limiter = LoginLimiter()

    @application.middleware("http")
    async def security_headers(request: Request, call_next):
        content_length = request.headers.get("content-length")
        body_limit = (
            MAX_BUNDLE_BYTES
            if request.url.path.startswith("/maintenance/import")
            or request.url.path == "/maintenance/preview/full"
            else DEFAULT_REQUEST_BODY_BYTES
        )
        try:
            oversized = content_length is not None and int(content_length) > body_limit
        except ValueError:
            oversized = True
        if oversized:
            response = HTMLResponse("Request body is too large", status_code=413)
        elif not settings.is_loopback and request.url.scheme != "https":
            response = HTMLResponse("TLS is required", status_code=400)
        else:
            response = await call_next(request)
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
        response.headers["Pragma"] = "no-cache"
        response.headers["Expires"] = "0"
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "
            "connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'; "
            "object-src 'none'"
        )
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        response.headers["Permissions-Policy"] = (
            "camera=(), microphone=(), geolocation=(), payment=(), usb=()"
        )
        if request.url.scheme == "https":
            response.headers["Strict-Transport-Security"] = "max-age=31536000"
        return response

    @application.exception_handler(OperationError)
    async def operation_error(request: Request, exc: OperationError):
        return _render(
            request,
            settings,
            service,
            "error.html",
            status_code=400,
            title="Operation could not be completed",
            message=str(exc),
            operation_log=exc.operation_log,
        )

    @application.exception_handler(HTTPException)
    async def http_error(request: Request, exc: HTTPException):
        if exc.status_code == 401:
            return RedirectResponse("/login", status_code=303)
        return _render(
            request,
            settings,
            service,
            "error.html",
            status_code=exc.status_code,
            title="Request rejected",
            message=str(exc.detail),
        )

    @application.get("/healthz", response_class=HTMLResponse)
    async def health() -> HTMLResponse:
        return HTMLResponse("ok")

    @application.get("/login", response_class=HTMLResponse)
    async def login_page(request: Request):
        if authenticated(request, settings):
            return RedirectResponse("/", status_code=303)
        return _render(request, settings, service, "login.html", title="Administrator sign in")

    @application.post("/login", response_class=HTMLResponse)
    async def login(request: Request):
        form = await request.form()
        verify_csrf(request, form)
        address = request.client.host if request.client else "unknown"
        limiter: LoginLimiter = application.state.login_limiter
        if not limiter.allow(address):
            raise HTTPException(status_code=429, detail="too many failed sign-in attempts")
        username = _field(form, "username", 128)
        password = _raw_field(form, "password", 1024)
        if not settings.authentication_enabled:
            raise HTTPException(
                status_code=400, detail="application authentication is not configured"
            )
        if username != settings.admin_username or not verify_admin_password(
            settings.admin_password_hash or "", password
        ):
            return _render(
                request,
                settings,
                service,
                "login.html",
                status_code=401,
                title="Administrator sign in",
                error="Invalid administrator credentials",
            )
        limiter.clear(address)
        request.session.clear()
        request.session["authenticated"] = True
        request.session["operator"] = username
        csrf_token(request)
        return RedirectResponse("/", status_code=303)

    @application.post("/logout")
    async def logout(request: Request):
        form = await request.form()
        verify_csrf(request, form)
        request.session.clear()
        return RedirectResponse("/login", status_code=303)

    @application.get("/", response_class=HTMLResponse)
    async def dashboard(request: Request):
        require_admin(request, settings)
        service.require_settled_store()
        if not service.initialized:
            return RedirectResponse("/setup", status_code=303)
        inventory = service.inventory()
        counts = {
            name: sum(item["status"] == name for item in inventory)
            for name in (
                "valid",
                "expiring soon",
                "expired",
                "revoked",
                "malformed/unknown",
                "compromised key",
            )
        }
        return _render(
            request,
            settings,
            service,
            "dashboard.html",
            title="Dashboard",
            inventory=inventory,
            counts=counts,
            publication=service.publication_status(),
            audit=service.audit_events(10),
            audit_status=service.audit_status(),
        )

    @application.get("/certificates", response_class=HTMLResponse)
    async def certificates(
        request: Request, q: str = "", status: str = "", order: str = "not_after"
    ):
        require_admin(request, settings)
        _require_initialized(service)
        return _render(
            request,
            settings,
            service,
            "certificates.html",
            title="Certificates",
            inventory=service.inventory(query=q, status=status, order=order),
            q=q,
            selected_status=status,
            order=order,
        )

    @application.get("/certificates/{certificate_id}", response_class=HTMLResponse)
    async def certificate_detail(request: Request, certificate_id: int):
        require_admin(request, settings)
        _require_initialized(service)
        return _render(
            request,
            settings,
            service,
            "certificate_detail.html",
            title="Certificate inspection",
            details=service.inspect_certificate(certificate_id),
        )

    @application.get("/issue", response_class=HTMLResponse)
    async def issue_page(request: Request):
        require_admin(request, settings)
        _require_initialized(service)
        organization = service.store.load()["store_config"]["organization"]
        return _render(
            request,
            settings,
            service,
            "issue.html",
            title="Issue certificate",
            values={},
            organization=organization,
            action="/issue",
            heading="Issue a document-signing certificate",
        )

    @application.post("/issue", response_class=HTMLResponse)
    async def issue(request: Request):
        require_admin(request, settings)
        form = await request.form()
        verify_csrf(request, form)
        result = service.issue_signer(_issue_request(form), actor=_actor(request))
        return _one_time_response(request, settings, service, result, "New signer credential")

    @application.get("/renew", response_class=HTMLResponse)
    async def renew_select_page(request: Request):
        require_admin(request, settings)
        _require_initialized(service)
        signers = [item for item in service.inventory() if item["role"] == "signer"]
        return _render(
            request,
            settings,
            service,
            "renew_select.html",
            title="Renew or reissue certificates",
            inventory=signers,
        )

    @application.get("/certificates/{certificate_id}/renew", response_class=HTMLResponse)
    async def renew_page(request: Request, certificate_id: int):
        require_admin(request, settings)
        _require_initialized(service)
        record = next(
            (item for item in service.inventory() if item["id"] == certificate_id),
            None,
        )
        if record is None or record["role"] != "signer":
            raise HTTPException(status_code=404, detail="signer certificate not found")
        organization = service.store.load()["store_config"]["organization"]
        return _render(
            request,
            settings,
            service,
            "issue.html",
            title="Renew or reissue certificate",
            values=record,
            organization=organization,
            action=f"/certificates/{certificate_id}/renew",
            heading="Renew or reissue a signer certificate",
            renewal=True,
        )

    @application.post("/certificates/{certificate_id}/renew", response_class=HTMLResponse)
    async def renew(request: Request, certificate_id: int):
        require_admin(request, settings)
        form = await request.form()
        verify_csrf(request, form)
        issue_request = _issue_request(form, supersedes_id=certificate_id)
        result = service.issue_signer(issue_request, actor=_actor(request))
        return _one_time_response(
            request, settings, service, result, "Replacement signer credential"
        )

    @application.get("/revoke", response_class=HTMLResponse)
    async def revoke_page(request: Request):
        require_admin(request, settings)
        _require_initialized(service)
        signers = [item for item in service.inventory() if item["role"] == "signer"]
        return _render(
            request,
            settings,
            service,
            "revoke_select.html",
            title="Revoke certificates",
            signers=signers,
        )

    @application.post("/revoke/review", response_class=HTMLResponse)
    async def revoke_review(request: Request):
        require_admin(request, settings)
        _require_initialized(service)
        form = await request.form()
        verify_csrf(request, form)
        ids = _positive_integers(form.getlist("certificate_id"), "certificate selection")
        reason = _field(form, "reason", 64)
        selected = service.review_revocation(ids, reason)
        return _render(
            request,
            settings,
            service,
            "revoke_confirm.html",
            title="Confirm revocation",
            selected=selected,
            reason=reason,
        )

    @application.post("/revoke/execute", response_class=HTMLResponse)
    async def revoke_execute(request: Request):
        require_admin(request, settings)
        form = await request.form()
        verify_csrf(request, form)
        if form.get("confirmed") != "yes":
            raise OperationError("explicit revocation confirmation is required")
        certificate_ids = _positive_integers(
            form.getlist("certificate_id"), "certificate selection"
        )
        reason = _field(form, "reason", 64)
        issuing_key, issuing_passphrase = _ca_key_inputs(form)
        result = service.revoke_signers(
            certificate_ids,
            reason,
            require_exact_selection=True,
            issuing_key_pem=issuing_key,
            issuing_key_passphrase=issuing_passphrase,
            actor=_actor(request),
        )
        return _render(
            request,
            settings,
            service,
            "operation_result.html",
            title="Revocation recorded locally",
            heading="Revocation recorded locally",
            message=f"Issuing CA CRL {result.crl_number:X} is saved in local state.",
            crl_fingerprint=result.crl_fingerprint,
            warnings=result.warnings,
        )

    @application.get("/crls", response_class=HTMLResponse)
    async def crls_page(request: Request):
        require_admin(request, settings)
        _require_initialized(service)
        state = service.store.load()
        return _render(
            request,
            settings,
            service,
            "crls.html",
            title="Certificate revocation lists",
            crls=sorted(state["crls"], key=lambda item: item["id"], reverse=True),
        )

    @application.post("/crls/refresh", response_class=HTMLResponse)
    async def refresh_crl(request: Request):
        require_admin(request, settings)
        form = await request.form()
        verify_csrf(request, form)
        issuing_key, issuing_passphrase = _ca_key_inputs(form)
        result = service.refresh_issuing_crl(
            issuing_key_pem=issuing_key,
            issuing_key_passphrase=issuing_passphrase,
            actor=_actor(request),
        )
        return _render(
            request,
            settings,
            service,
            "operation_result.html",
            title="Issuing CA CRL generated locally",
            heading="Issuing CA CRL generated locally",
            message=f"Issuing CA CRL {result.crl_number:X} is saved in local state.",
            crl_fingerprint=result.crl_fingerprint,
            warnings=result.warnings,
        )

    @application.get("/setup", response_class=HTMLResponse)
    async def setup_page(request: Request):
        require_admin(request, settings)
        require_loopback_or_test_mode(request, settings)
        service.require_settled_store()
        if service.initialized:
            raise OperationError("the PKI store is already initialized")
        return _render(
            request,
            settings,
            service,
            "setup.html",
            title="Initial offline PKI setup",
        )

    @application.post("/setup", response_class=HTMLResponse)
    async def setup(request: Request):
        require_admin(request, settings)
        require_loopback_or_test_mode(request, settings)
        form = await request.form()
        verify_csrf(request, form)
        root_passphrase = _secret_bytes(form, "root_passphrase")
        issuing_passphrase = None
        try:
            issuing_passphrase = _secret_bytes(form, "issuing_passphrase")
            if _raw_field(form, "root_passphrase_confirm", 2048).encode() != bytes(root_passphrase):
                raise OperationError("Root CA passphrases do not match")
            if _raw_field(form, "issuing_passphrase_confirm", 2048).encode() != bytes(
                issuing_passphrase
            ):
                raise OperationError("Issuing CA passphrases do not match")
            if form.get("setup_confirm") != "yes":
                raise OperationError("explicit acknowledgement of CA key custody is required")
            result = service.setup(
                SetupRequest(
                    identity=PKIIdentity(
                        country=_field(form, "country", 2),
                        state_or_province=_field(form, "state_or_province", 128),
                        locality=_field(form, "locality", 128),
                        organization=_field(form, "organization", 256),
                        root_common_name=_field(form, "root_common_name", 256),
                        issuing_common_name=_field(form, "issuing_common_name", 256),
                        contact_email=_field(form, "contact_email", 254),
                        primary_host=_field(form, "primary_host", 253),
                        backup_host=_field(form, "backup_host", 253),
                    ),
                    root_passphrase=root_passphrase,
                    issuing_passphrase=issuing_passphrase,
                ),
                actor=_actor(request),
            )
        except BaseException:
            wipe(root_passphrase)
            wipe(issuing_passphrase)
            raise
        return _one_time_response(request, settings, service, result, "CA private keys")

    @application.get("/publication", response_class=HTMLResponse)
    async def publication_page(request: Request):
        require_admin(request, settings)
        return _render(
            request,
            settings,
            service,
            "publication.html",
            title="Publication status",
            publication=service.publication_status(),
        )

    @application.post("/publication/rebuild", response_class=HTMLResponse)
    async def publication_rebuild(request: Request):
        require_admin(request, settings)
        form = await request.form()
        verify_csrf(request, form)
        service.rebuild_publication(actor=_actor(request))
        return RedirectResponse("/publication", status_code=303)

    @application.get("/maintenance", response_class=HTMLResponse)
    async def maintenance_page(request: Request):
        require_admin(request, settings)
        return _render(
            request,
            settings,
            service,
            "maintenance.html",
            title="Maintenance import and export",
            maintenance=service.maintenance_status(),
        )

    @application.post("/maintenance/export/public")
    async def export_public_bundle(request: Request):
        require_admin(request, settings)
        form = await request.form()
        verify_csrf(request, form)
        bundle = service.export_public_bundle(actor=_actor(request))
        return _zip_response(bundle, "document-signing-pki-public-publication.zip")

    @application.post("/maintenance/export/checkpoint")
    async def export_state_checkpoint(request: Request):
        require_admin(request, settings)
        form = await request.form()
        verify_csrf(request, form)
        checkpoint = service.export_state_checkpoint(actor=_actor(request))
        return Response(
            checkpoint,
            media_type="application/json",
            headers={
                "Content-Disposition": (
                    'attachment; filename="document-signing-pki-state-checkpoint.json"'
                )
            },
        )

    @application.post("/maintenance/export/full")
    async def export_maintenance_bundle(request: Request):
        require_admin(request, settings)
        form = await request.form()
        verify_csrf(request, form)
        bundle = service.export_maintenance_bundle(actor=_actor(request))
        return _zip_response(bundle, "document-signing-pki-full-maintenance-status.zip")

    @application.post("/maintenance/import/public", response_class=HTMLResponse)
    async def import_public_bundle(request: Request):
        require_admin(request, settings)
        verify_csrf_header(request)
        result = service.import_public_bundle(
            await _raw_zip_bundle(request),
            replace_existing=request.headers.get("x-corpsec-replace") == "yes",
            actor=_actor(request),
        )
        return _render(
            request,
            settings,
            service,
            "operation_result.html",
            title=result.heading,
            heading=result.heading,
            message=result.message,
            warnings=result.warnings,
        )

    @application.post("/maintenance/import/full", response_class=HTMLResponse)
    async def import_maintenance_bundle(request: Request):
        require_admin(request, settings)
        verify_csrf_header(request)
        result = service.import_maintenance_bundle(
            await _raw_zip_bundle(request),
            replace_existing=request.headers.get("x-corpsec-replace") == "yes",
            actor=_actor(request),
            expected_bundle_sha256=request.headers.get("x-corpsec-preview-sha256"),
        )
        return _render(
            request,
            settings,
            service,
            "operation_result.html",
            title=result.heading,
            heading=result.heading,
            message=result.message,
            warnings=result.warnings,
        )

    @application.post("/maintenance/preview/full")
    async def preview_maintenance_bundle(request: Request):
        require_admin(request, settings)
        verify_csrf_header(request)
        try:
            preview = service.preview_maintenance_bundle(
                await _raw_zip_bundle(request),
                replace_existing=request.headers.get("x-corpsec-replace") == "yes",
            )
        except OperationError as exc:
            return JSONResponse({"allowed": False, "message": str(exc)}, status_code=400)
        return JSONResponse(preview, status_code=200 if preview["allowed"] else 409)

    @application.post("/maintenance/reset", response_class=HTMLResponse)
    async def reset_local_store(request: Request):
        require_admin(request, settings)
        if not settings.enable_reset:
            raise HTTPException(status_code=404, detail="local reset is disabled")
        form = await request.form()
        verify_csrf(request, form)
        result = service.reset_local_store(confirmation=_field(form, "confirmation", 64))
        return _render(
            request,
            settings,
            service,
            "operation_result.html",
            title=result.heading,
            heading=result.heading,
            message=result.message,
            warnings=result.warnings,
            return_href="/maintenance",
            return_label="Return to maintenance",
        )

    @application.get("/test-pki", response_class=HTMLResponse)
    async def test_pki_page(request: Request):
        require_admin(request, settings)
        return _render(
            request,
            settings,
            service,
            "test_pki.html",
            title="Disposable test PKI",
        )

    @application.get("/documentation", response_class=HTMLResponse)
    async def documentation(request: Request):
        require_admin(request, settings)
        return _render(
            request,
            settings,
            service,
            "documentation.html",
            title="Documentation",
        )

    return application


def _render(
    request: Request,
    settings: Settings,
    service: PKIService,
    template_name: str,
    *,
    status_code: int = 200,
    **context: Any,
) -> HTMLResponse:
    from jinja2 import Environment, FileSystemLoader, select_autoescape

    environment = getattr(request.app.state, "template_environment", None)
    if environment is None:
        environment = Environment(
            loader=FileSystemLoader(BASE_DIR / "templates"),
            autoescape=select_autoescape(("html", "xml")),
        )
        request.app.state.template_environment = environment
    template = environment.get_template(template_name)
    payload = {
        "request": request,
        "settings": settings,
        "service": service,
        "csrf_token": csrf_token(request),
        "authenticated": authenticated(request, settings),
        "initialized": service.initialized,
        "test_mode": settings.test_mode,
        **context,
    }
    return HTMLResponse(template.render(payload), status_code=status_code)


def _actor(request: Request) -> str:
    value = request.session.get("operator")
    if isinstance(value, str) and value and len(value) <= 128:
        return value
    return "local-admin"


def _one_time_response(
    request: Request,
    settings: Settings,
    service: PKIService,
    result,
    heading: str,
) -> HTMLResponse:
    try:
        private_keys = {
            name: bytes(value).decode("ascii") for name, value in result.private_keys.items()
        }
        pfx_base64 = (
            base64.b64encode(bytes(result.pkcs12_bytes)).decode("ascii")
            if result.pkcs12_bytes is not None
            else None
        )
        return _render(
            request,
            settings,
            service,
            "one_time_secrets.html",
            title="One-time private material",
            heading=heading,
            private_keys=private_keys,
            pfx_base64=pfx_base64,
            certificate_fingerprint=result.certificate_fingerprint,
            certificate_serial=result.certificate_serial,
            warnings=result.warnings,
            operation_log=result.operation_log,
        )
    finally:
        result.wipe()


def _zip_response(bundle: bytes, filename: str) -> Response:
    return Response(
        bundle,
        media_type="application/zip",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "Content-Length": str(len(bundle)),
        },
    )


def verify_csrf_header(request: Request) -> None:
    expected = request.session.get("csrf_token") or ""
    supplied = request.headers.get("x-csrf-token", "")
    if not expected or not secrets.compare_digest(expected, supplied):
        raise HTTPException(status_code=403, detail="CSRF validation failed")


async def _raw_zip_bundle(request: Request) -> bytes:
    if (
        request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
        != "application/zip"
    ):
        raise OperationError("upload a ZIP bundle")
    data = bytearray()
    try:
        async for chunk in request.stream():
            if len(data) + len(chunk) > MAX_BUNDLE_BYTES:
                raise HTTPException(status_code=413, detail="Request body is too large")
            data.extend(chunk)
        if not data:
            raise OperationError("uploaded bundle is empty")
        return bytes(data)
    finally:
        wipe(data)


def _issue_request(form: Any, *, supersedes_id: int | None = None) -> IssueRequest:
    reuse = form.get("reuse_existing_key") == "yes"
    pfx_requested = form.get("create_pkcs12") == "yes"
    output_passphrase = _secret_bytes(form, "output_passphrase")
    allocated: list[bytearray | None] = [output_passphrase]
    try:
        if _raw_field(form, "output_passphrase_confirm", 2048).encode() != bytes(output_passphrase):
            raise OperationError("signer private-key passphrases do not match")
        pfx_passphrase = (
            _optional_secret_bytes(form, "pkcs12_passphrase") if pfx_requested else None
        )
        allocated.append(pfx_passphrase)
        if pfx_requested and pfx_passphrase is None:
            raise OperationError("a PKCS#12 password is required when export is selected")
        issuer_key = _secret_bytes(form, "issuing_key")
        allocated.append(issuer_key)
        issuer_passphrase = _optional_secret_bytes(form, "issuing_passphrase")
        allocated.append(issuer_passphrase)
        existing_key = _secret_bytes(form, "existing_signer_key") if reuse else None
        allocated.append(existing_key)
        existing_passphrase = (
            _optional_secret_bytes(form, "existing_signer_passphrase") if reuse else None
        )
        allocated.append(existing_passphrase)
        return IssueRequest(
            signer=SignerIdentity(
                common_name=_field(form, "common_name", 128),
                email=_field(form, "email", 254),
                organizational_unit=_field(form, "organizational_unit", 128),
                signer_role=_field(form, "signer_role", 64),
            ),
            validity_days=_integer_field(form, "validity_days", minimum=1, maximum=1095),
            issuing_key_pem=issuer_key,
            issuing_key_passphrase=issuer_passphrase,
            output_key_passphrase=output_passphrase,
            pkcs12_passphrase=pfx_passphrase,
            supersedes_id=supersedes_id,
            existing_signer_key_pem=existing_key,
            existing_signer_key_passphrase=existing_passphrase,
        )
    except BaseException:
        for value in allocated:
            wipe(value)
        raise


def _field(form: Any, name: str, maximum: int) -> str:
    return _raw_field(form, name, maximum).strip()


def _raw_field(form: Any, name: str, maximum: int) -> str:
    value = str(form.get(name, ""))
    if len(value) > maximum:
        raise OperationError(f"{name.replace('_', ' ')} is too long")
    return value


def _integer_field(form: Any, name: str, *, minimum: int, maximum: int) -> int:
    raw = _field(form, name, 16)
    try:
        value = int(raw)
    except ValueError as exc:
        raise OperationError(f"{name.replace('_', ' ')} must be an integer") from exc
    if value < minimum or value > maximum:
        raise OperationError(f"{name.replace('_', ' ')} must be between {minimum} and {maximum}")
    return value


def _positive_integers(values: list[Any], label: str) -> list[int]:
    try:
        parsed = [int(value) for value in values]
    except (TypeError, ValueError) as exc:
        raise OperationError(f"{label} is invalid") from exc
    if any(value < 1 for value in parsed):
        raise OperationError(f"{label} is invalid")
    return parsed


def _secret_bytes(form: Any, name: str) -> bytearray:
    value = str(form.get(name, ""))
    if not value:
        raise OperationError(f"{name.replace('_', ' ')} is required")
    if len(value) > 131072:
        raise OperationError(f"{name.replace('_', ' ')} exceeds the size limit")
    return bytearray(value.encode("utf-8"))


def _optional_secret_bytes(form: Any, name: str) -> bytearray | None:
    value = str(form.get(name, ""))
    if not value:
        return None
    if len(value) > 131072:
        raise OperationError(f"{name.replace('_', ' ')} exceeds the size limit")
    return bytearray(value.encode("utf-8"))


def _ca_key_inputs(form: Any) -> tuple[bytearray, bytearray | None]:
    key = _secret_bytes(form, "issuing_key")
    try:
        return key, _optional_secret_bytes(form, "issuing_passphrase")
    except BaseException:
        wipe(key)
        raise


def _require_initialized(service: PKIService) -> None:
    service.require_settled_store()
    if not service.initialized:
        raise OperationError("initial PKI setup must be completed first")
