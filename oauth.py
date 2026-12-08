"""Single-user OAuth 2.1 authorization server for the MCP executor.

Implements the MCP authorization profile (spec 2025-11-25):
- Protected Resource Metadata (RFC 9728) at /.well-known/oauth-protected-resource
- Authorization Server Metadata (RFC 8414) at /.well-known/oauth-authorization-server
- Dynamic Client Registration (RFC 7591) at /register
- Authorization code flow with mandatory PKCE S256 at /authorize
- Token endpoint at /token (authorization_code + refresh_token with rotation)
- Bearer validation middleware for the MCP endpoint (RFC 6750), returning
  401 + WWW-Authenticate with resource_metadata when missing/invalid.

Single user: the /authorize login checks one password taken from the
MCP_LOGIN_PASSWORD env var or the file named by MCP_LOGIN_PASSWORD_FILE.
Tokens and client secrets are stored only as SHA-256 hashes in a JSON state
file, so a restart does not force a fresh login but a leaked state file does
not leak usable credentials.
"""
import base64
import hashlib
import html
import json
import os
import secrets
import threading
import time
from pathlib import Path
from urllib.parse import parse_qs, quote, urlencode, urlparse

from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse

CODE_TTL = 600  # authorization codes live 10 minutes
LOGIN_MAX_FAILS = 10
LOGIN_LOCKOUT_S = 300


def _sha256(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def _pkce_ok(verifier: str, challenge: str) -> bool:
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    computed = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return secrets.compare_digest(computed, challenge)


class OAuthServer:
    def __init__(self, *, mcp_path: str, state_file: Path,
                 access_ttl: int = 3600, refresh_ttl: int = 30 * 24 * 3600,
                 public_base_url: str = ""):
        self.mcp_path = mcp_path
        self.state_file = state_file
        self.access_ttl = access_ttl
        self.refresh_ttl = refresh_ttl
        self.public_base_url = public_base_url.rstrip("/")
        self._lock = threading.Lock()
        self._codes: dict = {}          # code -> record (memory only)
        self._login_fails: dict = {}    # ip -> [timestamps]
        self._state = {"clients": {}, "access": {}, "refresh": {}}
        self._load_state()

    # ---------- state ----------
    def _load_state(self) -> None:
        try:
            data = json.loads(self.state_file.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                for k in ("clients", "access", "refresh"):
                    if isinstance(data.get(k), dict):
                        self._state[k] = data[k]
        except Exception:
            pass
        self._prune()

    def _save_state(self) -> None:
        self._prune()
        tmp = self.state_file.with_suffix(".tmp")
        tmp.write_text(json.dumps(self._state), encoding="utf-8")
        os.replace(tmp, self.state_file)
        try:
            os.chmod(self.state_file, 0o600)
        except OSError:
            pass

    def _prune(self) -> None:
        now = time.time()
        self._state["access"] = {
            h: r for h, r in self._state["access"].items() if r.get("exp", 0) > now
        }
        self._state["refresh"] = {
            h: r for h, r in self._state["refresh"].items() if r.get("exp", 0) > now
        }

    # ---------- helpers ----------
    def base_url(self, request: Request) -> str:
        if self.public_base_url:
            return self.public_base_url
        proto = request.headers.get("x-forwarded-proto", "").split(",")[0].strip()
        host = request.headers.get("host", "")
        if proto and host:
            return f"{proto}://{host}"
        return str(request.base_url).rstrip("/")

    def resource_url(self, request: Request) -> str:
        return f"{self.base_url(request)}{self.mcp_path}"

    def _password(self) -> str:
        pw = os.environ.get("MCP_LOGIN_PASSWORD", "")
        if pw:
            return pw
        pw_file = os.environ.get("MCP_LOGIN_PASSWORD_FILE", "")
        if pw_file:
            try:
                return Path(pw_file).read_text(encoding="utf-8").strip()
            except OSError:
                return ""
        return ""

    def validate_bearer(self, token: str) -> bool:
        if not token:
            return False
        with self._lock:
            rec = self._state["access"].get(_sha256(token))
            return bool(rec and rec.get("exp", 0) > time.time())

    def _issue_tokens(self, client_id: str, scope: str, resource: str,
                      family: str = "") -> dict:
        now = int(time.time())
        access = secrets.token_urlsafe(32)
        refresh = secrets.token_urlsafe(32)
        family = family or secrets.token_urlsafe(12)
        with self._lock:
            self._state["access"][_sha256(access)] = {
                "client_id": client_id, "exp": now + self.access_ttl,
                "scope": scope, "resource": resource, "family": family,
            }
            self._state["refresh"][_sha256(refresh)] = {
                "client_id": client_id, "exp": now + self.refresh_ttl,
                "scope": scope, "resource": resource, "family": family,
            }
            self._save_state()
        return {
            "access_token": access, "token_type": "Bearer",
            "expires_in": self.access_ttl, "refresh_token": refresh,
            "scope": scope,
        }

    # ---------- metadata ----------
    async def protected_resource_metadata(self, request: Request) -> JSONResponse:
        base = self.base_url(request)
        return JSONResponse({
            "resource": f"{base}{self.mcp_path}",
            "authorization_servers": [base],
            "bearer_methods_supported": ["header"],
            "scopes_supported": ["mcp"],
        })

    async def authorization_server_metadata(self, request: Request) -> JSONResponse:
        base = self.base_url(request)
        return JSONResponse({
            "issuer": base,
            "authorization_endpoint": f"{base}/authorize",
            "token_endpoint": f"{base}/token",
            "registration_endpoint": f"{base}/register",
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "code_challenge_methods_supported": ["S256"],
            "token_endpoint_auth_methods_supported": [
                "none", "client_secret_basic", "client_secret_post",
            ],
            "scopes_supported": ["mcp"],
        })

    # ---------- dynamic client registration ----------
    async def register(self, request: Request) -> JSONResponse:
        try:
            body = await request.json()
        except Exception:
            return JSONResponse({"error": "invalid_client_metadata"}, status_code=400)
        redirect_uris = body.get("redirect_uris") or []
        if not isinstance(redirect_uris, list) or not redirect_uris:
            return JSONResponse(
                {"error": "invalid_redirect_uri",
                 "error_description": "redirect_uris is required"}, status_code=400)
        for uri in redirect_uris:
            p = urlparse(str(uri))
            if p.scheme not in ("https", "http") or p.fragment:
                return JSONResponse(
                    {"error": "invalid_redirect_uri",
                     "error_description": f"bad redirect_uri: {uri}"}, status_code=400)
            if p.scheme == "http" and p.hostname not in ("localhost", "127.0.0.1", "::1"):
                return JSONResponse(
                    {"error": "invalid_redirect_uri",
                     "error_description": "http redirect_uri must be loopback"},
                    status_code=400)
        auth_method = body.get("token_endpoint_auth_method") or "none"
        if auth_method not in ("none", "client_secret_basic", "client_secret_post"):
            return JSONResponse({"error": "invalid_client_metadata"}, status_code=400)
        client_id = secrets.token_urlsafe(18)
        secret = ""
        record = {
            "redirect_uris": [str(u) for u in redirect_uris],
            "auth_method": auth_method,
            "client_name": str(body.get("client_name", ""))[:120],
            "created": int(time.time()),
        }
        if auth_method != "none":
            secret = secrets.token_urlsafe(32)
            record["secret_hash"] = _sha256(secret)
        with self._lock:
            self._state["clients"][client_id] = record
            self._save_state()
        resp = {
            "client_id": client_id,
            "client_id_issued_at": record["created"],
            "redirect_uris": record["redirect_uris"],
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": auth_method,
        }
        if secret:
            resp["client_secret"] = secret
        return JSONResponse(resp, status_code=201)

    # ---------- authorize ----------
    def _authorize_params(self, q) -> dict:
        return {
            "client_id": q.get("client_id", ""),
            "redirect_uri": q.get("redirect_uri", ""),
            "response_type": q.get("response_type", ""),
            "scope": q.get("scope", "mcp"),
            "state": q.get("state", ""),
            "code_challenge": q.get("code_challenge", ""),
            "code_challenge_method": q.get("code_challenge_method", ""),
            "resource": q.get("resource", ""),
        }

    def _check_authorize(self, p: dict):
        """Return (client_record, error_response_or_None)."""
        client = self._state["clients"].get(p["client_id"])
        if not client:
            return None, HTMLResponse(
                "<h1>Unknown client</h1><p>client_id is not registered.</p>",
                status_code=400)
        if p["redirect_uri"] not in client["redirect_uris"]:
            return None, HTMLResponse(
                "<h1>Bad redirect_uri</h1><p>redirect_uri does not match registration.</p>",
                status_code=400)

        def redir_err(err: str, desc: str):
            qs = {"error": err, "error_description": desc}
            if p["state"]:
                qs["state"] = p["state"]
            sep = "&" if "?" in p["redirect_uri"] else "?"
            return RedirectResponse(p["redirect_uri"] + sep + urlencode(qs), status_code=302)

        if p["response_type"] != "code":
            return None, redir_err("unsupported_response_type", "only code is supported")
        if not p["code_challenge"] or p["code_challenge_method"] != "S256":
            return None, redir_err("invalid_request", "PKCE with S256 is required")
        return client, None

    def _login_page(self, p: dict, error: str = "") -> HTMLResponse:
        hidden = "".join(
            f'<input type="hidden" name="{html.escape(k)}" value="{html.escape(v, quote=True)}">'
            for k, v in p.items()
        )
        err = f'<p style="color:#b00">{html.escape(error)}</p>' if error else ""
        body = f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<title>PCRunner sign-in</title></head>
<body style="font-family:sans-serif;max-width:22rem;margin:4rem auto">
<h1>PCRunner sign-in</h1>
<p>An MCP client is asking to connect to your PC executor. Enter the
executor password to approve.</p>{err}
<form method="post" action="/authorize">{hidden}
<label>Password <input type="password" name="password" autocomplete="current-password" required></label>
<p><button type="submit">Approve</button></p></form></body></html>"""
        return HTMLResponse(body, status_code=401 if error else 200)

    async def authorize_get(self, request: Request):
        p = self._authorize_params(dict(request.query_params))
        _client, err = self._check_authorize(p)
        if err is not None:
            return err
        return self._login_page(p)

    async def authorize_post(self, request: Request):
        form = await request.form()
        p = self._authorize_params({k: str(v) for k, v in form.items()})
        _client, err = self._check_authorize(p)
        if err is not None:
            return err
        ip = request.client.host if request.client else "?"
        now = time.time()
        fails = [t for t in self._login_fails.get(ip, []) if now - t < LOGIN_LOCKOUT_S]
        self._login_fails[ip] = fails
        if len(fails) >= LOGIN_MAX_FAILS:
            return HTMLResponse("<h1>Too many attempts</h1><p>Try again later.</p>",
                                status_code=429)
        expected = self._password()
        given = str(form.get("password", ""))
        if not expected:
            return HTMLResponse(
                "<h1>Server not configured</h1><p>MCP_LOGIN_PASSWORD is not set.</p>",
                status_code=500)
        if not secrets.compare_digest(given, expected):
            fails.append(now)
            self._login_fails[ip] = fails
            return self._login_page(p, "Wrong password.")
        code = secrets.token_urlsafe(32)
        with self._lock:
            self._codes[code] = {
                "client_id": p["client_id"], "redirect_uri": p["redirect_uri"],
                "code_challenge": p["code_challenge"], "scope": p["scope"] or "mcp",
                "resource": p["resource"], "exp": now + CODE_TTL,
            }
        qs = {"code": code}
        if p["state"]:
            qs["state"] = p["state"]
        sep = "&" if "?" in p["redirect_uri"] else "?"
        return RedirectResponse(p["redirect_uri"] + sep + urlencode(qs), status_code=302)

    # ---------- token ----------
    def _client_auth(self, request: Request, form) -> tuple:
        """Return (client_id, client_record, error_response)."""
        client_id = str(form.get("client_id", ""))
        secret = str(form.get("client_secret", ""))
        auth = request.headers.get("authorization", "")
        if auth.lower().startswith("basic "):
            try:
                decoded = base64.b64decode(auth[6:]).decode("utf-8")
                cid, _, sec = decoded.partition(":")
                client_id, secret = cid, sec
            except Exception:
                pass
        client = self._state["clients"].get(client_id)
        if not client:
            return "", None, JSONResponse({"error": "invalid_client"}, status_code=401)
        if client["auth_method"] != "none":
            if not secret or not secrets.compare_digest(
                    _sha256(secret), client.get("secret_hash", "")):
                return "", None, JSONResponse({"error": "invalid_client"}, status_code=401)
        return client_id, client, None

    async def token(self, request: Request) -> JSONResponse:
        form = await request.form()
        grant = str(form.get("grant_type", ""))
        client_id, _client, err = self._client_auth(request, form)
        if err is not None:
            return err
        if grant == "authorization_code":
            code = str(form.get("code", ""))
            with self._lock:
                rec = self._codes.pop(code, None)
            if not rec or rec["exp"] < time.time():
                return JSONResponse({"error": "invalid_grant"}, status_code=400)
            if rec["client_id"] != client_id:
                return JSONResponse({"error": "invalid_grant"}, status_code=400)
            if str(form.get("redirect_uri", "")) != rec["redirect_uri"]:
                return JSONResponse({"error": "invalid_grant",
                                     "error_description": "redirect_uri mismatch"},
                                    status_code=400)
            verifier = str(form.get("code_verifier", ""))
            if not verifier or not _pkce_ok(verifier, rec["code_challenge"]):
                return JSONResponse({"error": "invalid_grant",
                                     "error_description": "PKCE verification failed"},
                                    status_code=400)
            resource = str(form.get("resource", "")) or rec["resource"]
            return JSONResponse(self._issue_tokens(client_id, rec["scope"], resource))
        if grant == "refresh_token":
            presented = str(form.get("refresh_token", ""))
            h = _sha256(presented)
            with self._lock:
                rec = self._state["refresh"].pop(h, None)
                if rec is not None:
                    self._save_state()
            if not rec or rec["exp"] < time.time() or rec["client_id"] != client_id:
                if rec is not None and rec["client_id"] == client_id:
                    # Expired/rotated token replay: kill the whole family.
                    fam = rec.get("family", "")
                    with self._lock:
                        self._state["refresh"] = {
                            k: v for k, v in self._state["refresh"].items()
                            if v.get("family") != fam
                        }
                        self._save_state()
                return JSONResponse({"error": "invalid_grant"}, status_code=400)
            return JSONResponse(self._issue_tokens(
                client_id, rec["scope"], rec["resource"], family=rec.get("family", "")))
        return JSONResponse({"error": "unsupported_grant_type"}, status_code=400)


class BearerMiddleware:
    """ASGI middleware: require a valid bearer token on the MCP endpoint."""

    def __init__(self, app, oauth: OAuthServer):
        self.app = app
        self.oauth = oauth

    async def __call__(self, scope, receive, send):
        if scope.get("type") == "http" and scope.get("path") == self.oauth.mcp_path:
            headers = {k.decode("latin-1").lower(): v.decode("latin-1")
                       for k, v in scope.get("headers", [])}
            auth = headers.get("authorization", "")
            token = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
            if not self.oauth.validate_bearer(token):
                # Rebuild a minimal request-like base for the metadata URL.
                proto = headers.get("x-forwarded-proto", "").split(",")[0].strip() \
                    or scope.get("scheme", "http")
                host = headers.get("host", "")
                base = self.oauth.public_base_url or f"{proto}://{host}"
                meta = f"{base}/.well-known/oauth-protected-resource"
                body = json.dumps({
                    "error": "invalid_token",
                    "error_description": "A valid OAuth bearer token is required.",
                }).encode("utf-8")
                await send({
                    "type": "http.response.start", "status": 401,
                    "headers": [
                        (b"content-type", b"application/json"),
                        (b"www-authenticate",
                         f'Bearer resource_metadata="{meta}", error="invalid_token"'
                         .encode("latin-1")),
                    ],
                })
                await send({"type": "http.response.body", "body": body})
                return
        await self.app(scope, receive, send)


def register_oauth_routes(mcp, oauth: OAuthServer) -> None:
    """Attach OAuth endpoints as FastMCP custom routes."""

    @mcp.custom_route("/.well-known/oauth-protected-resource", methods=["GET"])
    async def _prm(request: Request) -> JSONResponse:
        return await oauth.protected_resource_metadata(request)

    @mcp.custom_route("/.well-known/oauth-protected-resource/mcp", methods=["GET"])
    async def _prm_mcp(request: Request) -> JSONResponse:
        return await oauth.protected_resource_metadata(request)

    @mcp.custom_route("/.well-known/oauth-authorization-server", methods=["GET"])
    async def _asm(request: Request) -> JSONResponse:
        return await oauth.authorization_server_metadata(request)

    @mcp.custom_route("/register", methods=["POST"])
    async def _register(request: Request) -> JSONResponse:
        return await oauth.register(request)

    @mcp.custom_route("/authorize", methods=["GET"])
    async def _authorize_get(request: Request):
        return await oauth.authorize_get(request)

    @mcp.custom_route("/authorize", methods=["POST"])
    async def _authorize_post(request: Request):
        return await oauth.authorize_post(request)

    @mcp.custom_route("/token", methods=["POST"])
    async def _token(request: Request) -> JSONResponse:
        return await oauth.token(request)
