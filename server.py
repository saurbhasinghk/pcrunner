#!/usr/bin/env python3
"""PCRunner: formal MCP executor for Gemini Apps Developer Mode.

Runs on the user's own PC. Gemini (web quota pool) calls these tools over
Streamable HTTP; every destructive call still needs the user's confirmation
card in Gemini. Access is gated by OAuth 2.1 (see oauth.py) plus DNS-rebinding
host allowlisting. All file access is jailed to MCP_WORKSPACE.

Configuration is via environment variables (see .env.example). A .env file
next to this script is loaded if present; real environment variables win.
"""
import json
import os
import re
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

BASE = Path(__file__).resolve().parent


def load_dotenv() -> None:
    env_file = BASE / ".env"
    if not env_file.exists():
        return
    for line in env_file.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        os.environ.setdefault(key, value)


load_dotenv()

# Vendor bootstrap: when dependencies are installed with pip --target into
# ./vendor (portable Python without venv support), put vendor first on
# sys.path so a stray namespace package elsewhere cannot shadow mcp.
_vendor = BASE / "vendor"
if _vendor.is_dir():
    for _p in reversed(
        (_vendor, _vendor / "win32" / "lib", _vendor / "win32", _vendor / "pywin32_system32")
    ):
        if _p.is_dir() and str(_p) not in sys.path:
            sys.path.insert(0, str(_p))

from mcp.server.fastmcp import FastMCP  # noqa: E402
from mcp.server.transport_security import TransportSecuritySettings  # noqa: E402
from mcp.types import ToolAnnotations  # noqa: E402
from starlette.requests import Request  # noqa: E402
from starlette.responses import JSONResponse  # noqa: E402

from oauth import BearerMiddleware, OAuthServer, register_oauth_routes  # noqa: E402

HOST = os.environ.get("MCP_HOST", "127.0.0.1")
PORT = int(os.environ.get("MCP_PORT", "8124"))
MCP_PATH = os.environ.get("MCP_PATH", "/mcp")
WORKSPACE = Path(os.environ.get("MCP_WORKSPACE", str(BASE / "workspace"))).resolve()
LOG_DIR = Path(os.environ.get("MCP_LOG_DIR", str(BASE / "logs"))).resolve()
STATE_FILE = Path(os.environ.get("MCP_STATE_FILE", str(BASE / "state.json"))).resolve()
ALLOWED_HOSTS = [h.strip() for h in os.environ.get(
    "MCP_ALLOWED_HOSTS", "127.0.0.1:*,localhost:*,[::1]:*").split(",") if h.strip()]
ALLOWED_ORIGINS = [o.strip() for o in os.environ.get(
    "MCP_ALLOWED_ORIGINS", "http://127.0.0.1:*,http://localhost:*").split(",") if o.strip()]
ACCESS_TTL = int(os.environ.get("MCP_ACCESS_TOKEN_TTL", "3600"))
REFRESH_TTL = int(os.environ.get("MCP_REFRESH_TOKEN_TTL", str(30 * 24 * 3600)))
PUBLIC_BASE_URL = os.environ.get("MCP_PUBLIC_BASE_URL", "")

# File-access roots. Relative tool paths resolve under WORKSPACE; absolute
# paths (e.g. D:/worker/project/file.ts) are allowed when they fall under
# one of MCP_ALLOWED_ROOTS. Default keeps the original single-workspace jail.
ALLOWED_ROOTS = [
    Path(r.strip()).resolve()
    for r in os.environ.get("MCP_ALLOWED_ROOTS", "").split(",")
    if r.strip()
] or [WORKSPACE]
if WORKSPACE not in ALLOWED_ROOTS:
    ALLOWED_ROOTS.append(WORKSPACE)
# Executor secrets stay off-limits even when roots cover the whole PC:
# read tools need no confirmation card, so the password file, OAuth state
# and .env must never be readable or writable through the tools.
DENY_PATHS = {
    (BASE / "password.txt").resolve(),
    (BASE / "state.json").resolve(),
    (BASE / ".env").resolve(),
}

BACKUPS = WORKSPACE / ".backups"
RUNS = WORKSPACE / "runs"
AUDIT_LOG = LOG_DIR / "audit.log"

MAX_READ_CHARS = 100_000
MAX_WRITE_CHARS = 200_000
MAX_LIST_ENTRIES = 500
MAX_OUTPUT_CHARS = 16_000
MAX_PY_TIMEOUT = 60
MAX_CMD_TIMEOUT = 120

for d in (WORKSPACE, BACKUPS, RUNS, LOG_DIR):
    d.mkdir(parents=True, exist_ok=True)


def audit(tool: str, detail: str, ok: bool) -> None:
    ts = datetime.now(timezone.utc).isoformat()
    line = f"{ts}\t{tool}\tok={ok}\t{detail}\n"
    with AUDIT_LOG.open("a", encoding="utf-8") as f:
        f.write(line)


def _under_allowed_root(p: Path) -> bool:
    return any(p == root or root in p.parents for root in ALLOWED_ROOTS)


def resolve_in_workspace(rel: str) -> Path:
    rel = (rel or "").strip().replace("\\", "/")
    if rel in ("", "."):
        return WORKSPACE
    if re.match(r"^[A-Za-z]:", rel):
        p = Path(rel).resolve()
    else:
        p = (WORKSPACE / rel.lstrip("/")).resolve()
    if p in DENY_PATHS:
        raise ValueError("path is protected (executor secret)")
    if not _under_allowed_root(p):
        raise ValueError("path escapes allowed roots")
    return p


def rel_of(p: Path) -> str:
    if p == WORKSPACE or WORKSPACE in p.parents:
        return str(p.relative_to(WORKSPACE)).replace("\\", "/")
    return str(p).replace("\\", "/")


def out(obj) -> str:
    return json.dumps(obj, ensure_ascii=False)


def backup_file(p: Path):
    if not p.is_file():
        return None
    ts = datetime.now().strftime("%Y%m%d-%H%M%S-%f")
    dest = BACKUPS / f"{p.name}.{ts}.bak"
    dest.write_bytes(p.read_bytes())
    return dest


PROXY_KEYS = {"http_proxy", "https_proxy", "all_proxy", "ftp_proxy", "no_proxy"}


def clean_env(extra: dict = None) -> dict:
    env = {k: v for k, v in os.environ.items() if k.lower() not in PROXY_KEYS}
    env["HOME"] = str(WORKSPACE)
    env["USERPROFILE"] = str(WORKSPACE)
    env["PYTHONNOUSERSITE"] = "1"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    if extra:
        env.update(extra)
    return env


def _posix_limits(timeout_s: int):
    import resource

    def apply():
        resource.setrlimit(resource.RLIMIT_CPU, (timeout_s + 2, timeout_s + 5))
        resource.setrlimit(resource.RLIMIT_AS, (1024 * 1024 * 1024, 1024 * 1024 * 1024))
        resource.setrlimit(resource.RLIMIT_FSIZE, (50 * 1024 * 1024, 50 * 1024 * 1024))
        resource.setrlimit(resource.RLIMIT_NOFILE, (256, 256))
    return apply


def resolve_python_exe() -> str:
    """Interpreter for run_python subprocesses.

    sys.executable is unreliable under portable/wrapper Pythons (e.g. the
    LibreOffice LO launcher reports a directory, and CreateProcess on a
    directory fails with WinError 5). Prefer an explicit override, then a
    real python.exe next to/under sys.executable, then sys.executable
    itself when it is an existing file.
    """
    override = os.environ.get("MCP_PYTHON_EXE")
    if override and Path(override).is_file():
        return override
    exe = Path(sys.executable) if sys.executable else None
    if exe is not None:
        if exe.is_file():
            return str(exe)
        for cand in (exe / "bin" / "python.exe", exe / "python.exe",
                     exe.parent / "bin" / "python.exe"):
            if cand.is_file():
                return str(cand)
    import shutil

    found = shutil.which("python")
    if found:
        return found
    return sys.executable or "python"


def run_subprocess(argv, timeout_s: int, shell: bool = False) -> dict:
    kwargs = dict(cwd=str(WORKSPACE), env=clean_env(), capture_output=True,
                  text=True, timeout=timeout_s, shell=shell)
    if sys.platform != "win32":
        kwargs["preexec_fn"] = _posix_limits(timeout_s)
        kwargs["start_new_session"] = True
    started = time.time()
    try:
        proc = subprocess.run(argv, **kwargs)
        return {
            "ok": proc.returncode == 0, "exit_code": proc.returncode,
            "duration_s": round(time.time() - started, 2),
            "stdout": (proc.stdout or "")[:MAX_OUTPUT_CHARS],
            "stderr": (proc.stderr or "")[:MAX_OUTPUT_CHARS],
        }
    except subprocess.TimeoutExpired as te:
        so = te.stdout if isinstance(te.stdout, str) else ""
        se = te.stderr if isinstance(te.stderr, str) else ""
        return {
            "ok": False, "error": f"timeout after {timeout_s}s",
            "duration_s": round(time.time() - started, 2),
            "stdout": (so or "")[:MAX_OUTPUT_CHARS],
            "stderr": (se or "")[:MAX_OUTPUT_CHARS],
        }


mcp = FastMCP(
    name="PCRunner",
    instructions=(
        "Executor running on the user's PC. Relative paths resolve under the "
        "workspace root; absolute paths (e.g. D:/worker/project/file.ts) are "
        "accepted anywhere on the PC. Use list_files/read_file to "
        "inspect, write_file/edit_file to change files, run_python/run_command "
        "to execute. Destructive actions require user confirmation."
    ),
    host=HOST,
    port=PORT,
    streamable_http_path=MCP_PATH,
    stateless_http=True,
    json_response=True,
    transport_security=TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=ALLOWED_HOSTS,
        allowed_origins=ALLOWED_ORIGINS,
    ),
)

oauth = OAuthServer(
    mcp_path=MCP_PATH, state_file=STATE_FILE,
    access_ttl=ACCESS_TTL, refresh_ttl=REFRESH_TTL,
    public_base_url=PUBLIC_BASE_URL,
)
register_oauth_routes(mcp, oauth)


@mcp.custom_route("/health", methods=["GET"])
async def health(_request: Request) -> JSONResponse:
    return JSONResponse({"ok": True, "service": "PCRunner"})


READ_ONLY = ToolAnnotations(readOnlyHint=True, destructiveHint=False,
                            openWorldHint=False, idempotentHint=True)
DESTRUCTIVE = ToolAnnotations(readOnlyHint=False, destructiveHint=True,
                              openWorldHint=False, idempotentHint=False)
DESTRUCTIVE_IDEMPOTENT = ToolAnnotations(readOnlyHint=False, destructiveHint=True,
                                         openWorldHint=False, idempotentHint=True)


@mcp.tool(structured_output=False, annotations=READ_ONLY)
def list_files(subdir: str = "") -> str:
    """List files under a directory. subdir may be workspace-relative or an absolute path like D:/worker/project. Inside the workspace the listing is recursive; elsewhere it lists one level."""
    try:
        root = resolve_in_workspace(subdir)
        if not root.exists():
            audit("list_files", f"subdir={subdir!r}", False)
            return out({"ok": False, "error": f"not found: {subdir}"})
        if not root.is_dir():
            return out({"ok": False, "error": f"not a directory: {subdir}"})
        in_workspace = root == WORKSPACE or WORKSPACE in root.parents
        candidates = sorted(root.rglob("*")) if in_workspace else sorted(root.iterdir())
        entries = []
        for p in candidates:
            if ".backups" in p.parts:
                continue
            entries.append({
                "path": rel_of(p),
                "type": "dir" if p.is_dir() else "file",
                "size": p.stat().st_size if p.is_file() else None,
            })
            if len(entries) >= MAX_LIST_ENTRIES:
                break
        audit("list_files", f"subdir={subdir!r} count={len(entries)}", True)
        return out({"ok": True, "count": len(entries), "entries": entries})
    except Exception as e:  # noqa: BLE001
        audit("list_files", f"subdir={subdir!r} error={e}", False)
        return out({"ok": False, "error": str(e)})


@mcp.tool(structured_output=False, annotations=READ_ONLY)
def read_file(path: str) -> str:
    """Read a UTF-8 text file (workspace-relative or absolute path, capped)."""
    try:
        p = resolve_in_workspace(path)
        if not p.is_file():
            audit("read_file", f"path={path!r}", False)
            return out({"ok": False, "error": f"not a file: {path}"})
        text = p.read_text(encoding="utf-8")
        audit("read_file", f"path={path!r} chars={len(text)}", True)
        return out({
            "ok": True, "path": rel_of(p),
            "truncated": len(text) > MAX_READ_CHARS,
            "content": text[:MAX_READ_CHARS],
        })
    except Exception as e:  # noqa: BLE001
        audit("read_file", f"path={path!r} error={e}", False)
        return out({"ok": False, "error": str(e)})


@mcp.tool(structured_output=False, annotations=DESTRUCTIVE_IDEMPOTENT)
def write_file(path: str, content: str) -> str:
    """Create or overwrite a text file (workspace-relative or absolute path). Existing files are backed up first."""
    try:
        if len(content) > MAX_WRITE_CHARS:
            audit("write_file", f"path={path!r}", False)
            return out({"ok": False, "error": f"content too large (>{MAX_WRITE_CHARS} chars)"})
        p = resolve_in_workspace(path)
        if p == WORKSPACE or p in ALLOWED_ROOTS:
            audit("write_file", f"path={path!r}", False)
            return out({"ok": False, "error": "path must name a file"})
        backup = backup_file(p)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
        nbytes = len(content.encode("utf-8"))
        audit("write_file", f"path={path!r} bytes={nbytes} backup={bool(backup)}", True)
        return out({"ok": True, "path": rel_of(p), "bytes": nbytes,
                    "backup": rel_of(backup) if backup else None})
    except Exception as e:  # noqa: BLE001
        audit("write_file", f"path={path!r} error={e}", False)
        return out({"ok": False, "error": str(e)})


@mcp.tool(structured_output=False, annotations=DESTRUCTIVE)
def edit_file(path: str, old_text: str, new_text: str) -> str:
    """Replace the first exact occurrence of old_text with new_text in a file (workspace-relative or absolute path). The file is backed up first. Fails if old_text is not found."""
    try:
        p = resolve_in_workspace(path)
        if not p.is_file():
            audit("edit_file", f"path={path!r}", False)
            return out({"ok": False, "error": f"not a file: {path}"})
        text = p.read_text(encoding="utf-8")
        if old_text not in text:
            audit("edit_file", f"path={path!r} found=False", False)
            return out({"ok": False, "error": "old_text not found"})
        backup = backup_file(p)
        new = text.replace(old_text, new_text, 1)
        p.write_text(new, encoding="utf-8")
        audit("edit_file", f"path={path!r} backup={bool(backup)}", True)
        return out({"ok": True, "path": rel_of(p),
                    "backup": rel_of(backup) if backup else None})
    except Exception as e:  # noqa: BLE001
        audit("edit_file", f"path={path!r} error={e}", False)
        return out({"ok": False, "error": str(e)})


@mcp.tool(structured_output=False, annotations=DESTRUCTIVE)
def run_python(code: str, timeout_seconds: int = 30) -> str:
    """Run Python code in an isolated subprocess (workspace cwd, proxy env stripped, resource limits on POSIX). Returns stdout, stderr and exit code."""
    try:
        timeout_s = max(1, min(int(timeout_seconds), MAX_PY_TIMEOUT))
        ts = datetime.now().strftime("%Y%m%d-%H%M%S-%f")
        script = RUNS / f"run_{ts}.py"
        script.write_text(code, encoding="utf-8")
        result = run_subprocess([resolve_python_exe(), "-I", str(script)], timeout_s)
        result["script"] = rel_of(script)
        audit("run_python", f"script={result['script']} exit={result.get('exit_code')}",
              bool(result.get("ok")))
        return out(result)
    except Exception as e:  # noqa: BLE001
        audit("run_python", f"error={e}", False)
        return out({"ok": False, "error": str(e)})


CATASTROPHIC = [
    re.compile(r"\brm\s+(-[a-z]*r[a-z]*f|-[a-z]*f[a-z]*r)\s+/\s*$"),
    re.compile(r"\bmkfs\b"),
    re.compile(r"\bdd\b[^|]*\bof=/dev/"),
    re.compile(r"\bformat\s+[a-z]:", re.IGNORECASE),
    re.compile(r"\bshutdown\b", re.IGNORECASE),
    re.compile(r":\(\)\s*\{"),
]


@mcp.tool(structured_output=False, annotations=DESTRUCTIVE)
def run_command(command: str, timeout_seconds: int = 60) -> str:
    """Run a shell command in the workspace directory (proxy env stripped). Returns stdout, stderr and exit code. The user's Gemini confirmation card is the safety gate; only obviously catastrophic patterns are refused."""
    try:
        for pat in CATASTROPHIC:
            if pat.search(command):
                audit("run_command", f"command={command[:120]!r} blocked=True", False)
                return out({"ok": False, "error": "command blocked by safety filter"})
        timeout_s = max(1, min(int(timeout_seconds), MAX_CMD_TIMEOUT))
        result = run_subprocess(command, timeout_s, shell=True)
        audit("run_command", f"command={command[:120]!r} exit={result.get('exit_code')}",
              bool(result.get("ok")))
        return out(result)
    except Exception as e:  # noqa: BLE001
        audit("run_command", f"error={e}", False)
        return out({"ok": False, "error": str(e)})


def build_app():
    app = mcp.streamable_http_app()
    return BearerMiddleware(app, oauth)


if __name__ == "__main__":
    import uvicorn

    if not oauth._password():
        print("WARNING: MCP_LOGIN_PASSWORD is not set; /authorize will refuse logins.",
              flush=True)
    print(f"PCRunner listening on http://{HOST}:{PORT}{MCP_PATH} "
          f"(workspace={WORKSPACE})", flush=True)
    uvicorn.run(build_app(), host=HOST, port=PORT, log_level="info")
