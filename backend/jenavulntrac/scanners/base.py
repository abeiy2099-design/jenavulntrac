import json
import os
import re
import subprocess
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

from ..normalized import NormalizedFinding


@dataclass
class EngineResult:
    engine: str
    covers: list[str]  # finding types this engine is responsible for (used for auto-close)
    status: str = "ok"  # ok | failed | skipped
    version: str = ""
    duration_s: float = 0.0
    error: str = ""
    findings: list[NormalizedFinding] = field(default_factory=list)
    sbom: dict | None = None

    def summary(self) -> dict:
        d = asdict(self)
        d.pop("findings")
        d.pop("sbom")
        d["count"] = len(self.findings)
        return d


class EngineError(Exception):
    pass


def engine_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    """Minimal environment: engines never see DB credentials or app secrets."""
    home = os.environ.get("JVT_ENGINE_HOME", "/tmp")  # noqa: S108 - per-container tmpfs, not shared
    env = {"PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"), "HOME": home, "LANG": "C.UTF-8"}
    if extra:
        env.update(extra)
    return env


def run_cmd(cmd: list[str], timeout_s: int, ok_codes: tuple[int, ...] = (0,), env: dict | None = None,
            cwd: str | None = None) -> subprocess.CompletedProcess:
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_s, env=env or engine_env(), cwd=cwd)
    except FileNotFoundError as e:
        raise EngineError(f"{cmd[0]} is not installed") from e
    except subprocess.TimeoutExpired as e:
        raise EngineError(f"{cmd[0]} timed out after {timeout_s}s") from e
    if proc.returncode not in ok_codes:
        raise EngineError(f"{cmd[0]} exited {proc.returncode}: {(proc.stderr or proc.stdout)[-800:].strip()}")
    return proc


def tool_version(cmd: list[str]) -> str:
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=20, env=engine_env())
        m = re.search(r"\d+\.\d+\.\d+", out.stdout + out.stderr)
        return m.group(0) if m else ""
    except (OSError, subprocess.TimeoutExpired):
        return ""


def read_json(path: Path, default=None):
    if not path.exists() or path.stat().st_size == 0:
        return default
    with open(path, encoding="utf-8", errors="replace") as f:
        return json.load(f)


def rel(path: str, root: Path | str) -> str:
    p = str(path).replace("\\", "/")
    r = str(root).replace("\\", "/").rstrip("/") + "/"
    return p[len(r):] if p.startswith(r) else p.lstrip("/")


def timed(fn):
    def wrapper(*args, **kwargs) -> EngineResult:
        start = time.monotonic()
        res: EngineResult = fn(*args, **kwargs)
        res.duration_s = round(time.monotonic() - start, 2)
        return res
    return wrapper


_REDACT_PATTERNS = [
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(-----END [A-Z ]*PRIVATE KEY-----|$)"),
    re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\b(ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bsk-[A-Za-z0-9_\-]{20,}\b"),
    re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"),
    re.compile(r"(?i)((?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key)\s*[:=]\s*['\"]?)([^'\"\s]{6,})"),
]


def redact(text: str) -> str:
    """Mask likely secrets in code snippets before they are stored or sent anywhere."""
    if not text:
        return text
    for pat in _REDACT_PATTERNS[:-1]:
        text = pat.sub(lambda m: m.group(0)[:4] + "****REDACTED****", text)
    return _REDACT_PATTERNS[-1].sub(lambda m: m.group(1) + "****REDACTED****", text)


def snippet(lines: list[str] | str, max_lines: int = 10) -> str:
    if isinstance(lines, str):
        lines = lines.splitlines()
    return redact("\n".join(lines[:max_lines]))[:2000]


def read_snippet(root: Path, rel_path: str, start: int, end: int, context: int = 0) -> str:
    try:
        p = (root / rel_path).resolve()
        if root.resolve() not in p.parents:
            return ""
        with open(p, encoding="utf-8", errors="replace") as f:
            all_lines = f.readlines()
        a = max(0, start - 1 - context)
        b = min(len(all_lines), max(end, start) + context)
        return snippet([ln.rstrip("\n") for ln in all_lines[a:b]], max_lines=max(10, 2 * context + 1))
    except OSError:
        return ""
