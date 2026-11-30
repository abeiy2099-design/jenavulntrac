"""Fetch code to scan without ever executing it: hardened shallow git clone, or safe zip extraction."""

import os
import shutil
import stat
import subprocess
import time
import zipfile
from pathlib import Path

from .netguard import check_url


class SourceError(Exception):
    pass


def dir_size(path: Path) -> int:
    total = 0
    for root, _dirs, files in os.walk(path):
        for f in files:
            try:
                total += os.lstat(os.path.join(root, f)).st_size
            except OSError:
                pass
    return total


def git_env(home: Path) -> dict[str, str]:
    return {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(home),
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_LFS_SKIP_SMUDGE": "1",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_ASKPASS": "/bin/false",
    }


def clone_repo(url: str, dest: Path, branch: str = "", history: bool = False, max_mb: int = 200,
               timeout_s: int = 180, allow_hosts: tuple[str, ...] = ()) -> str:
    """Clone url into dest. Returns the HEAD commit sha."""
    check_url(url, ("https",), allow_hosts)
    home = dest.parent / "home"
    home.mkdir(parents=True, exist_ok=True)
    cmd = ["git", "-c", "core.hooksPath=/dev/null", "-c", "protocol.allow=never", "-c", "protocol.https.allow=always",
           "-c", "submodule.recurse=false", "-c", "core.symlinks=false", "-c", "http.followRedirects=false",
           "clone", "--single-branch", "--no-tags", "--quiet"]
    if not history:
        cmd += ["--depth", "1"]
    if branch:
        if branch.startswith("-"):
            raise SourceError("Invalid branch name")
        cmd += ["--branch", branch]
    cmd += ["--", url, str(dest)]
    proc = subprocess.Popen(cmd, env=git_env(home), stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    start = time.monotonic()
    limit = max_mb * 1024 * 1024
    while proc.poll() is None:
        time.sleep(1)
        if time.monotonic() - start > timeout_s:
            proc.kill()
            raise SourceError(f"Clone took longer than {timeout_s}s")
        if dest.exists() and dir_size(dest) > limit:
            proc.kill()
            raise SourceError(f"Repository is larger than {max_mb} MB")
    if proc.returncode != 0:
        err = (proc.stderr.read().decode(errors="replace") if proc.stderr else "")[-500:]
        if "not found" in err.lower() or "could not read" in err.lower():
            raise SourceError("Repository not found or not public")
        raise SourceError(f"git clone failed: {err.strip()}")
    if dir_size(dest) > limit:
        raise SourceError(f"Repository is larger than {max_mb} MB")
    sha = subprocess.run(["git", "-C", str(dest), "rev-parse", "HEAD"], env=git_env(home), capture_output=True,
                         text=True, timeout=30)
    return sha.stdout.strip()


def extract_zip(zip_path: Path, dest: Path, max_mb: int = 200, max_files: int = 50_000) -> None:
    """Extract with zip-slip, symlink and zip-bomb protection."""
    dest.mkdir(parents=True, exist_ok=True)
    root = dest.resolve()
    limit = max_mb * 1024 * 1024
    try:
        zf = zipfile.ZipFile(zip_path)
    except zipfile.BadZipFile as e:
        raise SourceError("Upload is not a valid zip file") from e
    with zf:
        infos = zf.infolist()
        if len(infos) > max_files:
            raise SourceError(f"Zip has more than {max_files} files")
        if sum(i.file_size for i in infos) > limit:
            raise SourceError(f"Zip expands to more than {max_mb} MB")
        written = 0
        for info in infos:
            name = info.filename.replace("\\", "/")
            if name.startswith("/") or ".." in name.split("/") or ":" in name.split("/")[0]:
                raise SourceError(f"Unsafe path in zip: {name}")
            if stat.S_ISLNK(info.external_attr >> 16):
                continue  # never materialize symlinks
            target = (root / name).resolve()
            if root not in target.parents and target != root:
                raise SourceError(f"Unsafe path in zip: {name}")
            if info.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info) as src, open(target, "wb") as out:
                while chunk := src.read(65536):
                    written += len(chunk)
                    if written > limit:  # declared sizes can lie
                        raise SourceError(f"Zip expands to more than {max_mb} MB")
                    out.write(chunk)


def wipe(path: Path) -> None:
    shutil.rmtree(path, ignore_errors=True)
