"""Symlink-safe atomic SSH authorized_keys and client keypair file management."""

from __future__ import annotations

import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from corvus_agent.os_backend.base import OSBackendError, UserInfo

MANAGED_BEGIN = "# BEGIN CORVUS-AGENT MANAGED KEY (do not edit inside block)"
MANAGED_END = "# END CORVUS-AGENT MANAGED KEY"


def _reject_symlink(path: Path, *, label: str) -> None:
    if path.is_symlink():
        raise OSBackendError(f"Refusing to follow symlink for {label}: {path}")


def _restore_selinux_context(path: Path) -> None:
    restorecon = shutil.which("restorecon") or ("/sbin/restorecon" if Path("/sbin/restorecon").is_file() else None)
    if not restorecon:
        return
    # Best-effort: only fails silently if SELinux is disabled; if SELinux is enforcing and restorecon exists it restores ssh_home_t
    subprocess.run([restorecon, "-R", str(path)], capture_output=True, text=True, check=False)


def _atomic_write_owned(
    target: Path,
    content: str,
    *,
    mode: int,
    uid: int,
    gid: int,
) -> None:
    _reject_symlink(target, label=target.name)
    parent = target.parent
    fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.tmp.", dir=str(parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp_path, mode)
        os.chown(tmp_path, uid, gid)
        os.replace(tmp_path, target)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def render_authorized_keys(existing_content: str | None, public_key: str, *, mode: str) -> str:
    clean_pub = public_key.strip()
    if not clean_pub:
        raise OSBackendError("Cannot write empty SSH public key")

    if mode == "exclusive":
        return f"# Managed exclusively by corvus-agent\n{clean_pub}\n"

    managed_block = f"{MANAGED_BEGIN}\n{clean_pub}\n{MANAGED_END}"
    if not existing_content:
        return f"{managed_block}\n"

    lines = existing_content.splitlines()
    preserved: list[str] = []
    inside_block = False
    for line in lines:
        stripped = line.strip()
        if stripped == MANAGED_BEGIN:
            inside_block = True
            continue
        if stripped == MANAGED_END:
            inside_block = False
            continue
        if not inside_block:
            preserved.append(line)

    while preserved and preserved[-1] == "":
        preserved.pop()

    if preserved:
        return "\n".join(preserved) + "\n" + managed_block + "\n"
    return managed_block + "\n"


def apply_user_ssh_files(
    user: UserInfo,
    *,
    public_key: str,
    authorized_keys_mode: str,
    install_client_key: bool = False,
    private_key: str | None = None,
    key_type: str = "ed25519",
) -> None:
    home_path = Path(user.home_dir)
    if not home_path.is_dir():
        raise OSBackendError(f"Home directory '{home_path}' does not exist for user '{user.username}'")
    _reject_symlink(home_path, label="home directory")

    ssh_dir = home_path / ".ssh"
    _reject_symlink(ssh_dir, label=".ssh directory")
    if not ssh_dir.exists():
        ssh_dir.mkdir(mode=0o700)
    os.chmod(ssh_dir, 0o700)
    os.chown(ssh_dir, user.uid, user.gid)

    auth_keys_path = ssh_dir / "authorized_keys"
    _reject_symlink(auth_keys_path, label="authorized_keys")
    existing_text = auth_keys_path.read_text(encoding="utf-8") if auth_keys_path.exists() else None
    rendered = render_authorized_keys(existing_text, public_key, mode=authorized_keys_mode)
    _atomic_write_owned(auth_keys_path, rendered, mode=0o600, uid=user.uid, gid=user.gid)

    if install_client_key:
        if not private_key:
            raise OSBackendError("install_client_key=true requires a private key")
        priv_path = ssh_dir / f"id_{key_type}"
        pub_path = ssh_dir / f"id_{key_type}.pub"
        norm_priv = private_key if private_key.endswith("\n") else f"{private_key}\n"
        _atomic_write_owned(priv_path, norm_priv, mode=0o600, uid=user.uid, gid=user.gid)
        _atomic_write_owned(pub_path, f"{public_key.strip()}\n", mode=0o644, uid=user.uid, gid=user.gid)

    _restore_selinux_context(ssh_dir)
