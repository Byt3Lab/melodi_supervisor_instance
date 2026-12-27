"""Élection locale d'un processus maître unique par serveur (verrou POSIX flock).

Responsabilité unique :
    Garantir qu'un seul processus worker MELODI sur un serveur/conteneur donné
    communique avec le Superviseur Central, avec bascule automatique (failover)
    dès que le processus maître s'arrête ou crashe.
"""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
import time
from typing import Any

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows fallback
    fcntl = None  # type: ignore[assignment]


class MasterProcessElector:
    """Électeur de processus maître basé sur un verrou fichier non-bloquant (flock)."""

    def __init__(self, lock_path: str | None = None, app_root: str | None = None) -> None:
        if lock_path:
            self.lock_path = lock_path
        else:
            root_key = os.path.abspath(app_root or os.getcwd())
            digest = hashlib.sha256(root_key.encode("utf-8")).hexdigest()[:12]
            self.lock_path = os.path.join(tempfile.gettempdir(), f"melodi_supervisor_master_{digest}.lock")
        self._fd: int | None = None
        self._is_master: bool = False
        self._elected_at: float | None = None

    @property
    def is_master(self) -> bool:
        return self._is_master and self._fd is not None

    def try_acquire(self) -> bool:
        """Tente d'acquérir le rôle de processus maître sans bloquer."""
        if self.is_master:
            return True

        os.makedirs(os.path.dirname(self.lock_path) or tempfile.gettempdir(), exist_ok=True)
        fd = os.open(self.lock_path, os.O_CREAT | os.O_RDWR, 0o644)
        try:
            if fcntl is not None:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self._fd = fd
            self._is_master = True
            self._elected_at = time.time()
            self._write_metadata()
            return True
        except BlockingIOError:
            os.close(fd)
            self._is_master = False
            return False
        except OSError:
            try:
                os.close(fd)
            except OSError:
                pass
            self._is_master = False
            return False

    def _write_metadata(self) -> None:
        if self._fd is None:
            return
        try:
            payload = json.dumps(
                {"master_pid": os.getpid(), "elected_at": self._elected_at},
                ensure_ascii=False,
            ).encode("utf-8")
            os.lseek(self._fd, 0, os.SEEK_SET)
            os.ftruncate(self._fd, 0)
            os.write(self._fd, payload)
        except OSError:
            pass

    def read_current_master_info(self) -> dict[str, Any]:
        """Lit les métadonnées du processus maître actuel depuis le fichier verrou."""
        if not os.path.exists(self.lock_path):
            return {"master_pid": None, "elected_at": None}
        try:
            with open(self.lock_path, "r", encoding="utf-8") as fh:
                raw = fh.read().strip()
                if raw:
                    data = json.loads(raw)
                    if isinstance(data, dict):
                        return data
        except Exception:
            pass
        return {"master_pid": None, "elected_at": None}

    def release(self) -> None:
        """Libère proprement le verrou maître à l'arrêt du processus."""
        if self._fd is not None:
            try:
                if fcntl is not None:
                    fcntl.flock(self._fd, fcntl.LOCK_UN)
            except OSError:
                pass
            try:
                os.close(self._fd)
            except OSError:
                pass
        self._fd = None
        self._is_master = False
        self._elected_at = None
