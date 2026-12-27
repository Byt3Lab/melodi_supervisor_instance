"""Collecte de télémétrie hôte et processus pour le processus maître superviseur.

Responsabilité unique :
    Collecter le nombre de processus MELODI en cours, la mémoire consommée,
    le CPU, l'espace disque, l'adresse IP locale, le hostname et une empreinte
    stable d'hôte (``node_fingerprint``), avec support ``psutil`` et fallback
    Linux ``/proc`` sans dépendance obligatoire.
"""

from __future__ import annotations

import hashlib
import os
import platform
import shutil
import socket
import time
import uuid
from typing import Any

_START_TIME = time.time()


class SupervisorTelemetryCollector:
    """Collecte légère de métriques système et processus pour le heartbeat."""

    @staticmethod
    def get_local_ip() -> str:
        sock = None
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(0.5)
            sock.connect(("8.8.8.8", 80))
            return str(sock.getsockname()[0])
        except Exception:
            try:
                return socket.gethostbyname(socket.gethostname())
            except Exception:
                return "127.0.0.1"
        finally:
            if sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass

    @staticmethod
    def compute_node_fingerprint(app_root: str | None = None) -> str:
        """Calcule une empreinte stable par machine + répertoire applicatif."""
        machine_id = ""
        for candidate in ("/etc/machine-id", "/var/lib/dbus/machine-id"):
            if os.path.isfile(candidate):
                try:
                    with open(candidate, "r", encoding="utf-8") as fh:
                        machine_id = fh.read().strip()
                        if machine_id:
                            break
                except OSError:
                    pass
        if not machine_id:
            machine_id = str(uuid.getnode())

        raw = f"{socket.gethostname()}|{machine_id}|{os.path.abspath(app_root or os.getcwd())}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:48]

    @staticmethod
    def _collect_process_stats_psutil() -> tuple[int, list[int], float, float | None, float | None, float | None]:
        import psutil  # type: ignore[import-untyped]

        me = psutil.Process(os.getpid())
        parent = None
        try:
            parent = me.parent()
        except Exception:
            parent = None

        target_procs = [me]
        if parent is not None:
            try:
                siblings = [
                    p for p in parent.children(recursive=False)
                    if p.pid != me.pid and p.is_running()
                ]
                if siblings:
                    target_procs.extend(siblings)
            except Exception:
                pass

        worker_pids: list[int] = []
        total_rss_bytes = 0
        for p in target_procs:
            try:
                worker_pids.append(p.pid)
                total_rss_bytes += int(p.memory_info().rss)
            except Exception:
                pass

        vm = psutil.virtual_memory()
        cpu_pct = float(psutil.cpu_percent(interval=None))
        return (
            max(1, len(worker_pids)),
            worker_pids,
            round(total_rss_bytes / (1024 * 1024), 2),
            round(vm.used / (1024 * 1024), 2),
            round(vm.total / (1024 * 1024), 2),
            round(cpu_pct, 2),
        )

    @staticmethod
    def _read_proc_rss_mb(pid: int) -> float:
        status_path = f"/proc/{pid}/status"
        try:
            with open(status_path, "r", encoding="utf-8") as fh:
                for line in fh:
                    if line.startswith("VmRSS:"):
                        parts = line.split()
                        if len(parts) >= 2:
                            return round(int(parts[1]) / 1024.0, 2)
        except OSError:
            pass
        return 0.0

    @classmethod
    def _collect_process_stats_fallback(cls) -> tuple[int, list[int], float, float | None, float | None, float | None]:
        my_pid = os.getpid()
        my_ppid = os.getppid()
        worker_pids = [my_pid]

        # Sur Linux, compter les processus frères ayant le même PPID (workers Hypercorn/Gunicorn)
        if os.path.isdir("/proc") and my_ppid > 1:
            try:
                for entry in os.listdir("/proc"):
                    if not entry.isdigit():
                        continue
                    pid = int(entry)
                    if pid == my_pid:
                        continue
                    try:
                        with open(f"/proc/{pid}/stat", "r", encoding="utf-8") as fh:
                            stat_raw = fh.read()
                        after_comm = stat_raw.rsplit(")", 1)[-1].split()
                        if len(after_comm) >= 2 and int(after_comm[1]) == my_ppid:
                            worker_pids.append(pid)
                    except (OSError, ValueError, IndexError):
                        continue
            except OSError:
                pass

        total_rss_mb = round(sum(cls._read_proc_rss_mb(pid) for pid in worker_pids), 2)

        host_used_mb: float | None = None
        host_total_mb: float | None = None
        if os.path.isfile("/proc/meminfo"):
            try:
                meminfo: dict[str, int] = {}
                with open("/proc/meminfo", "r", encoding="utf-8") as fh:
                    for line in fh:
                        parts = line.split()
                        if len(parts) >= 2:
                            meminfo[parts[0].rstrip(":")] = int(parts[1])
                total_kb = meminfo.get("MemTotal", 0)
                avail_kb = meminfo.get("MemAvailable", meminfo.get("MemFree", 0))
                if total_kb > 0:
                    host_total_mb = round(total_kb / 1024.0, 2)
                    host_used_mb = round(max(0, total_kb - avail_kb) / 1024.0, 2)
            except OSError:
                pass

        cpu_pct: float | None = None
        try:
            load1, _, _ = os.getloadavg()
            cpus = os.cpu_count() or 1
            cpu_pct = round(min(100.0, (load1 / cpus) * 100.0), 2)
        except (AttributeError, OSError):
            pass

        return (max(1, len(worker_pids)), worker_pids, total_rss_mb, host_used_mb, host_total_mb, cpu_pct)

    @classmethod
    def collect(cls, app_root: str | None = None) -> dict[str, Any]:
        """Retourne un dictionnaire complet de télémétrie hôte et processus."""
        try:
            proc_count, worker_pids, mem_used_mb, host_used_mb, host_total_mb, cpu_pct = (
                cls._collect_process_stats_psutil()
            )
        except Exception:
            proc_count, worker_pids, mem_used_mb, host_used_mb, host_total_mb, cpu_pct = (
                cls._collect_process_stats_fallback()
            )

        disk_free_mb: float | None = None
        disk_total_mb: float | None = None
        try:
            usage = shutil.disk_usage(app_root or os.getcwd())
            disk_free_mb = round(usage.free / (1024 * 1024), 2)
            disk_total_mb = round(usage.total / (1024 * 1024), 2)
        except OSError:
            pass

        load_avg: list[float] | None = None
        try:
            load_avg = [round(v, 2) for v in os.getloadavg()]
        except (AttributeError, OSError):
            pass

        return {
            "master_pid": os.getpid(),
            "process_count": proc_count,
            "worker_pids": worker_pids,
            "memory_used_mb": mem_used_mb,
            "host_memory_used_mb": host_used_mb,
            "host_memory_total_mb": host_total_mb,
            "cpu_percent": cpu_pct,
            "load_avg": load_avg,
            "disk_free_mb": disk_free_mb,
            "disk_total_mb": disk_total_mb,
            "local_ip": cls.get_local_ip(),
            "hostname": socket.gethostname(),
            "python_version": platform.python_version(),
            "os": platform.system(),
            "uptime_sec": int(time.time() - _START_TIME),
        }
