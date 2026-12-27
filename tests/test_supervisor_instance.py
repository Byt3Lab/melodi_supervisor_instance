"""Tests unitaires pour ``melodi_supervisor_instance`` (crypto, sécurité ZIP, RBAC).

Responsabilité unique :
    Vérifier le chiffrement Fernet, la validation d'URL HTTPS en production,
    la signature HMAC des en-têtes/manifestes, la protection anti-Zip-Slip
    et les permissions RBAC déclarées par le module.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import os
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

from base.hooks.supervisor_hooks import SupervisorHooksMixin
from modules.melodi_supervisor_instance.module import MelodiSupervisorInstanceModule
from modules.melodi_supervisor_instance.services.agent_service import SupervisorAgentService
from modules.melodi_supervisor_instance.services.crypto_client import SupervisorCryptoClient
from modules.melodi_supervisor_instance.services.master_election import MasterProcessElector
from modules.melodi_supervisor_instance.services.telemetry_service import SupervisorTelemetryCollector


class TestSupervisorInstanceCryptoAndModule(unittest.TestCase):
    """Vérifie les primitives de sécurité et la déclaration RBAC de l'agent."""

    def test_encrypt_decrypt_roundtrip_and_tamper_rejection(self) -> None:
        client = SupervisorCryptoClient("super-secret-master-key")
        token = client.encrypt("shared-secret-value")
        self.assertNotEqual(token, "shared-secret-value")
        self.assertEqual(client.decrypt(token), "shared-secret-value")
        tampered = ("A" if token[0] != "A" else "B") + token[1:]
        self.assertIsNone(client.decrypt(tampered))

    def test_validate_center_url_enforces_https_in_prod(self) -> None:
        ok, _ = SupervisorCryptoClient.validate_center_url("http://center.local", env="prod")
        self.assertFalse(ok)

        ok_dev, cleaned = SupervisorCryptoClient.validate_center_url("http://center.local/", env="dev")
        self.assertTrue(ok_dev)
        self.assertEqual(cleaned, "http://center.local")

        ok_prod, cleaned_prod = SupervisorCryptoClient.validate_center_url("https://center.melodi.io/", env="prod")
        self.assertTrue(ok_prod)
        self.assertEqual(cleaned_prod, "https://center.melodi.io")

    def test_build_signed_headers_and_verify_manifest_signature(self) -> None:
        headers = SupervisorCryptoClient.build_signed_headers(
            instance_id="inst-1",
            api_key="key-1",
            shared_secret="s3cr3t",
            method="POST",
            path="/api/supervisor/heartbeat",
            body_bytes=b'{"ok":true}',
        )
        self.assertEqual(headers["X-Supervisor-Instance-Id"], "inst-1")
        self.assertEqual(headers["X-Supervisor-Api-Key"], "key-1")
        self.assertEqual(len(headers["X-Supervisor-Signature"]), 64)

        manifest = {"version": "1.2.0", "modules": ["melodi_contacts"]}
        canonical = json.dumps(manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        sig = hmac.new(b"s3cr3t", canonical.encode("utf-8"), hashlib.sha256).hexdigest()
        self.assertTrue(SupervisorCryptoClient.verify_manifest_signature("s3cr3t", manifest, sig))
        self.assertFalse(SupervisorCryptoClient.verify_manifest_signature("wrong", manifest, sig))

    def test_verify_downloaded_zip_blocks_zip_slip_and_bad_hash(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            good_zip = Path(tmpdir) / "good.zip"
            with zipfile.ZipFile(good_zip, "w") as zf:
                zf.writestr("mod/infos.json", '{"name":"mod"}')
            good_hash = hashlib.sha256(good_zip.read_bytes()).hexdigest()

            ok, _ = SupervisorCryptoClient.verify_downloaded_zip(str(good_zip), expected_sha256=good_hash)
            self.assertTrue(ok)

            ok_bad_hash, _ = SupervisorCryptoClient.verify_downloaded_zip(str(good_zip), expected_sha256="0" * 64)
            self.assertFalse(ok_bad_hash)

            evil_zip = Path(tmpdir) / "evil.zip"
            with zipfile.ZipFile(evil_zip, "w") as zf:
                zf.writestr("../escape.txt", "pwned")
            ok_evil, msg = SupervisorCryptoClient.verify_downloaded_zip(str(evil_zip))
            self.assertFalse(ok_evil)
            self.assertIn("Zip-Slip", msg)

    def test_module_declares_expected_rbac_permissions(self) -> None:
        mod = MelodiSupervisorInstanceModule()
        perm_names = {p.code for p in mod.permissions}
        self.assertEqual(perm_names, {"agent:read", "agent:manage"})

    def test_master_process_elector_exclusivity_and_failover(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            lock_file = os.path.join(tmpdir, "master.lock")
            elector1 = MasterProcessElector(lock_path=lock_file)
            elector2 = MasterProcessElector(lock_path=lock_file)
            try:
                self.assertTrue(elector1.try_acquire())
                self.assertTrue(elector1.is_master)
                # Le second worker ne peut pas devenir maître tant que le 1er tient le verrou
                self.assertFalse(elector2.try_acquire())
                self.assertFalse(elector2.is_master)

                info = elector2.read_current_master_info()
                self.assertEqual(info.get("master_pid"), os.getpid())

                # Failover : une fois libéré, le second worker prend le relais
                elector1.release()
                self.assertFalse(elector1.is_master)
                self.assertTrue(elector2.try_acquire())
                self.assertTrue(elector2.is_master)
            finally:
                elector1.release()
                elector2.release()

    def test_telemetry_collector_and_node_fingerprint(self) -> None:
        tel = SupervisorTelemetryCollector.collect()
        self.assertEqual(tel["master_pid"], os.getpid())
        self.assertGreaterEqual(tel["process_count"], 1)
        self.assertIn("memory_used_mb", tel)
        self.assertIn("local_ip", tel)
        self.assertIn("hostname", tel)

        fp1 = SupervisorTelemetryCollector.compute_node_fingerprint("/tmp/melodi-a")
        fp2 = SupervisorTelemetryCollector.compute_node_fingerprint("/tmp/melodi-a")
        fp3 = SupervisorTelemetryCollector.compute_node_fingerprint("/tmp/melodi-b")
        self.assertEqual(fp1, fp2)
        self.assertNotEqual(fp1, fp3)

    def test_auto_enroll_if_configured_uses_env(self) -> None:
        async def _run() -> None:
            mock_mod = MagicMock()
            mock_mod.app = MagicMock()
            svc = SupervisorAgentService(mock_mod)
            svc.load_pairing_config = AsyncMock(return_value={"paired": False})
            svc.pair_with_center = AsyncMock(return_value=({"success": True}, 200))

            with patch.dict(
                os.environ,
                {
                    "MELODI_SUPERVISOR_CENTER_URL": "https://center.melodi.io",
                    "MELODI_SUPERVISOR_ENROLLMENT_TOKEN": "msup_fleet_123",
                    "MELODI_SUPERVISOR_INSTANCE_NAME": "auto-node-1",
                },
                clear=False,
            ):
                res = await svc.auto_enroll_if_configured()
                self.assertIsNotNone(res)
                self.assertTrue(res["success"])
                svc.pair_with_center.assert_awaited_once_with(
                    center_url="https://center.melodi.io",
                    enrollment_token="msup_fleet_123",
                    instance_name="auto-node-1",
                    allow_insecure_http=False,
                )

        asyncio.run(_run())

    def test_apply_group_config_preflight_blocks_bad_db_and_applies_valid(self) -> None:
        class _DummyBase(SupervisorHooksMixin):
            def __init__(self) -> None:
                self.app = MagicMock()
                self.app.supervision_owner = "melodi_supervisor_instance"

        async def _run() -> None:
            dummy = _DummyBase()
            saved: dict[str, str] = {}

            def _fake_get_config(key: str, default=None):
                return saved.get(key, default)

            def _fake_save_config(key: str, val: str):
                saved[key] = val

            with patch("core.utils.get_config", side_effect=_fake_get_config), patch(
                "core.utils.save_config", side_effect=_fake_save_config
            ):
                # 1. Pre-flight échoué -> aucune écriture
                with patch.object(
                    SupervisorHooksMixin, "_test_pg_connection", new=AsyncMock(return_value=(False, "connection refused"))
                ):
                    res_fail = await dummy.action_supervisor_apply_group_config(
                        {
                            "_caller_module": "melodi_supervisor_instance",
                            "database": {
                                "db_host": "bad-host",
                                "db_port": "6432",
                                "db_name": "melodi",
                                "db_user": "postgres",
                                "pgbouncer_enabled": True,
                            },
                        }
                    )
                    self.assertFalse(res_fail["success"])
                    self.assertEqual(saved, {})

                # 2. Pre-flight réussi -> écriture db_conf + db_pgbouncer + db_read_url + needs_restart=True
                with patch.object(
                    SupervisorHooksMixin, "_test_pg_connection", new=AsyncMock(return_value=(True, "ok"))
                ):
                    res_ok = await dummy.action_supervisor_apply_group_config(
                        {
                            "_caller_module": "melodi_supervisor_instance",
                            "database": {
                                "db_host": "pgbouncer.internal",
                                "db_port": "6432",
                                "db_name": "melodi_prod",
                                "db_user": "melodi",
                                "pgbouncer_enabled": True,
                                "read_replica_url": "postgresql://r:p@replica:5432/melodi_prod",
                            },
                        }
                    )
                    self.assertTrue(res_ok["success"])
                    self.assertTrue(res_ok["needs_restart"])
                    self.assertIn("database", res_ok["changed_sections"])
                    self.assertEqual(saved["db_pgbouncer"], "true")
                    self.assertEqual(saved["db_read_url"], "postgresql://r:p@replica:5432/melodi_prod")
                    self.assertEqual(json.loads(saved["db_conf"])["db_host"], "pgbouncer.internal")

        asyncio.run(_run())


if __name__ == "__main__":
    unittest.main()
