"""Tests unitaires pour ``melodi_supervisor_instance`` (crypto, sécurité ZIP, RBAC).

Responsabilité unique :
    Vérifier le chiffrement Fernet, la validation d'URL HTTPS en production,
    la signature HMAC des en-têtes/manifestes, la protection anti-Zip-Slip
    et les permissions RBAC déclarées par le module.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import tempfile
import unittest
import zipfile
from pathlib import Path

from modules.melodi_supervisor_instance.module import MelodiSupervisorInstanceModule
from modules.melodi_supervisor_instance.services.crypto_client import SupervisorCryptoClient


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
        perm_names = {p.name for p in mod._get_permissions()}
        self.assertEqual(perm_names, {"agent:read", "agent:manage"})


if __name__ == "__main__":
    unittest.main()
