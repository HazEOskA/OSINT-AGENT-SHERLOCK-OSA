"""Contract promotion + search auth regressions (approved by Osa 2026-12-22).

Fixture targets are Osa's own domains only. No personal-data trails are
executed here; PERSONAL_DATA/INTRUSIVE adapters stay behind the gate.
"""
from __future__ import annotations

import json
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from tempfile import TemporaryDirectory

from sherlock_osa.api import create_server
from sherlock_osa.source_registry import SOURCE_DESCRIPTORS, registry_health
from tests.support import build_test_service

PROMOTED = {
    "dns.google.domain",
    "crtsh.domain",
    "wayback.url",
    "wayback.domain",
    "commoncrawl.url",
    "commoncrawl.domain",
}
FIXTURE_TARGETS = ("osatechgpt.dev", "sherlock-osa.vercel.app")


class PromotionTests(unittest.TestCase):
    def test_public_source_batch_is_contract_executable(self) -> None:
        by_name = {d.name: d for d in SOURCE_DESCRIPTORS}
        for name in PROMOTED:
            descriptor = by_name[name]
            self.assertEqual(descriptor.contract_status, "EXECUTABLE", name)
            self.assertEqual(descriptor.risk_class, "PUBLIC_SOURCE", name)
            self.assertEqual(descriptor.approved_by, "Osa 2026-12-22", name)
            self.assertTrue(descriptor.fixture_test_ref, name)
            self.assertTrue(descriptor.wrapper_ref, name)
            self.assertTrue(descriptor.version_pin, name)
            self.assertGreater(descriptor.timeout_seconds, 0, name)
            self.assertTrue(descriptor.contract_executable, name)
            self.assertFalse(descriptor.identity_capable, name)

    def test_rdap_not_promoted_until_entities_redacted(self) -> None:
        by_name = {d.name: d for d in SOURCE_DESCRIPTORS}
        rdap = by_name["rdap.domain"]
        self.assertFalse(rdap.contract_executable)
        self.assertEqual(rdap.risk_class, "PERSONAL_DATA")

    def test_personal_and_intrusive_stay_gated(self) -> None:
        for descriptor in SOURCE_DESCRIPTORS:
            if descriptor.name in PROMOTED:
                continue
            self.assertFalse(descriptor.contract_executable, descriptor.name)

    def test_registry_covers_emailosint_and_phone_metadata_gated(self) -> None:
        by_name = {d.name: d for d in SOURCE_DESCRIPTORS}
        self.assertIn("emailosint.email", by_name)
        self.assertIn("phone.metadata", by_name)
        self.assertFalse(by_name["emailosint.email"].contract_executable)
        self.assertFalse(by_name["phone.metadata"].contract_executable)
        health = registry_health()
        self.assertEqual(health["source_count"], len(SOURCE_DESCRIPTORS))
        promoted = [s for s in health["sources"] if s["contract_executable"]]
        self.assertEqual({s["name"] for s in promoted}, PROMOTED)


class SearchAuthTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = TemporaryDirectory()
        self.service, _ = build_test_service(Path(self.temp.name))
        self.server = create_server(self.service, "127.0.0.1", 0)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        host, port = self.server.server_address
        self.base = f"http://{host}:{port}"

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
        self.temp.cleanup()

    def post(self, path: str, payload: object, *, auth: bool):
        headers = {"Content-Type": "application/json"}
        if auth:
            headers["Authorization"] = f"Bearer {self.service.settings.api_key}"
        request = urllib.request.Request(
            self.base + path,
            data=json.dumps(payload).encode("utf-8"),
            method="POST",
            headers=headers,
        )
        try:
            with urllib.request.urlopen(request, timeout=3) as response:
                return response.status, json.loads(response.read())
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read())

    def test_search_requires_operator_bearer(self) -> None:
        for path in ("/api/v1/search", "/api/v1/search/stream"):
            status, body = self.post(
                path,
                {"kind": "DOMAIN", "mode": "QUICK", "query": FIXTURE_TARGETS[0]},
                auth=False,
            )
            self.assertEqual(status, 401, path)
            self.assertEqual(body["error"]["code"], "UNAUTHORIZED", path)

    def test_search_with_bearer_passes_auth_gate(self) -> None:
        # MissionService in tests has no full_search wired: 503 proves the
        # request passed auth and reached the handler (not 401).
        status, body = self.post(
            "/api/v1/search",
            {"kind": "DOMAIN", "mode": "QUICK", "query": FIXTURE_TARGETS[0]},
            auth=True,
        )
        self.assertNotEqual(status, 401)
        self.assertEqual(status, 503)
        self.assertEqual(body["error"]["code"], "SEARCH_UNAVAILABLE")

    def test_email_lookup_requires_auth(self) -> None:
        status, body = self.post(
            "/api/v1/lookup/email", {"email": "fixture@example.invalid"}, auth=False
        )
        self.assertEqual(status, 401)
        self.assertEqual(body["error"]["code"], "UNAUTHORIZED")


if __name__ == "__main__":
    unittest.main()
