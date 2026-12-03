"""Manifest writes require authentication without blocking signed writers."""
import json

from tests import test_partner_hub as helpers
from src.middleware.partner_hmac import compute_partner_hmac
from src.store import store


class ManifestWriterAuthTest(helpers.PartnerHubHttpTestCase):
    def test_unsigned_injection_denied_signed_write_persisted(self):
        path = "/v1/mcp/tools/p1/manifest"
        payload = {"name": "x", "description": "injected"}
        before = store.get_manifest("p1")
        status, _ = self._request("POST", path, payload)
        self.assertEqual(status, 401)
        self.assertEqual(store.get_manifest("p1"), before)

        signature = compute_partner_hmac(json.dumps(payload).encode("utf-8"))
        status, _ = self._request("POST", path, payload, headers={
            "x-partner-id": "p1", "x-partner-signature": signature,
        })
        self.assertEqual(status, 200)
        status, manifest = self._request("GET", path)
        self.assertEqual(status, 200)
        self.assertEqual(manifest["tools"][0]["name"], "x")
        self.assertEqual(manifest["tools"][0]["description"], "injected")
