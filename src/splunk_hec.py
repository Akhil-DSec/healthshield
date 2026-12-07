"""HealthShield — Splunk HTTP Event Collector (HEC) client.

Standard library only (urllib). Mode is SIMULATED by default.
Mode becomes REAL only after a successful test_connection() in the
current process. No Splunk is installed in this environment; see
docs/SPLUNK_SETUP.md for what remains to be tested on a real trial.
"""
from __future__ import annotations

import json
import os
import ssl
import urllib.error
import urllib.request

DEFAULT_URL = "https://localhost:8088"
INDEX = "health_sec"


class SplunkHECClient:
    def __init__(self, url=None, token=None, verify_ssl=False):
        self.url = (url or os.environ.get("SPLUNK_HEC_URL") or DEFAULT_URL).rstrip("/")
        self.token = token or os.environ.get("SPLUNK_HEC_TOKEN") or ""
        self.verify_ssl = verify_ssl or \
            os.environ.get("SPLUNK_VERIFY_SSL", "false").lower() == "true"
        self.mode = "SIMULATED"
        self.last_error = ""

    def _post(self, payload: dict):
        if not self.token:
            raise ValueError("No HEC token configured (SPLUNK_HEC_TOKEN)")
        ctx = ssl.create_default_context() if self.verify_ssl else \
            ssl._create_unverified_context()
        req = urllib.request.Request(
            f"{self.url}/services/collector/event",
            data=json.dumps(payload).encode(),
            headers={"Authorization": f"Splunk {self.token}",
                     "Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=10, context=ctx) as resp:
            return json.loads(resp.read().decode())

    def test_connection(self) -> tuple[bool, str]:
        """Send a test event; returns (ok, message). Sets mode REAL on success."""
        try:
            result = self._post({
                "index": INDEX, "sourcetype": "health:ehr",
                "event": {"event_type": "hec_test", "app": "healthshield",
                          "message": "HealthShield HEC connectivity test"},
            })
            if result.get("text") == "Success":
                self.mode = "REAL"
                return True, "HEC test event accepted — mode REAL"
            return False, f"Unexpected HEC response: {result}"
        except Exception as exc:  # noqa: BLE001 - surface the real error
            self.last_error = str(exc)
            return False, f"Connection failed: {exc}"

    def send_event(self, event: dict, sourcetype: str = "health:ehr") -> bool:
        """Send one event. In SIMULATED mode this is a no-op returning False."""
        if self.mode != "REAL":
            return False
        try:
            self._post({"index": INDEX, "sourcetype": sourcetype, "event": event})
            return True
        except Exception as exc:  # noqa: BLE001
            self.last_error = str(exc)
            return False

    def send_alert(self, alert) -> bool:
        return self.send_event({
            "event_type": "alert", "rule_id": alert.rule_id,
            "rule_name": alert.rule_name, "severity": alert.severity,
            "user_id": alert.user_id, "user_name": alert.user_name,
            "description": alert.description, "timestamp": alert.timestamp,
        }, sourcetype="health:incident")

    def get_status(self) -> dict:
        return {"mode": self.mode, "url": self.url,
                "token_configured": bool(self.token),
                "index": INDEX, "last_error": self.last_error}
