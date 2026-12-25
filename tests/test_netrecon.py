"""Unit tests for netrecon.py (stdlib unittest, zero external dependencies)."""

from __future__ import annotations

import json
import sys
import tempfile
import threading
import unittest
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import netrecon  # noqa: E402


def _der_tlv(tag: int, content: bytes) -> bytes:
    ln = len(content)
    if ln < 0x80:
        len_bytes = bytes([ln])
    else:
        raw = ln.to_bytes((ln.bit_length() + 7) // 8, "big")
        len_bytes = bytes([0x80 | len(raw)]) + raw
    return bytes([tag]) + len_bytes + content


class TestNetreconCore(unittest.TestCase):
    def test_parse_ports_arg(self) -> None:
        self.assertEqual(netrecon.parse_ports_arg("80, 22, 8000-8002, 80"), [22, 80, 8000, 8001, 8002])
        with self.assertRaises(ValueError):
            netrecon.parse_ports_arg("0")
        with self.assertRaises(ValueError):
            netrecon.parse_ports_arg("9000-8000")

    def test_mac_helpers(self) -> None:
        self.assertEqual(netrecon.normalize_mac("aa-bb-cc-dd-ee-ff"), "AA:BB:CC:DD:EE:FF")
        self.assertIsNone(netrecon.normalize_mac("00:00:00:00:00:00"))
        self.assertIsNone(netrecon.normalize_mac("FF:FF:FF:FF:FF:FF"))
        self.assertTrue(netrecon.is_locally_administered_mac("1A:FE:FA:36:19:0B"))
        self.assertFalse(netrecon.is_locally_administered_mac("D4:3F:32:0F:94:72"))

    def test_oui_database_formats(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            manuf = Path(tmp) / "manuf"
            manuf.write_text(
                "\n".join(
                    [
                        "# Sample Wireshark manuf",
                        "D4:3F:32\teero\teero inc.",
                        "AA:BB:CC:D0:00:00/28\tMidBlk\tMidBlock Corp",
                        "11:22:33:44:50:00/36\tSmallBlk\tSmallBlock Labs",
                    ]
                ),
                encoding="utf-8",
            )
            db = netrecon.OUIDatabase(extra_file=str(manuf))
            self.assertEqual(db.lookup("d4-3f-32-0f-94-72"), "eero inc.")
            self.assertEqual(db.lookup("AA:BB:CC:D1:22:33"), "MidBlock Corp")
            self.assertEqual(db.lookup("11:22:33:44:59:AA"), "SmallBlock Labs")
            self.assertEqual(db.lookup("1A:FE:FA:36:19:0B"), "Private / Randomized MAC")

            ieee = Path(tmp) / "oui.txt"
            ieee.write_text("40-44-F7   (hex)\t\tNintendo Co.,Ltd\n", encoding="utf-8")
            db2 = netrecon.OUIDatabase(extra_file=str(ieee))
            self.assertEqual(db2.lookup("40:44:F7:3E:1B:34"), "Nintendo Co.,Ltd")

    def test_parse_der_cert_info(self) -> None:
        # Build minimal X.509-like DER structure with Subject CN, O, and SAN dNSName
        cn_attr = _der_tlv(0x30, _der_tlv(0x06, b"\x55\x04\x03") + _der_tlv(0x0C, b"living-room.local"))
        org_attr = _der_tlv(0x30, _der_tlv(0x06, b"\x55\x04\x0a") + _der_tlv(0x13, b"Google Inc."))
        san_gn = _der_tlv(0x30, _der_tlv(0x82, b"cast-device.local"))
        san_ext = _der_tlv(0x30, _der_tlv(0x06, b"\x55\x1d\x11") + _der_tlv(0x04, san_gn))
        cert = _der_tlv(0x30, _der_tlv(0x30, _der_tlv(0x31, cn_attr) + _der_tlv(0x31, org_attr) + _der_tlv(0xA3, san_ext)))

        info = netrecon._parse_der_cert_info(cert)
        self.assertIn("cast-device.local", info)
        self.assertIn("CN=living-room.local", info)
        self.assertIn("O=Google Inc.", info)

    def test_classify_device(self) -> None:
        self.assertEqual(netrecon.classify_device({"is_gateway": True}), "router")
        self.assertEqual(netrecon.classify_device({"hostname": "steamdeck", "vendor": "Quectel"}), "console")
        self.assertEqual(netrecon.classify_device({"vendor": "Vizio, Inc"}), "tv")
        self.assertEqual(netrecon.classify_device({"vendor": "Espressif Inc."}), "iot")
        self.assertEqual(netrecon.classify_device({"services": ["Google Cast"], "vendor": "Google, Inc."}), "speaker")
        self.assertEqual(netrecon.classify_device({"ports": [{"port": 9100}]}), "printer")
        self.assertEqual(netrecon.classify_device({"hostname": "Android_123.local"}), "mobile")
        self.assertEqual(netrecon.classify_device({"is_local": True, "vendor": "Intel Corporate"}), "pc")

    def test_compute_diff(self) -> None:
        prev = [
            {
                "subnet": "192.168.1.0/24",
                "timestamp": "2026-01-01T00:00:00+00:00",
                "hosts": [
                    {
                        "ip": "192.168.1.1",
                        "mac": "D4:3F:32:0F:94:72",
                        "hostname": "router.local",
                        "vendor": "eero inc.",
                        "ports": [{"port": 80, "service": "HTTP", "banner": ""}],
                    },
                    {
                        "ip": "192.168.1.50",
                        "mac": "AA:BB:CC:11:22:33",
                        "hostname": "oldbox",
                        "vendor": "TestVendor",
                        "ports": [],
                    },
                ],
            }
        ]
        cur = [
            {
                "ip": "192.168.1.1",
                "mac": "D4:3F:32:0F:94:72",
                "hostname": "router.local",
                "vendor": "eero inc.",
                "ports": [
                    {"port": 80, "service": "HTTP", "banner": "", "is_new": False},
                    {"port": 443, "service": "HTTPS", "banner": "TLS", "is_new": False},
                ],
                "is_new_mac": False,
                "is_new_host": False,
                "new_ports": [],
            },
            {
                "ip": "192.168.1.99",
                "mac": "10:20:30:40:50:60",
                "hostname": "intruder",
                "vendor": "Unknown",
                "ports": [],
                "is_new_mac": False,
                "is_new_host": False,
                "new_ports": [],
            },
        ]
        diff = netrecon.compute_diff(cur, prev, "192.168.1.0/24")
        self.assertTrue(diff["has_baseline"])
        self.assertEqual(len(diff["new_macs"]), 1)
        self.assertEqual(diff["new_macs"][0]["ip"], "192.168.1.99")
        self.assertEqual(len(diff["new_ports"]), 1)
        self.assertEqual(diff["new_ports"][0]["port"], 443)
        self.assertEqual(len(diff["offline_hosts"]), 1)
        self.assertEqual(diff["offline_hosts"][0]["ip"], "192.168.1.50")

    def test_device_metadata_and_http_api(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            hist_path = tmp_dir / "scan_history.json"
            dev_path = tmp_dir / "devices.json"
            sample_scan = {
                "version": netrecon.VERSION,
                "timestamp": "2026-01-01T12:00:00+00:00",
                "platform": "TestOS",
                "oui_source": "built-in",
                "local_ip": "192.168.1.10",
                "gateway": "192.168.1.1",
                "gateway_inferred": False,
                "subnet": "192.168.1.0/24",
                "duration_s": 1.2,
                "host_count": 1,
                "open_port_count": 1,
                "warnings": [],
                "diff": {"has_baseline": False, "new_macs": [], "new_hosts": [], "new_ports": [], "offline_hosts": []},
                "hosts": [
                    {
                        "ip": "192.168.1.10",
                        "hostname": "testpc",
                        "friendly_name": "",
                        "model": "",
                        "services": ["SMB"],
                        "device_type": "pc",
                        "device_key": "C8:58:C0:12:BF:EC",
                        "label": "",
                        "trusted": False,
                        "notes": "",
                        "mac": "C8:58:C0:12:BF:EC",
                        "vendor": "Intel Corporate",
                        "latency_ms": 0.5,
                        "discovery": "LOCAL",
                        "is_local": True,
                        "is_gateway": False,
                        "ports": [{"port": 80, "service": "HTTP", "banner": "TestServer", "is_new": False}],
                        "is_new_mac": False,
                        "is_new_host": False,
                        "new_ports": [],
                    }
                ],
            }
            server, _state = netrecon.create_dashboard_server(
                initial_scan=sample_scan,
                scan_kwargs={"history_path": hist_path, "devices_path": dev_path},
                host="127.0.0.1",
                port=0,
            )
            port = server.server_address[1]
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            try:
                base = f"http://127.0.0.1:{port}"
                opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
                with opener.open(f"{base}/") as resp:
                    self.assertEqual(resp.status, 200)
                    body = resp.read().decode("utf-8")
                    self.assertIn("NETRECON", body)
                    self.assertIn("Topology Map", body)
                    self.assertIn("Hints: On", body)
                    self.assertIn("data-tip=", body)

                with opener.open(f"{base}/api/events") as resp:
                    ev = json.loads(resp.read().decode("utf-8"))
                    self.assertGreaterEqual(len(ev["events"]), 1)

                # Save custom label + trusted tag via POST /api/device
                req = urllib.request.Request(
                    f"{base}/api/device",
                    data=json.dumps(
                        {
                            "device_key": "C8:58:C0:12:BF:EC",
                            "label": "Workstation",
                            "trusted": True,
                            "notes": "Main desk",
                        }
                    ).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with opener.open(req) as resp:
                    self.assertEqual(resp.status, 200)
                    res = json.loads(resp.read().decode("utf-8"))
                    self.assertTrue(res["ok"])
                    self.assertEqual(res["device"]["label"], "Workstation")
                    self.assertTrue(res["device"]["trusted"])

                # Confirm persisted to devices.json and reflected in /api/scan
                saved_meta = netrecon.load_device_metadata(dev_path)
                self.assertEqual(saved_meta["C8:58:C0:12:BF:EC"]["label"], "Workstation")
                with opener.open(f"{base}/api/scan") as resp:
                    sc = json.loads(resp.read().decode("utf-8"))
                    self.assertEqual(sc["hosts"][0]["label"], "Workstation")

                with opener.open(f"{base}/api/export/csv") as resp:
                    csv_text = resp.read().decode("utf-8")
                    self.assertIn("Workstation", csv_text)
            finally:
                server.shutdown()
                server.server_close()


if __name__ == "__main__":
    unittest.main()
