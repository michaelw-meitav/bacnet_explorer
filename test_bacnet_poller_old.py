import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import MagicMock, patch

from bacnet_tools.device import VirtualDevice
from bacnet_tools.mstp.live import (
    DeviceController, LiveSession, virtual_bus_source,
)
from bacnet_tools.mstp.mstp_node import MstpMasterNode, MstpNodeConfig

import bacnet_poller


class ScannerTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.path = Path(self.directory.name)
        self.config = {
            "port": "COM12",
            "baudrate": 38400,
            "mac_address": 1,
            "max_master": 127,
            "max_info_frames": 1,
            "scan_timeout_seconds": 15,
        }

    def load(self):
        path = self.path / "config.json"
        path.write_text(json.dumps(self.config), encoding="utf-8")
        return bacnet_poller.load_config(path)

    def test_config_and_legacy_executable(self):
        self.config["bacwi_executable"] = "unused.exe"
        self.assertEqual(self.load()["port"], "COM12")
        self.config["mac_address"] = 128
        with self.assertRaisesRegex(ValueError, "mac_address"):
            self.load()
        self.config["mac_address"] = 1
        self.config["baudrate"] = True
        with self.assertRaisesRegex(ValueError, "baudrate"):
            self.load()

    def test_discovers_devices_on_virtual_mstp_bus(self):
        serial_port = MagicMock()
        self.config["scan_timeout_seconds"] = 4
        with patch("bacnet_tools.mstp.live.open_serial", return_value=serial_port) as open_port:
            with patch("bacnet_tools.mstp.live.serial_device_source",
                       side_effect=lambda port, controller: virtual_bus_source(controller)):
                devices = bacnet_poller.scan(self.load())
        self.assertEqual({device["instance"] for device in devices}, {1010, 1020})
        open_port.assert_called_once_with("COM12", 38400)
        serial_port.close.assert_called_once()

    def test_unsent_who_is_is_an_error(self):
        node = MstpMasterNode(MstpNodeConfig(ts=1), VirtualDevice())
        controller = DeviceController(node)
        session = LiveSession("no-token", device=controller)
        with self.assertRaisesRegex(RuntimeError, "Who-Is was not sent"):
            bacnet_poller.collect_devices(controller, session, 0.01)

    def test_communication_failure_is_reported(self):
        node = MstpMasterNode(MstpNodeConfig(ts=1), VirtualDevice())
        session = LiveSession("error", device=DeviceController(node))
        session.error = "serial cable disconnected"
        with self.assertRaisesRegex(RuntimeError, "serial cable disconnected"):
            bacnet_poller.collect_devices(session.device, session, 1)


if __name__ == "__main__":
    unittest.main()
