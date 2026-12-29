import contextlib
import io
import unittest
from unittest.mock import MagicMock, patch

from bacnet_tools.device import VirtualDevice
from bacnet_tools.mstp.live import DeviceController, LiveSession, virtual_bus_source
from bacnet_tools.mstp.mstp_node import MstpMasterNode, MstpNodeConfig

import bacnet_configurator


class ConfiguratorTests(unittest.TestCase):
    def setUp(self):
        self.controller = DeviceController(MstpMasterNode(MstpNodeConfig(ts=10), VirtualDevice()))
        self.peer = MstpMasterNode(MstpNodeConfig(ts=1), VirtualDevice(instance=315001))
        self.session = LiveSession("virtual", device=self.controller)
        self.session.start(virtual_bus_source(self.controller, [self.peer]))
        self.addCleanup(self.session.stop)
        self.target = {"mac_address": 1, "instance": 315001}

    def configure(self, obj_type, instance, value, value_type, confirm, release=False):
        with contextlib.redirect_stdout(io.StringIO()) as output:
            result = bacnet_configurator.configure(
                self.controller, self.session, self.target, obj_type, instance, value,
                value_type, 16, 4, confirm, release,
            )
        return result, output.getvalue()

    def test_write_and_release_read_back_effective_value(self):
        written, output = self.configure(2, 1, 23.5, "real", lambda: True)
        self.assertTrue(written)
        self.assertIn("Current Present_Value: 23.5", output)
        self.assertEqual(self.peer.device.points[(2, 1)].priority_array[15], 23.5)

        released, output = self.configure(2, 1, 0, "real", lambda: True, release=True)
        self.assertTrue(released)
        self.assertIsNone(self.peer.device.points[(2, 1)].priority_array[15])
        self.assertIn("Write acknowledged", output)

    def test_declined_confirmation_does_not_change_device(self):
        result, output = self.configure(2, 1, 23.5, "real", lambda: False)
        self.assertFalse(result)
        self.assertIn("no write sent", output)
        self.assertIsNone(self.peer.device.points[(2, 1)].priority_array[15])

    def test_reports_read_only_object_error(self):
        with contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaisesRegex(RuntimeError, "not acknowledged"):
                bacnet_configurator.configure(
                    self.controller, self.session, self.target, 0, 1, 23.5,
                    "real", 16, 4, lambda: True,
                )

    def test_warns_when_higher_priority_controls_the_value(self):
        self.peer.device.points[(2, 1)].priority_array[7] = 18.0
        self.peer.device.points[(2, 1)].value = 18.0
        result, output = self.configure(2, 1, 23.5, "real", lambda: True)
        self.assertTrue(result)
        self.assertIn("effective value differs", output)
        self.assertEqual(self.peer.device.points[(2, 1)].priority_array[15], 23.5)

    def test_wrong_device_identity_prevents_write(self):
        self.target["instance"] = 999
        with self.assertRaisesRegex(RuntimeError, "ReadProperty|unexpected identity"):
            self.configure(2, 1, 23.5, "real", lambda: True)
        self.assertIsNone(self.peer.device.points[(2, 1)].priority_array[15])

    def test_command_line_writes_only_after_confirmation(self):
        argv = [
            "bacnet_configurator.py", "--device", "315001", "--object-type", "binary-value",
            "--object-instance", "1", "--value", "0",
        ]
        config = {"baudrate": 9600, "known_devices": [self.target], "scan_timeout_seconds": 4}
        with patch("sys.argv", argv), \
                patch("bacnet_configurator.load_config", return_value=config), \
                patch("bacnet_poller.mstp_connection",
                      return_value=contextlib.nullcontext((self.controller, self.session))), \
                patch("builtins.input", return_value="WRITE"), \
                contextlib.redirect_stdout(io.StringIO()):
            result = bacnet_configurator.main()
        self.assertEqual(result, 0)
        self.assertEqual(self.peer.device.points[(5, 1)].priority_array[15], 0)


class ValidationTests(unittest.TestCase):
    def test_invalid_values_are_rejected(self):
        for value, value_type in [
            ("nan", "real"), ("1e100", "real"), ("1e-50", "real"),
            ("1e-400", "real"), ("2", "enum"),
            ("1.5", "enum"), ("0", "unsigned"),
        ]:
            with self.subTest(value=value, value_type=value_type):
                with self.assertRaises(ValueError):
                    bacnet_configurator.parse_value(value, value_type)

    def test_timed_out_write_reports_unknown_outcome(self):
        controller = MagicMock()
        controller.wait_response.side_effect = [
            {"ok": True, "pdu": "ComplexAck", "object": "device,315001",
             "property": 75, "value": (8, 315001)},
            {"ok": True, "pdu": "ComplexAck", "object": "analog-value,1",
             "property": 77, "value": "Setpoint"},
            {"ok": True, "pdu": "ComplexAck", "object": "analog-value,1",
             "property": 85, "value": 20.0},
            TimeoutError(),
        ]
        session = MagicMock(error=None, finished=False)
        with contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaisesRegex(RuntimeError, "may have been applied"):
                bacnet_configurator.configure(
                    controller, session, {"mac_address": 1, "instance": 315001},
                    2, 1, 23.5, "real", 16, 1, lambda: True,
                )

    def test_write_timeout_after_speed_fallback_is_not_retried(self):
        config = {"baudrate": 38400, "fallback_baudrates": [9600, 19200],
                  "known_devices": [{"mac_address": 1, "instance": 315001}],
                  "scan_timeout_seconds": 1}
        controllers = {baud: MagicMock() for baud in (38400, 9600, 19200)}
        for baud in (38400, 9600):
            controllers[baud].wait_response.side_effect = TimeoutError("no response")
            controllers[baud].status.return_value = {"state": "IDLE", "queue_len": 0}
        controllers[19200].wait_response.side_effect = [
            {"ok": True, "pdu": "ComplexAck", "service": "ReadProperty",
             "object": "device,315001", "property": 75, "value": (8, 315001)},
            {"ok": True, "pdu": "ComplexAck", "object": "binary-value,1",
             "property": 77, "value": "Switch"},
            {"ok": True, "pdu": "ComplexAck", "object": "binary-value,1",
             "property": 85, "value": 0},
            TimeoutError("no write response"),
        ]
        session = MagicMock(error=None, finished=False)
        session.snapshot.return_value = {
            "device": {"responses": []}, "nodes": [], "frames": 0, "crc_errors": 0,
            "aborted_frames": 0, "noise_bytes": 0, "types": {},
        }
        opened = []

        @contextlib.contextmanager
        def connection(config):
            baudrate = config["baudrate"]
            opened.append(baudrate)
            yield controllers[baudrate], session

        argv = ["bacnet_configurator.py", "--device", "315001", "--object-type", "binary-value",
                "--object-instance", "1", "--value", "1"]
        with patch("sys.argv", argv), \
                patch("bacnet_configurator.load_config", return_value=config), \
                patch("bacnet_poller.mstp_connection", side_effect=connection), \
                patch("builtins.input", return_value="WRITE"), \
                contextlib.redirect_stdout(io.StringIO()), \
                contextlib.redirect_stderr(io.StringIO()) as errors:
            result = bacnet_configurator.main()
        self.assertEqual(result, 1)
        self.assertEqual(opened, [38400, 9600, 19200])
        controllers[38400].send_write_property.assert_not_called()
        controllers[9600].send_write_property.assert_not_called()
        self.assertEqual(controllers[19200].send_write_property.call_count, 1)
        self.assertIn("may have been applied", errors.getvalue())


if __name__ == "__main__":
    unittest.main()
