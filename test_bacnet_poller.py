import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import MagicMock, patch

from bacnet_tools import bacnet
from bacnet_tools.device import (
    BacnetPoint, VirtualDevice, _encode_reject, encode_app_bitstring, encode_app_enum, encode_app_unsigned,
    encode_ctx_close, encode_ctx_object_id, encode_ctx_open, encode_ctx_unsigned,
)
from bacnet_tools.mstp.frames import (
    DATA_NOT_EXPECTING_REPLY, POLL_FOR_MASTER, TOKEN, build_frame, decode_frame,
)
from bacnet_tools.mstp.live import DeviceController, LiveSession, virtual_bus_source
from bacnet_tools.mstp.mstp_node import MstpMasterNode, MstpNodeConfig

import bacnet_poller
from bacnet_device_properties import (
    _property_value, _rpm_properties, capability_flags, decode_multiple_results,
    read_device_properties,
)


def empty_snapshot():
    return {"device": {"responses": []}, "nodes": [], "frames": 0, "crc_errors": 0,
            "aborted_frames": 0, "noise_bytes": 0, "types": {}}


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


class SerialOpenRetryTests(unittest.TestCase):
    def test_retries_open_failures_with_requested_delays(self):
        wrapped = ValueError("cannot open COM3")
        wrapped.__cause__ = OSError("port busy")
        port = MagicMock()
        opener = MagicMock(side_effect=[wrapped, OSError("busy"), OSError("unavailable"), port])
        with patch("bacnet_poller.time.sleep") as sleep, \
                contextlib.redirect_stderr(io.StringIO()) as errors:
            result = bacnet_poller.open_serial_with_retry(opener, "COM3", 9600)
        self.assertIs(result, port)
        self.assertEqual(opener.call_count, 4)
        self.assertEqual([call.args[0] for call in sleep.call_args_list], [3, 5, 7])
        self.assertIn("cannot open COM3", errors.getvalue())
        for attempt in range(1, 5):
            self.assertIn(f"Opening COM3: attempt {attempt}/4", errors.getvalue())
        self.assertIn("Opened COM3 on attempt 4/4", errors.getvalue())

    def test_gives_up_after_four_attempts_and_reports_final_error(self):
        opener = MagicMock(side_effect=[
            OSError("first"), OSError("second"), OSError("third"), OSError("final"),
        ])
        with patch("bacnet_poller.time.sleep") as sleep, \
                contextlib.redirect_stderr(io.StringIO()) as errors, \
                self.assertRaisesRegex(OSError, "final"):
            bacnet_poller.open_serial_with_retry(opener, "COM3", 9600)
        self.assertEqual(opener.call_count, 4)
        self.assertEqual([call.args[0] for call in sleep.call_args_list], [3, 5, 7])
        self.assertIn("Opening COM3: attempt 4/4", errors.getvalue())
        self.assertNotIn("Opened COM3", errors.getvalue())

    def test_does_not_retry_unrelated_value_errors(self):
        opener = MagicMock(side_effect=ValueError("invalid serial settings"))
        with patch("bacnet_poller.time.sleep") as sleep, \
                contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaisesRegex(ValueError, "invalid serial settings"):
                bacnet_poller.open_serial_with_retry(opener, "COM3", 9600)
        opener.assert_called_once_with("COM3", 9600)
        sleep.assert_not_called()

    def test_connection_starts_only_after_port_opens_and_closes_it(self):
        config = {"mac_address": 10, "max_master": 127, "max_info_frames": 1,
                  "port": "COM3", "baudrate": 9600}
        port = MagicMock()
        session = MagicMock()
        session.thread = None
        session.error = None
        with patch("bacnet_tools.mstp.live.open_serial",
                   side_effect=[OSError("port busy"), port]) as opener, \
                patch("bacnet_tools.mstp.live.LiveSession", return_value=session), \
                patch("bacnet_tools.mstp.live.serial_device_source"), \
                patch("bacnet_poller.time.sleep") as sleep, \
                contextlib.redirect_stderr(io.StringIO()):
            with bacnet_poller.mstp_connection(config):
                session.start.assert_called_once()
            self.assertEqual(opener.call_count, 2)
            sleep.assert_called_once_with(3)
            session.stop.assert_called_once()
            port.close.assert_called_once()


class IdentificationDiagnosticsTests(unittest.TestCase):
    def test_reports_session_frame_counters_and_unrelated_target_response(self):
        controller = DeviceController(MstpMasterNode(MstpNodeConfig(ts=10), VirtualDevice()))
        session = LiveSession("virtual", baud=9600, device=controller)
        raw_frames = [
            build_frame(TOKEN, 10, 1),
            build_frame(POLL_FOR_MASTER, 1, 10),
            build_frame(DATA_NOT_EXPECTING_REPLY, 10, 1, b"\x01\x00\x20\x01\x0c",
                        corrupt_data=True),
        ]
        frames = []
        for index, raw in enumerate(raw_frames, 1):
            frame = decode_frame(raw, index)
            if frame is None:
                self.fail("test frame could not be decoded")
            frames.append(frame)
        session.ingest(frames)
        session.noise_bytes = 7
        session.aborted_frames = 2
        controller.node.responses.append(
            {"src": 1, "invoke_id": 8, "pdu": "Error", "error": "class=2 code=32"}
        )
        with contextlib.redirect_stderr(io.StringIO()) as output:
            bacnet_poller.print_identification_diagnostics(session, 1, 7, 9600)
        text = output.getvalue()
        self.assertIn("target MAC 1, invoke ID 7", text)
        self.assertIn("no matching decoded response was observed before the timeout", text)
        self.assertIn("Most recent decoded response from MAC 1 (may be unrelated)", text)
        self.assertIn("class=2 code=32", text)
        self.assertIn("total=3, CRC errors=1, aborted incoming frames=2, noise bytes=7", text)
        self.assertIn("Frames with source MAC 1 and a valid header: 2", text)
        self.assertIn("Token=1", text)
        self.assertIn("PollForMaster=1", text)

    def test_reports_response_seen_in_snapshot_after_timeout_check(self):
        controller = DeviceController(MstpMasterNode(MstpNodeConfig(ts=10), VirtualDevice()))
        session = LiveSession("virtual", device=controller)
        controller.node.responses.append({"src": 1, "invoke_id": 7, "pdu": "ComplexAck"})
        with contextlib.redirect_stderr(io.StringIO()) as output:
            bacnet_poller.print_identification_diagnostics(session, 1, 7, 38400)
        self.assertIn("Response with the same invoke ID in the diagnostic snapshot", output.getvalue())
        self.assertIn("'pdu': 'ComplexAck'", output.getvalue())
        self.assertIn("Frames with source MAC 1 and a valid header: 0", output.getvalue())


class BaudFallbackTests(unittest.TestCase):
    def setUp(self):
        self.config = {"baudrate": 38400, "fallback_baudrate": 9600,
                       "scan_timeout_seconds": 1}
        self.target = {"mac_address": 1, "instance": 315001}
        self.session = MagicMock(error=None, finished=False)
        self.session.snapshot.return_value = empty_snapshot()
        self.controllers = {rate: MagicMock() for rate in (38400, 9600, 19200)}
        for controller in self.controllers.values():
            controller.send_read_property.return_value = 7
            controller.status.return_value = {"state": "IDLE", "queue_len": 0}
            controller.wait_response.return_value = {
                "ok": True, "pdu": "ComplexAck", "service": "ReadProperty",
                "object": "device,315001", "property": 75, "value": (8, 315001),
            }
        self.events = []

    @contextlib.contextmanager
    def connection(self, config):
        baudrate = config["baudrate"]
        self.events.append(("open", baudrate))
        self.session.log.baud = baudrate
        try:
            yield self.controllers[baudrate], self.session
        finally:
            self.events.append(("close", baudrate))

    def test_identity_timeout_closes_first_session_before_trying_fallback(self):
        self.controllers[38400].wait_response.side_effect = TimeoutError("no response")
        with patch("bacnet_poller.mstp_connection", side_effect=self.connection), \
                contextlib.redirect_stderr(io.StringIO()) as errors, \
                contextlib.redirect_stdout(io.StringIO()) as output:
            with bacnet_poller.target_connection(self.config, self.target) as (controller, _):
                self.assertIs(controller, self.controllers[9600])
        self.assertEqual(self.events, [("open", 38400), ("close", 38400),
                                       ("open", 9600), ("close", 9600)])
        self.assertIn("trying 9600 baud", errors.getvalue())
        self.assertIn("target MAC 1, invoke ID 7", errors.getvalue())
        self.assertIn("Device response: no matching decoded response", errors.getvalue())
        self.assertIn("Frames logged (including local transmissions): total=0", errors.getvalue())
        self.assertIn("verified at 9600 baud", output.getvalue())

    def test_second_fallback_is_tried_after_both_timeouts(self):
        config = {"baudrate": 38400, "fallback_baudrates": [9600, 19200],
                  "scan_timeout_seconds": 1}
        for rate in (38400, 9600):
            self.controllers[rate].wait_response.side_effect = TimeoutError("no response")
        with patch("bacnet_poller.mstp_connection", side_effect=self.connection), \
                contextlib.redirect_stderr(io.StringIO()) as errors, \
                contextlib.redirect_stdout(io.StringIO()) as output:
            with bacnet_poller.target_connection(config, self.target) as (controller, _):
                self.assertIs(controller, self.controllers[19200])
        self.assertEqual(self.events, [("open", 38400), ("close", 38400),
                                       ("open", 9600), ("close", 9600),
                                       ("open", 19200), ("close", 19200)])
        self.assertIn("trying 9600 baud", errors.getvalue())
        self.assertIn("trying 19200 baud", errors.getvalue())
        self.assertIn("verified at 19200 baud", output.getvalue())

    def test_elapsed_time_uses_verified_fallback_speed(self):
        config = {**self.config, "known_devices": [self.target]}
        self.controllers[38400].wait_response.side_effect = TimeoutError("no response")
        with patch("bacnet_poller.mstp_connection", side_effect=self.connection), \
                patch("bacnet_poller.read_device_values", return_value=iter([])), \
                contextlib.redirect_stderr(io.StringIO()), \
                contextlib.redirect_stdout(io.StringIO()) as output:
            bacnet_poller.scan(config, 315001)
        self.assertIn("seconds (link speed: 9600 baud)", output.getvalue())

    def test_success_or_later_read_timeout_does_not_switch_speeds(self):
        with patch("bacnet_poller.mstp_connection", side_effect=self.connection), \
                contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaisesRegex(bacnet_poller.ReadPropertyTimeout, "later read"):
                with bacnet_poller.target_connection(self.config, self.target):
                    raise bacnet_poller.ReadPropertyTimeout("later read")
        self.assertEqual(self.events, [("open", 38400), ("close", 38400)])
        self.controllers[9600].wait_response.assert_not_called()

    def test_wrong_identity_does_not_try_another_speed(self):
        self.controllers[38400].wait_response.return_value["value"] = (8, 999)
        with patch("bacnet_poller.mstp_connection", side_effect=self.connection):
            with self.assertRaisesRegex(RuntimeError, "identity could not be verified"):
                with bacnet_poller.target_connection(self.config, self.target):
                    self.fail("incorrect device accepted")
        self.assertEqual(self.events, [("open", 38400), ("close", 38400)])

    def test_both_identity_timeouts_are_reported(self):
        for controller in self.controllers.values():
            controller.wait_response.side_effect = TimeoutError("no response")
        with patch("bacnet_poller.mstp_connection", side_effect=self.connection), \
                contextlib.redirect_stderr(io.StringIO()) as errors:
            with self.assertRaises(bacnet_poller.ReadPropertyTimeout):
                with bacnet_poller.target_connection(self.config, self.target):
                    self.fail("unresponsive device accepted")
        self.assertEqual(self.events, [("open", 38400), ("close", 38400),
                                       ("open", 9600), ("close", 9600)])
        self.assertIn("Identification diagnostics: 38400 baud", errors.getvalue())
        self.assertIn("Identification diagnostics: 9600 baud", errors.getvalue())

    def test_discovery_tries_fallback_when_no_token_or_devices(self):
        expected = [{"mac": 1, "instance": 315001}]
        for first in (bacnet_poller.DiscoveryNoToken("no token"), []):
            with self.subTest(first=first):
                self.events.clear()
                with patch("bacnet_poller.mstp_connection", side_effect=self.connection), \
                        patch("bacnet_poller.collect_devices", side_effect=[first, expected]), \
                        contextlib.redirect_stderr(io.StringIO()) as errors:
                    self.assertEqual(bacnet_poller.scan_discovery(self.config), expected)
                self.assertEqual(self.events, [("open", 38400), ("close", 38400),
                                               ("open", 9600), ("close", 9600)])
                self.assertIn("trying 9600 baud", errors.getvalue())

    def test_discovery_does_not_switch_after_invalid_identity_response(self):
        def invalid_response(controller, session, timeout, known_devices, failures):
            failures.append("invalid-response")
            return []

        with patch("bacnet_poller.mstp_connection", side_effect=self.connection), \
                patch("bacnet_poller.collect_devices", side_effect=invalid_response):
            self.assertEqual(bacnet_poller.scan_discovery(self.config), [])
        self.assertEqual(self.events, [("open", 38400), ("close", 38400)])

    def test_discovery_tries_second_fallback(self):
        config = {"baudrate": 38400, "fallback_baudrates": [9600, 19200],
                  "scan_timeout_seconds": 1}
        expected = [{"mac": 1, "instance": 315001}]
        with patch("bacnet_poller.mstp_connection", side_effect=self.connection), \
                patch("bacnet_poller.collect_devices", side_effect=[[], [], expected]), \
                contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(bacnet_poller.scan_discovery(config), expected)
        self.assertEqual(self.events, [("open", 38400), ("close", 38400),
                                       ("open", 9600), ("close", 9600),
                                       ("open", 19200), ("close", 19200)])

    def test_config_validates_fallback_and_accepts_single_rate(self):
        config = {"port": "COM3", "baudrate": 38400, "mac_address": 10,
                  "max_master": 127, "max_info_frames": 1, "scan_timeout_seconds": 30}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            for fallback in (None, 9600):
                with self.subTest(fallback=fallback):
                    value = dict(config)
                    if fallback is not None:
                        value["fallback_baudrate"] = fallback
                    path.write_text(json.dumps(value), encoding="utf-8")
                    self.assertEqual(bacnet_poller.load_config(path), value)
            for fallback in (38400, 12345, True):
                with self.subTest(invalid=fallback):
                    path.write_text(json.dumps({**config, "fallback_baudrate": fallback}),
                                    encoding="utf-8")
                    with self.assertRaises(ValueError):
                        bacnet_poller.load_config(path)
            for rate in (1200, 2400, 4800):
                with self.subTest(additional_rate=rate):
                    value = {**config, "baudrate": rate, "fallback_baudrate": 9600}
                    path.write_text(json.dumps(value), encoding="utf-8")
                    self.assertEqual(bacnet_poller.load_config(path), value)
                    value = {**config, "fallback_baudrate": rate}
                    path.write_text(json.dumps(value), encoding="utf-8")
                    self.assertEqual(bacnet_poller.load_config(path), value)
            for fallbacks in ([], [9600, 19200]):
                with self.subTest(fallbacks=fallbacks):
                    value = {**config, "fallback_baudrates": fallbacks}
                    path.write_text(json.dumps(value), encoding="utf-8")
                    loaded = bacnet_poller.load_config(path)
                    self.assertEqual(bacnet_poller.configured_baudrates(loaded),
                                     [38400, *fallbacks])
            for fallbacks in (9600, [9600, 9600], [9600, 38400], [9600, True], [9600, 12345]):
                with self.subTest(invalid_fallbacks=fallbacks):
                    path.write_text(json.dumps({**config, "fallback_baudrates": fallbacks}),
                                    encoding="utf-8")
                    with self.assertRaises(ValueError):
                        bacnet_poller.load_config(path)
            path.write_text(json.dumps({**config, "fallback_baudrate": 9600,
                                        "fallback_baudrates": [19200]}), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "not both"):
                bacnet_poller.load_config(path)


class NoWhoIsDevice(VirtualDevice):
    def handle_npdu_apdu(self, npdu, apdu, src):
        if apdu.pdu_type == bacnet.PDU_UNCONFIRMED and apdu.service == 8:
            return None
        return super().handle_npdu_apdu(npdu, apdu, src)


class DirectDiscoveryTests(unittest.TestCase):
    def test_discovers_known_device_that_ignores_who_is(self):
        controller = DeviceController(MstpMasterNode(MstpNodeConfig(ts=10), VirtualDevice()))
        peer = MstpMasterNode(MstpNodeConfig(ts=1), NoWhoIsDevice(instance=315001))
        session = LiveSession("virtual", device=controller)
        session.start(virtual_bus_source(controller, [peer]))
        try:
            devices = bacnet_poller.collect_devices(
                controller, session, 4, [{"mac_address": 1, "instance": 315001}]
            )
        finally:
            session.stop()
        self.assertEqual(devices, [
            {"mac": 1, "instance": 315001, "vendor_id": None, "max_apdu": None}
        ])
        self.assertIsNone(session.error)

    def test_wrong_device_response_is_not_reported_as_found(self):
        controller = MagicMock()
        controller.status.return_value = {"queue_len": 0, "discovered_devices": []}
        controller.wait_response.return_value = {"ok": True, "value": (8, 999)}
        session = MagicMock(error=None, finished=False)
        with contextlib.redirect_stderr(io.StringIO()) as errors:
            devices = bacnet_poller.collect_devices(
                controller, session, 0, [{"mac_address": 1, "instance": 315001}]
            )
        self.assertEqual(devices, [])
        self.assertIn("returned", errors.getvalue())

    def test_timeout_is_reported_without_inventing_a_device(self):
        controller = MagicMock()
        controller.status.return_value = {"queue_len": 0, "discovered_devices": []}
        controller.wait_response.side_effect = TimeoutError("no response")
        session = MagicMock(error=None, finished=False)
        session.log.baud = 9600
        session.snapshot.return_value = empty_snapshot()
        with contextlib.redirect_stderr(io.StringIO()) as errors:
            devices = bacnet_poller.collect_devices(
                controller, session, 0, [{"mac_address": 1, "instance": 315001}]
            )
        self.assertEqual(devices, [])
        self.assertIn("did not respond", errors.getvalue())
        self.assertIn("Identification diagnostics: 9600 baud", errors.getvalue())

    def test_who_is_result_does_not_trigger_direct_read(self):
        controller = MagicMock()
        expected = {"mac": 1, "instance": 315001, "vendor_id": 315, "max_apdu": 480}
        controller.status.return_value = {"queue_len": 0, "discovered_devices": [expected]}
        session = MagicMock(error=None, finished=False)
        devices = bacnet_poller.collect_devices(
            controller, session, 0, [{"mac_address": 1, "instance": 315001}]
        )
        self.assertEqual(devices, [expected])
        controller.send_read_property.assert_not_called()

    def test_rejects_known_device_with_scanner_mac(self):
        config = {
            "port": "COM3", "baudrate": 19200, "mac_address": 10,
            "max_master": 127, "max_info_frames": 1, "scan_timeout_seconds": 15,
            "known_devices": [{"mac_address": 10, "instance": 315001}],
        }
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            path.write_text(json.dumps(config), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "known device MAC"):
                bacnet_poller.load_config(path)


class ReadDeviceValuesTests(unittest.TestCase):
    def bulk_read(self, device, bulk=True):
        controller = DeviceController(MstpMasterNode(MstpNodeConfig(ts=10), VirtualDevice()))
        peer = MstpMasterNode(MstpNodeConfig(ts=1), device)
        session = LiveSession("virtual", device=controller)
        session.start(virtual_bus_source(controller, [peer]))
        try:
            with patch.object(controller.node, "send_read_property_multiple",
                              wraps=controller.node.send_read_property_multiple) as send, \
                    contextlib.redirect_stderr(io.StringIO()) as errors:
                points = list(bacnet_poller.read_device_values(
                    controller, session, {"mac_address": 1, "instance": 315001},
                    4, bulk=bulk,
                ))
                calls = send.call_args_list
        finally:
            session.stop()
        self.assertIsNone(session.error)
        return points, calls, errors.getvalue()

    def test_bulk_reads_object_list_and_values_on_virtual_bus(self):
        class NoPresentValueDevice(VirtualDevice):
            def _read_property_value(self, obj_type, instance, prop_id, array_index):
                if (obj_type, instance, prop_id) == (5, 1, 85):
                    return None, (2, 32)
                return super()._read_property_value(obj_type, instance, prop_id, array_index)

        points, calls, errors = self.bulk_read(NoPresentValueDevice(instance=315001))
        self.assertEqual(len(points), 15)
        self.assertEqual(points[0]["property"], "system-status")
        self.assertEqual(next(point for point in points if point["name"] == "Zone_Temp")["value"], 72.5)
        self.assertEqual(next(point for point in points if point["name"] == "Occupied_Mode")["error"],
                         "class=2 code=32")
        self.assertEqual(len(calls), 3)
        self.assertEqual(calls[0].args[1][0][2], [(76, i) for i in range(1, 10)])
        self.assertEqual(len(calls[1].args[1]), 4)
        self.assertEqual(calls[1].args[1][0][2], [77, 85])
        self.assertEqual(errors, "")
        individual, individual_calls, _ = self.bulk_read(
            NoPresentValueDevice(instance=315001), bulk=False
        )
        self.assertEqual(points, individual)
        self.assertEqual(individual_calls, [])

    def test_rejected_bulk_request_falls_back_to_individual_reads(self):
        class RejectMultipleDevice(VirtualDevice):
            def _handle_read_property_multiple(self, apdu, src_mac):
                return DATA_NOT_EXPECTING_REPLY, src_mac, _encode_reject(apdu.invoke_id, 9)

        points, calls, errors = self.bulk_read(RejectMultipleDevice(instance=315001))
        self.assertEqual(len(points), 15)
        self.assertEqual(next(point for point in points if point["name"] == "Zone_Temp")["value"], 72.5)
        self.assertEqual(len(calls), 1)
        self.assertIn("falling back to individual reads", errors)

    def test_bulk_batches_multiple_object_list_chunks(self):
        device = VirtualDevice(instance=315001)
        device.points.clear()
        for index in range(34):
            device.add_point(BacnetPoint(2, index, f"Value_{index}", float(index)))
        points, calls, _ = self.bulk_read(device)
        self.assertEqual([point["instance"] for point in points[7:]], list(range(34)))
        self.assertEqual([len(call.args[1][0][2]) for call in calls[:3]], [16, 16, 3])
        self.assertEqual([len(call.args[1]) for call in calls[3:]], [4] * 8 + [2])

    def test_rejected_value_batch_falls_back_after_object_list(self):
        class RejectValueBatchDevice(VirtualDevice):
            def _handle_read_property_multiple(self, apdu, src_mac):
                self.rpm_calls = getattr(self, "rpm_calls", 0) + 1
                if self.rpm_calls > 1:
                    return DATA_NOT_EXPECTING_REPLY, src_mac, _encode_reject(apdu.invoke_id, 9)
                return super()._handle_read_property_multiple(apdu, src_mac)

        points, calls, errors = self.bulk_read(RejectValueBatchDevice(instance=315001))
        self.assertEqual(len(points), 15)
        self.assertEqual(next(point for point in points if point["name"] == "Zone_Temp")["value"], 72.5)
        self.assertEqual(len(calls), 2)
        self.assertIn("falling back to individual reads", errors)

    def test_multiple_decoder_rejects_incomplete_or_duplicate_results(self):
        prop = (encode_ctx_unsigned(2, 85) + encode_ctx_open(4)
                + encode_app_unsigned(42) + encode_ctx_close(4))
        prefix = encode_ctx_object_id(0, 2, 1) + encode_ctx_open(1)
        body = prefix + prop + encode_ctx_close(1)
        self.assertEqual(decode_multiple_results(body), {(2, 1, 85, None): {"ok": True, "value": 42}})
        with self.assertRaises(RuntimeError):
            decode_multiple_results(body[:-1])
        with self.assertRaisesRegex(RuntimeError, "Duplicate"):
            decode_multiple_results(prefix + prop + prop + encode_ctx_close(1))

    def test_bulk_timeout_stops_without_sending_individual_reads(self):
        controller = MagicMock()
        controller.status.return_value = {"ts": 10, "state": "IDLE", "queue_len": 0}
        controller.wait_response.side_effect = [
            {"ok": True, "value": (8, 315001)},
            {"ok": True, "value": "Device"}, {"ok": True, "value": 0},
            *[{"ok": False, "error": "class=2 code=32"} for _ in range(6)],
            {"ok": True, "value": 1},
            TimeoutError("no response"),
        ]
        session = MagicMock(error=None, finished=False)
        with self.assertRaisesRegex(RuntimeError, "ReadPropertyMultiple timed out"):
            list(bacnet_poller.read_device_values(
                controller, session, {"mac_address": 1, "instance": 315001}, 1, bulk=True
            ))
        self.assertEqual(controller.send_read_property.call_count, 10)
        self.assertEqual(controller.node.send_read_property_multiple.call_count, 1)

    def test_incomplete_bulk_response_stops_instead_of_returning_partial_data(self):
        class IncompleteMultipleDevice(VirtualDevice):
            def _handle_read_property_multiple(self, apdu, src_mac):
                ack = b"\x01\x00" + bytes((0x30, apdu.invoke_id, 14))
                return DATA_NOT_EXPECTING_REPLY, src_mac, ack

        with self.assertRaisesRegex(RuntimeError, "did not match the requested properties"):
            self.bulk_read(IncompleteMultipleDevice(instance=315001))

    def test_bulk_requires_read_values(self):
        with patch("sys.argv", ["bacnet_poller.py", "--bulk"]), \
                contextlib.redirect_stderr(io.StringIO()) as errors:
            with self.assertRaises(SystemExit):
                bacnet_poller.main()
        self.assertIn("--bulk requires --read-values", errors.getvalue())

    def test_reads_device_status_before_other_objects(self):
        controller = DeviceController(MstpMasterNode(MstpNodeConfig(ts=10), VirtualDevice()))
        peer = MstpMasterNode(MstpNodeConfig(ts=1), VirtualDevice(instance=315001))
        session = LiveSession("virtual", device=controller)
        session.start(virtual_bus_source(controller, [peer]))
        try:
            points = list(bacnet_poller.read_device_values(
                controller, session, {"mac_address": 1, "instance": 315001}, 4
            ))
        finally:
            session.stop()
        self.assertEqual(len(points), 15)
        zone = next(point for point in points if point["name"] == "Zone_Temp")
        self.assertEqual(zone["value"], 72.5)
        self.assertIsNone(zone["error"])
        self.assertEqual(points[0]["type"], "device")
        self.assertEqual(points[0]["instance"], 315001)
        self.assertEqual(points[0]["property"], "system-status")
        self.assertEqual(points[0]["value"], 0)
        self.assertIsNone(points[0]["error"])
        identification = {point["property"]: point for point in points[:7]}
        self.assertEqual(identification["vendor-name"]["value"], "BACnetTools")
        self.assertEqual(identification["vendor-identifier"]["value"], 0)
        self.assertEqual(identification["model-name"]["value"], "bacnet-tools Virtual Device")
        self.assertEqual(identification["firmware-revision"]["value"], "1.0")
        self.assertEqual(identification["application-software-version"]["value"], "1.0")
        self.assertEqual(identification["database-revision"]["error"], "class=2 code=32")
        self.assertIsNone(session.error)

    def test_scan_verifies_identity_once_before_bulk_reads(self):
        controller = DeviceController(MstpMasterNode(MstpNodeConfig(ts=10), VirtualDevice()))
        peer = MstpMasterNode(MstpNodeConfig(ts=1), VirtualDevice(instance=315001))
        session = LiveSession("virtual", device=controller)
        session.start(virtual_bus_source(controller, [peer]))
        config = {"baudrate": 38400, "fallback_baudrate": 9600,
                  "known_devices": [{"mac_address": 1, "instance": 315001}],
                  "scan_timeout_seconds": 4}
        try:
            with patch("bacnet_poller.mstp_connection",
                       return_value=contextlib.nullcontext((controller, session))) as connect, \
                    patch.object(controller, "send_read_property",
                                 wraps=controller.send_read_property) as send, \
                    contextlib.redirect_stdout(io.StringIO()) as output:
                bacnet_poller.scan(config, 315001, bulk=True)
        finally:
            session.stop()
        self.assertEqual(connect.call_count, 1)
        self.assertEqual(connect.call_args.args[0]["baudrate"], 38400)
        identities = [call for call in send.call_args_list if call.args[1:4] == (8, 315001, 75)]
        self.assertEqual(len(identities), 1)
        self.assertIn("verified at 38400 baud", output.getvalue())
        self.assertIn("Zone_Temp", output.getvalue())

    def test_mismatched_identity_stops_before_reading_other_objects(self):
        controller = MagicMock()
        controller.wait_response.return_value = {"ok": True, "value": (8, 999)}
        session = MagicMock(error=None, finished=False)
        with self.assertRaisesRegex(RuntimeError, "unexpected identity"):
            list(bacnet_poller.read_device_values(
                controller, session, {"mac_address": 1, "instance": 315001}, 1
            ))
        self.assertEqual(controller.send_read_property.call_count, 1)

    def test_timeout_stops_instead_of_queueing_more_reads(self):
        controller = MagicMock()
        controller.wait_response.side_effect = TimeoutError("no response")
        session = MagicMock(error=None, finished=False)
        with self.assertRaisesRegex(RuntimeError, "timed out"):
            list(bacnet_poller.read_device_values(
                controller, session, {"mac_address": 1, "instance": 315001}, 1
            ))
        self.assertEqual(controller.send_read_property.call_count, 1)

    def test_falls_back_to_whole_object_list_when_indexing_is_rejected(self):
        controller = MagicMock()
        controller.wait_response.side_effect = [
            {"ok": True, "value": (8, 315001)},
            {"ok": True, "value": "Device"},
            {"ok": True, "value": 0},
            *[{"ok": False, "error": "class=2 code=32"} for _ in range(6)],
            {"ok": False, "error": "index unsupported"},
            {"ok": True, "value": [(0, 3), (8, 315001)]},
            {"ok": True, "value": "Temperature"},
            {"ok": True, "value": 21.5},
        ]
        session = MagicMock(error=None, finished=False)
        points = list(bacnet_poller.read_device_values(
            controller, session, {"mac_address": 1, "instance": 315001}, 1
        ))
        self.assertEqual(points[7]["name"], "Temperature")
        self.assertEqual(points[7]["value"], 21.5)

    def test_reads_objects_in_type_and_numeric_instance_order(self):
        controller = MagicMock()
        controller.wait_response.side_effect = [
            {"ok": True, "value": (8, 315001)},
            {"ok": True, "value": "Device"}, {"ok": True, "value": 0},
            *[{"ok": False, "error": "class=2 code=32"} for _ in range(6)],
            {"ok": True, "value": 4},
            {"ok": True, "value": (5, 1)},
            {"ok": True, "value": (0, 10)},
            {"ok": True, "value": (0, 2)},
            {"ok": True, "value": (8, 315001)},
            {"ok": True, "value": "A2"}, {"ok": True, "value": 2},
            {"ok": True, "value": "A10"}, {"ok": True, "value": 10},
            {"ok": True, "value": "B1"}, {"ok": True, "value": 1},
        ]
        session = MagicMock(error=None, finished=False)
        points = list(bacnet_poller.read_device_values(
            controller, session, {"mac_address": 1, "instance": 315001}, 1
        ))
        self.assertEqual([point["name"] for point in points],
                         ["Device"] * 7 + ["A2", "A10", "B1"])

    def test_device_is_shown_before_the_object_list_is_read(self):
        controller = MagicMock()
        controller.wait_response.side_effect = [
            {"ok": True, "value": (8, 315001)},
            {"ok": True, "value": "Device"},
            {"ok": True, "value": 0},
            *[{"ok": True, "value": value} for value in ("Vendor", 1, "Model", "F1", "A1", 42)],
        ]
        session = MagicMock(error=None, finished=False)
        points = bacnet_poller.read_device_values(
            controller, session, {"mac_address": 1, "instance": 315001}, 1
        )
        self.assertEqual(next(points)["property"], "system-status")
        self.assertEqual(controller.send_read_property.call_count, 3)
        controller.send_read_property.assert_any_call(1, 8, 315001, 112, None)
        metadata = [next(points) for _ in range(6)]
        self.assertEqual([point["property"] for point in metadata], [
            "vendor-name", "vendor-identifier", "model-name", "firmware-revision",
            "application-software-version", "database-revision",
        ])
        self.assertEqual([point["value"] for point in metadata], ["Vendor", 1, "Model", "F1", "A1", 42])
        self.assertEqual([call.args[3] for call in controller.send_read_property.call_args_list],
                         [75, 77, 112, 121, 120, 70, 44, 12, 155])

    def test_warns_when_verified_device_is_absent_from_object_list(self):
        controller = MagicMock()
        controller.wait_response.side_effect = [
            {"ok": True, "value": (8, 315001)},
            {"ok": True, "value": "Device"},
            {"ok": True, "value": 0},
            *[{"ok": False, "error": "class=2 code=32"} for _ in range(6)],
            {"ok": True, "value": 0},
        ]
        session = MagicMock(error=None, finished=False)
        with contextlib.redirect_stderr(io.StringIO()) as errors:
            points = list(bacnet_poller.read_device_values(
                controller, session, {"mac_address": 1, "instance": 315001}, 1
            ))
        self.assertEqual([point["type"] for point in points], ["device"] * 7)
        self.assertIn("missing from Object_List", errors.getvalue())

    def test_scan_reports_elapsed_time_including_failed_reads(self):
        config = {"known_devices": [{"mac_address": 1, "instance": 315001}],
                  "scan_timeout_seconds": 15}
        session = MagicMock(error=None, finished=False)
        session.log.baud = 19200
        with patch("bacnet_poller.target_connection",
                   return_value=contextlib.nullcontext((MagicMock(), session))), \
                patch("bacnet_poller.read_device_values", side_effect=RuntimeError("read failed")), \
                patch("bacnet_poller.time.monotonic", side_effect=[100.0, 112.34]), \
                contextlib.redirect_stdout(io.StringIO()) as output:
            with self.assertRaisesRegex(RuntimeError, "read failed"):
                bacnet_poller.scan(config, 315001)
        self.assertIn("Object read elapsed time: 12.34 seconds (link speed: 19200 baud)",
                      output.getvalue())

    def test_elapsed_time_reports_unverified_speed_after_identification_failure(self):
        config = {"known_devices": [{"mac_address": 1, "instance": 315001}],
                  "scan_timeout_seconds": 15}
        with patch("bacnet_poller.target_connection", side_effect=RuntimeError("no response")), \
                patch("bacnet_poller.time.monotonic", side_effect=[10.0, 20.0]), \
                contextlib.redirect_stdout(io.StringIO()) as output:
            with self.assertRaisesRegex(RuntimeError, "no response"):
                bacnet_poller.scan(config, 315001)
        self.assertIn("Object read elapsed time: 10.00 seconds (link speed: not verified)",
                      output.getvalue())

    def test_scan_reports_elapsed_time_on_success(self):
        config = {"known_devices": [{"mac_address": 1, "instance": 315001}],
                  "scan_timeout_seconds": 15}
        point = {"type": "analog-value", "instance": 2, "name": "Setpoint",
                 "value": 23, "error": None}
        device = {"type": "device", "instance": 315001, "name": "Device",
                  "property": "system-status", "value": 0, "error": None}
        vendor = {**device, "property": "vendor-name", "value": "Example"}
        database = {**device, "property": "database-revision", "value": None,
                    "error": "class=2 code=32"}
        session = MagicMock()
        session.log.baud = 38400
        with patch("bacnet_poller.target_connection",
                   return_value=contextlib.nullcontext((MagicMock(), session))), \
                patch("bacnet_poller.read_device_values", return_value=iter([device, vendor, database, point])), \
                patch("bacnet_poller.time.monotonic", side_effect=[10.0, 13.25]), \
                contextlib.redirect_stdout(io.StringIO()) as output:
            bacnet_poller.scan(config, 315001)
        self.assertIn("analog-value   2   Setpoint   23", output.getvalue())
        self.assertIn("device   315001   Device   system-status: 0", output.getvalue())
        self.assertIn("  vendor-name: Example", output.getvalue())
        self.assertIn("  database-revision: not supported", output.getvalue())
        self.assertIn("Object read elapsed time: 3.25 seconds (link speed: 38400 baud)",
                      output.getvalue())


class PropertyListDevice(VirtualDevice):
    property_ids = (76, 121, 512)

    def _read_device_property(self, prop_id, array_index):
        if prop_id == 371:
            if array_index == 0:
                return encode_app_unsigned(len(self.property_ids)), None
            if array_index is None:
                return b"".join(encode_app_enum(prop) for prop in self.property_ids), None
            if 1 <= array_index <= len(self.property_ids):
                return encode_app_enum(self.property_ids[array_index - 1]), None
            return None, (2, 42)
        if prop_id == 512:
            return encode_ctx_unsigned(0, 42), None
        return super()._read_device_property(prop_id, array_index)


class DevicePropertiesTests(unittest.TestCase):
    def read_properties(self, device):
        controller = DeviceController(MstpMasterNode(MstpNodeConfig(ts=10), VirtualDevice()))
        peer = MstpMasterNode(MstpNodeConfig(ts=1), device)
        session = LiveSession("virtual", device=controller)
        session.start(virtual_bus_source(controller, [peer]))
        try:
            with contextlib.redirect_stdout(io.StringIO()) as output:
                properties = list(read_device_properties(
                    controller, session, {"mac_address": 1, "instance": 315001},
                    4, bacnet_poller.read_property,
                ))
        finally:
            session.stop()
        self.assertIsNone(session.error)
        return {prop["id"]: prop for prop in properties}, output.getvalue()

    def test_reads_reported_properties_and_expands_object_list(self):
        properties, _ = self.read_properties(PropertyListDevice(instance=315001))
        self.assertEqual(list(properties), [75, 76, 77, 79, 121, 371, 512])
        self.assertEqual(properties[75]["value"], (8, 315001))
        self.assertEqual(len(properties[76]["value"]), 9)
        self.assertEqual(properties[371]["value"], [76, 121, 512])
        self.assertEqual(properties[512]["value"], {"raw_bacnet_hex": "092a"})

    def test_falls_back_to_read_property_multiple_all(self):
        properties, output = self.read_properties(VirtualDevice(instance=315001))
        self.assertIn("ReadPropertyMultiple ALL", output)
        self.assertEqual(properties[77]["value"], "BACnet-Laptop")
        self.assertEqual(properties[121]["value"], "BACnetTools")

    def test_reads_whole_property_list_if_indexing_is_not_supported(self):
        class NoArrayIndexDevice(PropertyListDevice):
            def _read_device_property(self, prop_id, array_index):
                if prop_id == 371 and array_index is not None:
                    return None, (2, 42)
                return super()._read_device_property(prop_id, array_index)

        properties, _ = self.read_properties(NoArrayIndexDevice(instance=315001))
        self.assertEqual(properties[371]["value"], [76, 121, 512])

    def test_reports_a_rejected_reported_property(self):
        class InvalidPropertyDevice(PropertyListDevice):
            property_ids = (513,)

        properties, _ = self.read_properties(InvalidPropertyDevice(instance=315001))
        self.assertIn("class=2 code=32", properties[513]["error"])

    def test_multiple_enumeration_keeps_properties_after_structured_value(self):
        body = (
            encode_ctx_object_id(0, 8, 315001) + encode_ctx_open(1)
            + encode_ctx_unsigned(2, 30) + encode_ctx_open(4)
            + encode_ctx_open(0) + encode_ctx_unsigned(1, 42) + encode_ctx_close(0)
            + encode_ctx_close(4)
            + encode_ctx_unsigned(2, 121) + encode_ctx_open(4)
            + encode_app_unsigned(1) + encode_ctx_close(4) + encode_ctx_close(1)
        )
        self.assertEqual(_rpm_properties(body, 315001), [30, 121])

    def test_device_properties_command_uses_simulated_session(self):
        controller = DeviceController(MstpMasterNode(MstpNodeConfig(ts=10), VirtualDevice()))
        peer = MstpMasterNode(MstpNodeConfig(ts=1), PropertyListDevice(instance=315001))
        session = LiveSession("virtual", baud=9600, device=controller)
        session.start(virtual_bus_source(controller, [peer]))
        config = {"baudrate": 9600, "known_devices": [{"mac_address": 1, "instance": 315001}],
                  "scan_timeout_seconds": 4}
        try:
            with patch("sys.argv", ["bacnet_poller.py", "--device-properties", "315001"]), \
                    patch("bacnet_poller.load_config", return_value=config), \
                    patch("bacnet_poller.mstp_connection",
                          return_value=contextlib.nullcontext((controller, session))), \
                    contextlib.redirect_stdout(io.StringIO()) as output:
                status = bacnet_poller.main()
        finally:
            session.stop()
        self.assertEqual(status, 0)
        self.assertIn("77   object-name   \"BACnet-Laptop\"", output.getvalue())
        self.assertIn("512   property-512   raw BACnet hex: 092a", output.getvalue())
        self.assertRegex(output.getvalue(),
                         r"Property read elapsed time: \d+\.\d{2} seconds \(link speed: 9600 baud\)")

    def test_device_properties_reports_speed_on_read_failure(self):
        config = {"known_devices": [{"mac_address": 1, "instance": 315001}],
                  "scan_timeout_seconds": 4}
        session = MagicMock()
        session.log.baud = 19200
        with patch("bacnet_poller.target_connection",
                   return_value=contextlib.nullcontext((MagicMock(), session))), \
                patch("bacnet_device_properties.read_device_properties",
                      side_effect=RuntimeError("read failed")), \
                contextlib.redirect_stdout(io.StringIO()) as output:
            with self.assertRaisesRegex(RuntimeError, "read failed"):
                bacnet_poller.scan_device_properties(config, 315001)
        self.assertIn("seconds (link speed: 19200 baud)", output.getvalue())

    def test_device_properties_labels_capability_flags_from_device(self):
        class CapabilityDevice(PropertyListDevice):
            property_ids = (96, 97)

            def _read_device_property(self, prop_id, array_index):
                if prop_id == 96:
                    return encode_app_bitstring(tuple(i in (0, 5, 8, 56, 65)
                                                      for i in range(66))), None
                if prop_id == 97:
                    return encode_app_bitstring(tuple(i in (12, 15, 34, 48)
                                                      for i in range(50))), None
                return super()._read_device_property(prop_id, array_index)

        controller = DeviceController(MstpMasterNode(MstpNodeConfig(ts=10), VirtualDevice()))
        peer = MstpMasterNode(MstpNodeConfig(ts=1), CapabilityDevice(instance=315001))
        session = LiveSession("virtual", device=controller)
        session.start(virtual_bus_source(controller, [peer]))
        config = {"baudrate": 9600, "known_devices": [{"mac_address": 1, "instance": 315001}],
                  "scan_timeout_seconds": 4}
        try:
            with patch("bacnet_poller.mstp_connection",
                       return_value=contextlib.nullcontext((controller, session))), \
                    contextlib.redirect_stdout(io.StringIO()) as output:
                bacnet_poller.scan_device_properties(config, 315001)
        finally:
            session.stop()
        text = output.getvalue()
        self.assertIn("96   protocol-object-types-supported", text)
        self.assertIn("97   protocol-services-supported", text)
        self.assertIn("[0] analog-input: true (supported)", text)
        self.assertIn("[6] calendar: false (not supported)", text)
        self.assertIn("[56] network-port: true (supported)", text)
        self.assertIn("[65] unknown-65: true (supported)", text)
        self.assertIn("[12] read-property: true (supported)", text)
        self.assertIn("[26] i-am: false (not supported)", text)
        self.assertIn("[34] who-is: true (supported)", text)
        self.assertIn("[48] you-are: true (supported)", text)
        self.assertIn("[49] unknown-49: false (not supported)", text)
        self.assertEqual(sum(line.startswith("  [") for line in text.splitlines()), 116)

    def test_invalid_capability_flags_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "valid capability bit string"):
            capability_flags(96, [True, 1])
        prefix = encode_ctx_object_id(0, 8, 315001) + encode_ctx_unsigned(1, 96) + encode_ctx_open(3)
        with self.assertRaisesRegex(RuntimeError, "single BACnet bit string"):
            _property_value(prefix + encode_app_unsigned(1) + encode_ctx_close(3),
                            315001, 96, None)
        with self.assertRaisesRegex(RuntimeError, "invalid bit string length"):
            _property_value(prefix + bytes((0x82, 8, 0)) + encode_ctx_close(3),
                            315001, 96, None)


if __name__ == "__main__":
    unittest.main()
