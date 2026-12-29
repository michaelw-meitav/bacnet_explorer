"""Discover BACnet MS/TP devices using a Python serial interface."""

import argparse
from contextlib import contextmanager
import json
from pathlib import Path
import re
import sys
import time


def load_config(path):
    with path.open(encoding="utf-8") as file:
        config = json.load(file)
    if not isinstance(config, dict):
        raise ValueError("configuration must be a JSON object")

    required = {
        "port",
        "baudrate",
        "mac_address",
        "max_master",
        "max_info_frames",
        "scan_timeout_seconds",
    }
    missing = required - config.keys()
    extra = config.keys() - required - {
        "bacwi_executable", "known_devices", "fallback_baudrate", "fallback_baudrates",
    }
    if missing or extra:
        raise ValueError(f"configuration keys: missing={sorted(missing)}, unknown={sorted(extra)}")
    if not isinstance(config["port"], str) or not config["port"].strip():
        raise ValueError("port must be a non-empty string")
    if not re.fullmatch(r"COM[1-9][0-9]*", config["port"], re.IGNORECASE):
        raise ValueError("port must be a Windows COM port such as COM3")
    for key in ("baudrate", "mac_address", "max_master", "max_info_frames", "scan_timeout_seconds"):
        if type(config[key]) is not int:
            raise ValueError(f"{key} must be an integer")
    rates = (1200, 2400, 4800, 9600, 19200, 38400, 57600, 76800, 115200)
    if config["baudrate"] not in rates:
        raise ValueError("unsupported MS/TP baudrate")
    if "fallback_baudrate" in config and "fallback_baudrates" in config:
        raise ValueError("use either fallback_baudrate or fallback_baudrates, not both")
    if "fallback_baudrates" in config:
        fallbacks = config["fallback_baudrates"]
        if not isinstance(fallbacks, list):
            raise ValueError("fallback_baudrates must be a list")
    elif "fallback_baudrate" in config:
        fallbacks = [config["fallback_baudrate"]]
    else:
        fallbacks = []
    for fallback in fallbacks:
        if type(fallback) is not int or fallback not in rates:
            raise ValueError("unsupported fallback MS/TP baudrate")
    if len(set([config["baudrate"], *fallbacks])) != len(fallbacks) + 1:
        raise ValueError("baudrate and fallback baudrates must be distinct")
    if not 0 <= config["mac_address"] <= config["max_master"] <= 127:
        raise ValueError("require 0 <= mac_address <= max_master <= 127")
    if not 1 <= config["max_info_frames"] <= 255:
        raise ValueError("max_info_frames must be between 1 and 255")
    if not 1 <= config["scan_timeout_seconds"] <= 3600:
        raise ValueError("scan_timeout_seconds must be between 1 and 3600")
    known_devices = config.get("known_devices", [])
    if not isinstance(known_devices, list):
        raise ValueError("known_devices must be a list")
    for device in known_devices:
        if not isinstance(device, dict) or set(device) != {"mac_address", "instance"}:
            raise ValueError("each known device requires mac_address and instance")
        mac, instance = device["mac_address"], device["instance"]
        if type(mac) is not int or not 0 <= mac <= 254 or mac == config["mac_address"]:
            raise ValueError("known device MAC must be 0..254 and differ from scanner MAC")
        if type(instance) is not int or not 0 <= instance < 4194303:
            raise ValueError("known device instance must be 0..4194302")
    return config


class DiscoveryNoToken(RuntimeError):
    pass


class ReadPropertyTimeout(RuntimeError):
    def __init__(self, message, invoke_id=None):
        super().__init__(message)
        self.invoke_id = invoke_id


def print_identification_diagnostics(session, mac, invoke_id, baudrate):
    snapshot = session.snapshot()
    responses = [response for response in snapshot["device"]["responses"]
                 if response.get("src") == mac]
    matching = [response for response in responses if response.get("invoke_id") == invoke_id]
    print(f"Identification diagnostics: {baudrate} baud, target MAC {mac}, "
          f"invoke ID {invoke_id}", file=sys.stderr, flush=True)
    print("  Device response: no matching decoded response was observed before the timeout.",
          file=sys.stderr, flush=True)
    if matching:
        print(f"  Response with the same invoke ID in the diagnostic snapshot: {matching[-1]!r}",
              file=sys.stderr, flush=True)
    elif responses:
        print(f"  Most recent decoded response from MAC {mac} (may be unrelated): {responses[-1]!r}",
              file=sys.stderr, flush=True)
    else:
        print(f"  Other decoded responses from MAC {mac}: none in the last 50 responses.",
              file=sys.stderr, flush=True)
    source_frames = next((node["frames"] for node in snapshot["nodes"] if node["mac"] == mac), 0)
    print(f"  Frames logged (including local transmissions): total={snapshot['frames']}, "
          f"CRC errors={snapshot['crc_errors']}, "
          f"aborted incoming frames={snapshot['aborted_frames']}, "
          f"noise bytes={snapshot['noise_bytes']}", file=sys.stderr, flush=True)
    print(f"  Frames with source MAC {mac} and a valid header: {source_frames}",
          file=sys.stderr, flush=True)
    types = ", ".join(f"{name}={count}" for name, count in sorted(snapshot["types"].items()))
    print(f"  Logged frame types: {types or 'none'}", file=sys.stderr, flush=True)


def collect_devices(controller, session, timeout, known_devices=(), failures=None):
    controller.send_who_is()
    deadline = time.monotonic() + timeout
    while True:
        if session.error:
            raise RuntimeError(f"MS/TP communication failed: {session.error}")
        if session.finished:
            raise RuntimeError("MS/TP communication stopped unexpectedly")
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        session.stop_event.wait(min(remaining, 0.1))
    status = controller.status()
    if status["queue_len"]:
        raise DiscoveryNoToken(
            "Who-Is was not sent: no MS/TP token received before the timeout"
        )
    devices = status["discovered_devices"]
    found = {(device["mac"], device["instance"]) for device in devices}
    for target in known_devices:
        mac, instance = target["mac_address"], target["instance"]
        if (mac, instance) in found:
            continue
        invoke_id = controller.send_read_property(mac, 8, instance, 75)
        try:
            response = controller.wait_response(invoke_id, timeout=timeout, src=mac)
        except TimeoutError as exc:
            if session.error:
                raise RuntimeError(f"MS/TP communication failed: {session.error}") from exc
            if session.finished:
                raise RuntimeError("MS/TP communication stopped unexpectedly") from exc
            if failures is not None:
                failures.append("timeout")
            print(f"Warning: device {instance} at MAC {mac} did not respond: {exc}",
                  file=sys.stderr, flush=True)
            print_identification_diagnostics(session, mac, invoke_id, session.log.baud)
            continue
        if not response.get("ok") or response.get("value") != (8, instance):
            if failures is not None:
                failures.append("invalid-response")
            print(f"Warning: device {instance} at MAC {mac} returned {response}",
                  file=sys.stderr)
            continue
        devices.append({"mac": mac, "instance": instance, "vendor_id": None, "max_apdu": None})
        found.add((mac, instance))
    return devices


def read_property(controller, session, mac, obj_type, obj_instance, prop, timeout, index=None):
    if session.error:
        raise RuntimeError(f"MS/TP communication failed: {session.error}")
    if session.finished:
        raise RuntimeError("MS/TP communication stopped unexpectedly")
    invoke_id = controller.send_read_property(mac, obj_type, obj_instance, prop, index)
    try:
        response = controller.wait_response(invoke_id, timeout=timeout, src=mac)
    except TimeoutError as exc:
        if session.error:
            raise RuntimeError(f"MS/TP communication failed: {session.error}") from exc
        if session.finished:
            raise RuntimeError("MS/TP communication stopped unexpectedly") from exc
        status = controller.status()
        raise ReadPropertyTimeout(
            f"ReadProperty timed out for object {obj_type},{obj_instance}, "
            f"property {prop}, index {index}; stopping the read "
            f"(MS/TP state={status['state']}, queued={status['queue_len']})",
            invoke_id=invoke_id,
        ) from exc
    if session.error:
        raise RuntimeError(f"MS/TP communication failed: {session.error}")
    if session.finished:
        raise RuntimeError("MS/TP communication stopped unexpectedly")
    return response


def read_device_values(controller, session, target, timeout, bulk=False, identity_verified=False):
    from bacnet_tools.device import (
        OBJ_DEVICE, OBJECT_TYPE_NAMES, PROP_APPLICATION_SOFTWARE_VERSION,
        PROP_FIRMWARE_REVISION, PROP_MODEL_NAME, PROP_OBJECT_IDENTIFIER,
        PROP_OBJECT_LIST, PROP_OBJECT_NAME, PROP_PRESENT_VALUE, PROP_SYSTEM_STATUS,
        PROP_VENDOR_IDENTIFIER, PROP_VENDOR_NAME,
    )

    mac, instance = target["mac_address"], target["instance"]
    bulk_enabled = bulk
    frames = {}
    if bulk:
        from bacnet_device_properties import (
            UnsupportedMultipleValue, _ack_body, decode_multiple_results,
        )

        local_mac = controller.status()["ts"]

        def capture(entry):
            if (entry["ok"] and entry["src"] == mac and entry["dst"] == local_mac
                    and entry["service"] == "ReadPropertyMultiple"):
                frames[entry["invoke_id"]] = entry["hex"]

        session.subscribe(capture)

    def read_multiple(specs):
        nonlocal bulk_enabled
        if not bulk_enabled:
            return None
        if session.error:
            raise RuntimeError(f"MS/TP communication failed: {session.error}")
        if session.finished:
            raise RuntimeError("MS/TP communication stopped unexpectedly")
        frames.clear()
        with controller._lock:
            invoke_id = controller.node.send_read_property_multiple(mac, specs)
        try:
            response = controller.wait_response(invoke_id, timeout=timeout, src=mac)
        except TimeoutError as exc:
            if session.error:
                raise RuntimeError(f"MS/TP communication failed: {session.error}") from exc
            status = controller.status()
            raise RuntimeError(
                f"ReadPropertyMultiple timed out; stopping the read "
                f"(MS/TP state={status['state']}, queued={status['queue_len']})"
            ) from exc
        if session.error:
            raise RuntimeError(f"MS/TP communication failed: {session.error}")
        if session.finished:
            raise RuntimeError("MS/TP communication stopped unexpectedly")
        if not response.get("ok"):
            bulk_enabled = False
            print(f"Warning: ReadPropertyMultiple failed: {response.get('error', response)}; "
                  "falling back to individual reads", file=sys.stderr, flush=True)
            return None
        if response.get("pdu") != "ComplexAck" or response.get("service") != "ReadPropertyMultiple":
            raise RuntimeError(f"Unexpected ReadPropertyMultiple response: {response}")
        raw = frames.pop(invoke_id, None)
        if raw is None:
            raise RuntimeError("ReadPropertyMultiple response frame was not captured")
        try:
            results = decode_multiple_results(_ack_body(raw, 14, invoke_id))
        except UnsupportedMultipleValue as exc:
            bulk_enabled = False
            print(f"Warning: ReadPropertyMultiple returned {exc}; "
                  "falling back to individual reads", file=sys.stderr, flush=True)
            return None
        expected = set()
        for obj_type, obj_instance, properties in specs:
            for prop in properties:
                prop_id, index = prop if isinstance(prop, tuple) else (prop, None)
                expected.add((obj_type, obj_instance, prop_id, index))
        if results.keys() != expected:
            raise RuntimeError("ReadPropertyMultiple response did not match the requested properties")
        return results

    def read(obj_type, obj_instance, prop, index=None):
        return read_property(controller, session, mac, obj_type, obj_instance, prop, timeout, index)

    def required_value(response, description):
        if not response.get("ok") or "value" not in response:
            raise RuntimeError(f"{description}: {response.get('error', response)}")
        return response["value"]

    if not identity_verified:
        identity = required_value(
            read(OBJ_DEVICE, instance, PROP_OBJECT_IDENTIFIER), "Device identity read failed"
        )
        if identity != (OBJ_DEVICE, instance):
            raise RuntimeError(f"Device at MAC {mac} returned unexpected identity {identity}")

    def object_result(obj_type, obj_instance, property_name, name, value):
        return {
            "type": OBJECT_TYPE_NAMES.get(obj_type, f"type-{obj_type}"),
            "instance": obj_instance,
            "name": name.get("value") if name.get("ok") and "value" in name else
                    f"<unavailable: {name.get('error', name)}>",
            "property": property_name,
            "value": value.get("value"),
            "error": None if value.get("ok") and "value" in value else
                     str(value.get("error", value)),
        }

    def read_object(obj_type, obj_instance, prop, property_name):
        return object_result(
            obj_type, obj_instance, property_name,
            read(obj_type, obj_instance, PROP_OBJECT_NAME),
            read(obj_type, obj_instance, prop),
        )

    device = read_object(OBJ_DEVICE, instance, PROP_SYSTEM_STATUS, "system-status")
    yield device
    for prop, property_name in (
        (PROP_VENDOR_NAME, "vendor-name"),
        (PROP_VENDOR_IDENTIFIER, "vendor-identifier"),
        (PROP_MODEL_NAME, "model-name"),
        (PROP_FIRMWARE_REVISION, "firmware-revision"),
        (PROP_APPLICATION_SOFTWARE_VERSION, "application-software-version"),
        (155, "database-revision"),
    ):
        value = read(OBJ_DEVICE, instance, prop)
        yield {
            **device,
            "property": property_name,
            "value": value.get("value"),
            "error": None if value.get("ok") and "value" in value else
                     str(value.get("error", value)),
        }

    size_response = read(OBJ_DEVICE, instance, PROP_OBJECT_LIST, 0)
    if size_response.get("ok"):
        size = required_value(size_response, "Object-list length read failed")
        if type(size) is not int or size < 0:
            raise RuntimeError(f"Invalid object-list length: {size!r}")
        object_ids = []
        batch_size = 16 if bulk else 1
        for start in range(1, size + 1, batch_size):
            indexes = range(start, min(start + batch_size, size + 1))
            results = read_multiple([
                (OBJ_DEVICE, instance, [(PROP_OBJECT_LIST, index) for index in indexes])
            ]) if bulk_enabled else None
            for index in indexes:
                response = (results[(OBJ_DEVICE, instance, PROP_OBJECT_LIST, index)]
                            if results is not None else
                            read(OBJ_DEVICE, instance, PROP_OBJECT_LIST, index))
                object_ids.append(required_value(response, f"Object-list index {index} read failed"))
    else:
        whole = required_value(
            read(OBJ_DEVICE, instance, PROP_OBJECT_LIST), "Object-list read failed"
        )
        object_ids = [whole] if isinstance(whole, tuple) else whole
        if not isinstance(object_ids, list):
            raise RuntimeError(f"Invalid object-list response: {whole!r}")

    for object_id in object_ids:
        if (not isinstance(object_id, tuple) or len(object_id) != 2
                or any(type(value) is not int for value in object_id)):
            raise RuntimeError(f"Invalid object identifier in object-list: {object_id!r}")
    if (OBJ_DEVICE, instance) not in object_ids:
        print("Warning: verified Device object is missing from Object_List", file=sys.stderr)
    targets = sorted(oid for oid in object_ids if oid != (OBJ_DEVICE, instance))
    batch_size = 4 if bulk else 1
    for start in range(0, len(targets), batch_size):
        chunk = targets[start:start + batch_size]
        results = read_multiple([
            (obj_type, obj_instance, [PROP_OBJECT_NAME, PROP_PRESENT_VALUE])
            for obj_type, obj_instance in dict.fromkeys(chunk)
        ]) if bulk_enabled else None
        for obj_type, obj_instance in chunk:
            if results is None:
                yield read_object(obj_type, obj_instance, PROP_PRESENT_VALUE, "present-value")
            else:
                yield object_result(
                    obj_type, obj_instance, "present-value",
                    results[(obj_type, obj_instance, PROP_OBJECT_NAME, None)],
                    results[(obj_type, obj_instance, PROP_PRESENT_VALUE, None)],
                )


def open_serial_with_retry(open_serial, port, baudrate):
    delays = (3, 5, 7)
    for attempt in range(len(delays) + 1):
        print(f"Opening {port}: attempt {attempt + 1}/{len(delays) + 1} at {baudrate} baud",
              file=sys.stderr, flush=True)
        try:
            serial_port = open_serial(port, baudrate)
        except (OSError, ValueError) as exc:
            if isinstance(exc, ValueError) and not isinstance(exc.__cause__, OSError):
                raise
            if attempt == len(delays):
                raise
            delay = delays[attempt]
            print(f"Warning: {exc}; retrying in {delay} seconds "
                  f"({attempt + 1}/{len(delays)})", file=sys.stderr, flush=True)
            time.sleep(delay)
        else:
            print(f"Opened {port} on attempt {attempt + 1}/{len(delays) + 1} at {baudrate} baud",
                  file=sys.stderr, flush=True)
            return serial_port


@contextmanager
def mstp_connection(config):
    try:
        from bacnet_tools.device import VirtualDevice
        from bacnet_tools.mstp.live import (
            DeviceController, LiveSession, open_serial, serial_device_source,
        )
        from bacnet_tools.mstp.mstp_node import MstpMasterNode, MstpNodeConfig
    except ModuleNotFoundError as exc:
        if exc.name and (exc.name == "bacnet_tools" or exc.name == "serial"):
            raise RuntimeError(
                "Python dependencies missing; run: python -m pip install -r requirements.txt"
            ) from exc
        raise

    class ScannerDevice(VirtualDevice):
        def handle_npdu_apdu(self, npdu, apdu, src):
            return None

    node_config = MstpNodeConfig(
        ts=config["mac_address"],
        max_master=config["max_master"],
        max_info_frames=config["max_info_frames"],
    )
    serial_port = open_serial_with_retry(open_serial, config["port"], config["baudrate"])
    session = None
    try:
        node = MstpMasterNode(node_config, ScannerDevice(), start_ns=time.time_ns())
        controller = DeviceController(node)
        session = LiveSession(config["port"], baud=config["baudrate"], device=controller)
        session.start(serial_device_source(serial_port, controller))
        yield controller, session
    finally:
        if session is not None:
            session.stop()
        serial_port.close()
    if session.thread and session.thread.is_alive():
        raise RuntimeError("MS/TP communication thread did not stop")
    if session.error:
        raise RuntimeError(f"MS/TP communication failed: {session.error}")


def configured_baudrates(config):
    rates = [config["baudrate"]]
    if "fallback_baudrates" in config:
        rates.extend(config["fallback_baudrates"])
    elif "fallback_baudrate" in config:
        rates.append(config["fallback_baudrate"])
    return rates


def verify_target(controller, session, target, timeout):
    mac, instance = target["mac_address"], target["instance"]
    response = read_property(controller, session, mac, 8, instance, 75, timeout)
    if (not response.get("ok") or response.get("pdu") != "ComplexAck"
            or response.get("service") != "ReadProperty"
            or response.get("object") != f"device,{instance}"
            or response.get("property") != 75 or response.get("value") != (8, instance)):
        raise RuntimeError(f"Device identity could not be verified at MAC {mac}: {response}")


@contextmanager
def target_connection(config, target):
    rates = configured_baudrates(config)
    for index, baudrate in enumerate(rates):
        with mstp_connection({**config, "baudrate": baudrate}) as (controller, session):
            try:
                verify_target(controller, session, target, config["scan_timeout_seconds"])
            except ReadPropertyTimeout as exc:
                print_identification_diagnostics(session, target["mac_address"],
                                                 exc.invoke_id, baudrate)
                if index + 1 == len(rates):
                    raise
                print(f"Warning: device identification timed out at {baudrate} baud: {exc}; "
                      f"trying {rates[index + 1]} baud", file=sys.stderr, flush=True)
                continue
            print(f"Device {target['instance']} verified at {baudrate} baud", flush=True)
            yield controller, session
            return


def scan_discovery(config):
    rates = configured_baudrates(config)
    for index, baudrate in enumerate(rates):
        failures = []
        with mstp_connection({**config, "baudrate": baudrate}) as (controller, session):
            try:
                devices = collect_devices(
                    controller, session, config["scan_timeout_seconds"],
                    config.get("known_devices", []), failures,
                )
            except DiscoveryNoToken as exc:
                if index + 1 == len(rates):
                    raise
                print(f"Warning: discovery at {baudrate} baud failed: {exc}; "
                      f"trying {rates[index + 1]} baud", file=sys.stderr, flush=True)
                continue
            if not devices and "invalid-response" not in failures and index + 1 < len(rates):
                print(f"Warning: no devices responded at {baudrate} baud; "
                      f"trying {rates[index + 1]} baud", file=sys.stderr, flush=True)
                continue
            return devices


def scan(config, device_instance=None, bulk=False):
    if bulk and device_instance is None:
        raise ValueError("bulk reads require --read-values")
    if device_instance is None:
        return scan_discovery(config)
    matches = [device for device in config.get("known_devices", [])
               if device["instance"] == device_instance]
    if len(matches) != 1:
        raise ValueError("read-values requires exactly one matching known device in the configuration")
    started = time.monotonic()
    baudrate = None
    try:
        with target_connection(config, matches[0]) as (controller, session):
            baudrate = session.log.baud
            print(f"Device {device_instance} at MAC {matches[0]['mac_address']}", flush=True)
            print("Object   Instance   Name   Value / status", flush=True)
            failed = False
            for point in read_device_values(
                    controller, session, matches[0], config["scan_timeout_seconds"],
                    bulk=bulk, identity_verified=True):
                unsupported = point["error"] == "class=2 code=32"
                value = (point["value"] if point["error"] is None else
                         "not supported" if unsupported else f"ERROR: {point['error']}")
                property_name = point.get("property", "present-value")
                if property_name == "system-status":
                    value = f"system-status: {value}"
                if property_name not in ("system-status", "present-value"):
                    print(f"  {property_name}: {value}", flush=True)
                else:
                    print(f"{point['type']}   {point['instance']}   {point['name']}   {value}", flush=True)
                if point["error"] is not None and not unsupported:
                    failed = True
            if failed:
                raise RuntimeError("one or more object value/status reads failed")
    finally:
        elapsed = time.monotonic() - started
        speed = f"{baudrate} baud" if baudrate is not None else "not verified"
        print(f"Object read elapsed time: {elapsed:.2f} seconds (link speed: {speed})", flush=True)
    return []


def scan_device_properties(config, device_instance):
    matches = [device for device in config.get("known_devices", [])
               if device["instance"] == device_instance]
    if len(matches) != 1:
        raise ValueError("device-properties requires exactly one matching known device")
    from bacnet_device_properties import capability_flags, read_device_properties

    started = time.monotonic()
    baudrate = None
    try:
        with target_connection(config, matches[0]) as (controller, session):
            baudrate = session.log.baud
            print(f"Device {device_instance} at MAC {matches[0]['mac_address']}", flush=True)
            print("Property ID   Name   Value", flush=True)
            failed = False
            for prop in read_device_properties(
                    controller, session, matches[0], config["scan_timeout_seconds"], read_property,
                    identity_verified=True):
                if prop["error"] is not None:
                    value = f"ERROR: {prop['error']}"
                    failed = True
                elif isinstance(prop["value"], dict) and "raw_bacnet_hex" in prop["value"]:
                    value = f"raw BACnet hex: {prop['value']['raw_bacnet_hex']}"
                else:
                    value = json.dumps(prop["value"], ensure_ascii=False)
                print(f"{prop['id']}   {prop['name']}   {value}", flush=True)
                if prop["error"] is None and not (
                        isinstance(prop["value"], dict) and "raw_bacnet_hex" in prop["value"]):
                    for flag in capability_flags(prop["id"], prop["value"]):
                        print(flag, flush=True)
            if failed:
                raise RuntimeError("one or more Device properties could not be read")
    finally:
        speed = f"{baudrate} baud" if baudrate is not None else "not verified"
        print(f"Property read elapsed time: {time.monotonic() - started:.2f} seconds "
              f"(link speed: {speed})", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--config", type=Path, default=Path(__file__).with_name("serial_config.json"),
        help="path to serial configuration JSON",
    )
    action = parser.add_mutually_exclusive_group()
    action.add_argument(
        "--read-values", type=int, metavar="DEVICE_INSTANCE",
        help="read Present_Value for every object of a configured known device",
    )
    action.add_argument(
        "--device-properties", type=int, metavar="DEVICE_INSTANCE",
        help="read reported properties of a configured Device object",
    )
    parser.add_argument(
        "--bulk", action="store_true",
        help="use ReadPropertyMultiple batches with --read-values",
    )
    args = parser.parse_args()
    if args.bulk and args.read_values is None:
        parser.error("--bulk requires --read-values")
    try:
        config_path = args.config.resolve()
        config = load_config(config_path)
        if args.device_properties is not None:
            scan_device_properties(config, args.device_properties)
            return 0
        devices = scan(config, args.read_values, bulk=args.bulk)
        if args.read_values is not None:
            return 0
        print("Device   MAC   Vendor   Max APDU")
        for device in devices:
            vendor = device["vendor_id"] if device["vendor_id"] is not None else "-"
            max_apdu = device["max_apdu"] if device["max_apdu"] is not None else "-"
            print(f"{device['instance']:<8} {device['mac']:<5} "
                  f"{vendor:<8} {max_apdu}")
        print(f"Total devices: {len(devices)}")
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"Scanner error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
