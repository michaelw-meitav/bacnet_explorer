"""Write a BACnet MS/TP object's Present_Value after confirmation."""

import argparse
from decimal import Decimal
import math
from pathlib import Path
import struct
import sys

from bacnet_poller import load_config, target_connection


OBJECT_TYPES = {
    "analog-input": (0, "real"),
    "analog-output": (1, "real"),
    "analog-value": (2, "real"),
    "binary-input": (3, "enum"),
    "binary-output": (4, "enum"),
    "binary-value": (5, "enum"),
    "multi-state-input": (13, "unsigned"),
    "multi-state-output": (14, "unsigned"),
    "multi-state-value": (19, "unsigned"),
}


def parse_value(text, value_type):
    if value_type == "real":
        value = float(text)
        if not math.isfinite(value):
            raise ValueError("analog value must be finite")
        try:
            encoded = struct.pack(">f", value)
        except OverflowError as exc:
            raise ValueError("analog value is outside the BACnet real range") from exc
        if struct.unpack(">f", encoded)[0] == 0 and Decimal(text) != 0:
            raise ValueError("analog value is too small for a BACnet real")
        return value
    try:
        value = int(text)
    except ValueError as exc:
        raise ValueError("binary and multi-state values must be integers") from exc
    if value_type == "enum" and value not in (0, 1):
        raise ValueError("binary value must be 0 or 1")
    if value_type == "unsigned" and not 1 <= value <= 4294967295:
        raise ValueError("multi-state value must be between 1 and 4294967295")
    return value


def configure(controller, session, target, obj_type, obj_instance, value, value_type,
              priority, timeout, confirm, release=False, identity_verified=False):
    from bacnet_tools.device import (
        OBJECT_TYPE_NAMES, OBJ_DEVICE, PROP_OBJECT_IDENTIFIER, PROP_OBJECT_NAME,
        PROP_PRESENT_VALUE,
    )

    mac, device_instance = target["mac_address"], target["instance"]

    def check_session():
        if session.error:
            raise RuntimeError(f"MS/TP communication failed: {session.error}")
        if session.finished:
            raise RuntimeError("MS/TP communication stopped unexpectedly")

    def read_property(object_type, instance, prop):
        check_session()
        invoke_id = controller.send_read_property(mac, object_type, instance, prop)
        try:
            response = controller.wait_response(invoke_id, timeout=timeout, src=mac)
        except TimeoutError as exc:
            raise RuntimeError(f"ReadProperty {object_type},{instance} property {prop} timed out") from exc
        check_session()
        expected_object = f"{OBJECT_TYPE_NAMES.get(object_type, f'type-{object_type}')},{instance}"
        if (not response.get("ok") or response.get("pdu") != "ComplexAck"
                or response.get("object") != expected_object or response.get("property") != prop
                or "value" not in response):
            raise RuntimeError(f"ReadProperty {object_type},{instance} property {prop} failed: {response}")
        return response["value"]

    if not identity_verified:
        identity = read_property(OBJ_DEVICE, device_instance, PROP_OBJECT_IDENTIFIER)
        if identity != (OBJ_DEVICE, device_instance):
            raise RuntimeError(f"Device at MAC {mac} returned unexpected identity {identity}")
    name = read_property(obj_type, obj_instance, PROP_OBJECT_NAME)
    old_value = read_property(obj_type, obj_instance, PROP_PRESENT_VALUE)
    operation = "release" if release else f"write {value}"
    print(f"Device: {device_instance} at MAC {mac}")
    print(f"Object: {obj_type},{obj_instance} ({name})")
    print(f"Current Present_Value: {old_value}")
    print(f"Requested: {operation}, priority {priority}")
    if not confirm():
        print("Cancelled; no write sent.")
        return False

    check_session()
    invoke_id = controller.send_write_property(
        mac, obj_type, obj_instance, PROP_PRESENT_VALUE,
        0 if release else value, "null" if release else value_type, priority,
    )
    try:
        response = controller.wait_response(invoke_id, timeout=timeout, src=mac)
    except TimeoutError as exc:
        raise RuntimeError(
            "Write response timed out; the change may have been applied. "
            "Read the device before retrying."
        ) from exc
    if (not response.get("ok") or response.get("pdu") != "SimpleAck"
            or response.get("service") != "WriteProperty"):
        raise RuntimeError(f"Write was not acknowledged: {response}")
    try:
        current = read_property(obj_type, obj_instance, PROP_PRESENT_VALUE)
    except RuntimeError as exc:
        raise RuntimeError(f"Write acknowledged, but read-back failed: {exc}") from exc
    print(f"Write acknowledged. Current Present_Value: {current}")
    if release:
        print("The effective value may come from another priority or the relinquish default.")
    else:
        expected = (round(struct.unpack(">f", struct.pack(">f", value))[0], 6)
                    if value_type == "real" else value)
        if not isinstance(current, (int, float)) or current != expected:
            print("Warning: the effective value differs from the requested value; "
                  "another priority or device behavior may be overriding it.")
        if value_type == "real" and value != 0 and expected == 0:
            print("Warning: the library rounds real read-backs to six decimal places; "
                  "the requested value cannot be distinguished from zero.")
    return True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, default=Path(__file__).with_name("serial_config.json"))
    parser.add_argument("--device", type=int, required=True, help="known device instance")
    parser.add_argument("--object-type", choices=OBJECT_TYPES, required=True)
    parser.add_argument("--object-instance", type=int, required=True)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--value", help="new Present_Value")
    action.add_argument("--release", action="store_true", help="release the selected priority")
    parser.add_argument("--priority", type=int, default=16, help="BACnet priority 1..16 (default: 16)")
    args = parser.parse_args()
    if not 0 <= args.object_instance < 4194303:
        parser.error("object instance must be between 0 and 4194302")
    if not 1 <= args.priority <= 16 or args.priority == 6:
        parser.error("priority must be 1..16; priority 6 is reserved")
    obj_type, value_type = OBJECT_TYPES[args.object_type]
    try:
        value = 0 if args.release else parse_value(args.value, value_type)
        config = load_config(args.config.resolve())
        matches = [device for device in config.get("known_devices", [])
                   if device["instance"] == args.device]
        if len(matches) != 1:
            raise ValueError("device must appear exactly once in known_devices")

        def confirm():
            try:
                return input("Type WRITE to confirm: ").strip() == "WRITE"
            except EOFError:
                return False

        with target_connection(config, matches[0]) as (controller, session):
            changed = configure(
                controller, session, matches[0], obj_type, args.object_instance, value,
                value_type, args.priority, config["scan_timeout_seconds"], confirm, args.release,
                identity_verified=True,
            )
        return 0 if changed else 1
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"Configurator error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
