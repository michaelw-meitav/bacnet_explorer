"""Enumerate and read the properties reported by a BACnet Device object."""

from bacnet_tools import bacnet
from bacnet_tools.decode import OBJECT_TYPES, PROPERTIES
from bacnet_tools.device import _decode_app_value, _read_tag
from bacnet_tools.mstp.frames import decode_frame


PROPERTY_LIST = 371
OBJECT_LIST = 76
OBJECT_TYPES_SUPPORTED = 96
SERVICES_SUPPORTED = 97
PROPERTY_NAMES = {
    **PROPERTIES,
    11: "apdu-timeout",
    73: "number-of-apdu-retries",
    OBJECT_TYPES_SUPPORTED: "protocol-object-types-supported",
    SERVICES_SUPPORTED: "protocol-services-supported",
    98: "protocol-version",
    139: "protocol-revision",
    155: "database-revision",
    PROPERTY_LIST: "property-list",
}

OBJECT_TYPE_FLAGS = {
    **OBJECT_TYPES,
    **dict(enumerate((
        "timer", "access-credential", "access-point", "access-rights", "access-user",
        "access-zone", "credential-data-input", "network-security", "bitstring-value",
        "characterstring-value", "date-pattern-value", "date-value",
        "datetime-pattern-value", "datetime-value", "integer-value", "large-analog-value",
        "octetstring-value", "positive-integer-value", "time-pattern-value", "time-value",
        "notification-forwarder", "alert-enrollment", "channel", "lighting-output",
        "binary-lighting-output", "network-port", "elevator-group", "escalator", "lift",
        "staging", "audit-log", "audit-reporter", "color", "color-temperature",
    ), 31)),
}

SERVICE_FLAGS = dict(enumerate((
    "acknowledge-alarm", "confirmed-cov-notification", "confirmed-event-notification",
    "get-alarm-summary", "get-enrollment-summary", "subscribe-cov", "atomic-read-file",
    "atomic-write-file", "add-list-element", "remove-list-element", "create-object",
    "delete-object", "read-property", "read-property-conditional", "read-property-multiple",
    "write-property", "write-property-multiple", "device-communication-control",
    "confirmed-private-transfer", "confirmed-text-message", "reinitialize-device",
    "vt-open", "vt-close", "vt-data", "authenticate", "request-key", "i-am", "i-have",
    "unconfirmed-cov-notification", "unconfirmed-event-notification",
    "unconfirmed-private-transfer", "unconfirmed-text-message", "time-synchronization",
    "who-has", "who-is", "read-range", "utc-time-synchronization", "life-safety-operation",
    "subscribe-cov-property", "get-event-information", "write-group",
    "subscribe-cov-property-multiple", "confirmed-cov-notification-multiple",
    "unconfirmed-cov-notification-multiple", "confirmed-audit-notification",
    "audit-log-query", "unconfirmed-audit-notification", "who-am-i", "you-are",
)))


def capability_flags(prop, value):
    names = {OBJECT_TYPES_SUPPORTED: OBJECT_TYPE_FLAGS, SERVICES_SUPPORTED: SERVICE_FLAGS}.get(prop)
    if names is None:
        return []
    if not isinstance(value, list) or any(type(flag) is not bool for flag in value):
        raise ValueError(f"property {prop} did not contain a valid capability bit string")
    return [
        f"  [{index}] {names.get(index, f'unknown-{index}')}: "
        f"{'true (supported)' if flag else 'false (not supported)'}"
        for index, flag in enumerate(value)
    ]


def _tag(data, position):
    tag = _read_tag(data, position)
    if tag is None:
        raise RuntimeError("Malformed BACnet property response")
    return tag


def _expect_context(data, position, number, kind=None):
    tag = _tag(data, position)
    if not tag[1] or tag[0] != number or (kind is not None and tag[2] != kind):
        raise RuntimeError("Unexpected BACnet property response structure")
    return tag


def _skip_constructed(data, position, opening):
    stack = [opening]
    while stack:
        tag = _tag(data, position)
        position = tag[5]
        if tag[1] and tag[2] == 6:
            stack.append(tag[0])
        elif tag[1] and tag[2] == 7:
            if tag[0] != stack.pop():
                raise RuntimeError("Mismatched BACnet closing tag")
    return position


def _ack_body(raw_hex, service, invoke_id):
    frame = decode_frame(bytes.fromhex(raw_hex), 0)
    if frame is None or not frame.ok:
        raise RuntimeError("Invalid BACnet response frame")
    npdu = bacnet.parse_npdu(frame.data)
    apdu = bacnet.parse_apdu(npdu.payload) if npdu is not None else None
    if (apdu is None or apdu.pdu_type != bacnet.PDU_COMPLEX_ACK or apdu.segmented
            or apdu.service != service or apdu.invoke_id != invoke_id):
        raise RuntimeError("Unexpected BACnet response APDU")
    return apdu.body


def _object_tag(data, position, instance):
    tag = _expect_context(data, position, 0)
    if tag[4] != 4 or int.from_bytes(data[tag[3]:tag[5]], "big") != ((8 << 22) | instance):
        raise RuntimeError("BACnet response refers to a different device")
    return tag[5]


def _property_value(body, instance, prop, index):
    position = _object_tag(body, 0, instance)
    tag = _expect_context(body, position, 1)
    if int.from_bytes(body[tag[3]:tag[5]], "big") != prop:
        raise RuntimeError("BACnet response refers to a different property")
    position = tag[5]
    tag = _tag(body, position)
    if tag[1] and tag[0] == 2 and tag[2] not in (6, 7):
        if index is None or int.from_bytes(body[tag[3]:tag[5]], "big") != index:
            raise RuntimeError("BACnet response refers to a different array index")
        position = tag[5]
    elif index is not None:
        raise RuntimeError("BACnet response omitted the requested array index")
    opening = _expect_context(body, position, 3, 6)
    start = opening[5]
    end = _skip_constructed(body, start, 3)
    if end != len(body):
        raise RuntimeError("Unexpected trailing BACnet response data")

    values = []
    position = start
    while position < end:
        tag = _tag(body, position)
        if tag[1] and tag[0] == 3 and tag[2] == 7:
            break
        if tag[1] or tag[0] not in (0, 1, 2, 3, 4, 5, 7, 8, 9, 12):
            return {"raw_bacnet_hex": body[start:end - 1].hex()}
        if ((tag[0] in (4, 5, 12) and tag[4] != {4: 4, 5: 8, 12: 4}[tag[0]])
                or (tag[0] in (7, 8) and tag[4] < 1)):
            raise RuntimeError("Invalid BACnet application value length")
        if prop in (OBJECT_TYPES_SUPPORTED, SERVICES_SUPPORTED):
            if tag[0] != 8 or values:
                raise RuntimeError(f"Property {prop} is not a single BACnet bit string")
            unused = body[tag[3]]
            if unused > 7 or (tag[4] == 1 and unused):
                raise RuntimeError(f"Property {prop} has an invalid bit string length")
        decoded = _decode_app_value(body, position)
        if decoded is None:
            raise RuntimeError("BACnet property value could not be decoded")
        values.append(decoded[1])
        position = decoded[2]
    if prop in (OBJECT_TYPES_SUPPORTED, SERVICES_SUPPORTED) and not values:
        raise RuntimeError(f"Property {prop} is missing its BACnet bit string")
    return values[0] if len(values) == 1 else values


def _rpm_properties(body, instance):
    position = _object_tag(body, 0, instance)
    opening = _expect_context(body, position, 1, 6)
    position = opening[5]
    properties = []
    while True:
        tag = _tag(body, position)
        if tag[1] and tag[0] == 1 and tag[2] == 7:
            if tag[5] != len(body):
                raise RuntimeError("Unexpected trailing ReadPropertyMultiple data")
            return properties
        tag = _expect_context(body, position, 2)
        properties.append(int.from_bytes(body[tag[3]:tag[5]], "big"))
        position = tag[5]
        tag = _tag(body, position)
        if tag[1] and tag[0] == 3 and tag[2] not in (6, 7):
            position = tag[5]
            tag = _tag(body, position)
        if not tag[1] or tag[0] not in (4, 5) or tag[2] != 6:
            raise RuntimeError("Unexpected ReadPropertyMultiple result")
        position = _skip_constructed(body, tag[5], tag[0])


class UnsupportedMultipleValue(Exception):
    """A valid-looking result needs an individual property read."""


def decode_multiple_results(body):
    results = {}
    position = 0
    while position < len(body):
        obj = _expect_context(body, position, 0)
        if obj[4] != 4:
            raise RuntimeError("Invalid ReadPropertyMultiple object identifier")
        object_id = int.from_bytes(body[obj[3]:obj[5]], "big")
        obj_type, instance = object_id >> 22, object_id & 0x3FFFFF
        position = _expect_context(body, obj[5], 1, 6)[5]
        while True:
            tag = _tag(body, position)
            if tag[1] and tag[0] == 1 and tag[2] == 7:
                position = tag[5]
                break
            tag = _expect_context(body, position, 2)
            if tag[2] in (6, 7) or not tag[4]:
                raise RuntimeError("Invalid ReadPropertyMultiple property identifier")
            prop = int.from_bytes(body[tag[3]:tag[5]], "big")
            position = tag[5]
            tag = _tag(body, position)
            index = None
            if tag[1] and tag[0] == 3 and tag[2] not in (6, 7):
                if not tag[4]:
                    raise RuntimeError("Invalid ReadPropertyMultiple array index")
                index = int.from_bytes(body[tag[3]:tag[5]], "big")
                position = tag[5]
                tag = _tag(body, position)
            if not tag[1] or tag[0] not in (4, 5) or tag[2] != 6:
                raise RuntimeError("Invalid ReadPropertyMultiple result")
            result_tag = tag[0]
            position = tag[5]
            values = []
            types = []
            while True:
                tag = _tag(body, position)
                if tag[1] and tag[0] == result_tag and tag[2] == 7:
                    position = tag[5]
                    break
                if tag[1] or tag[0] not in (0, 1, 2, 3, 4, 5, 7, 8, 9, 12):
                    raise UnsupportedMultipleValue("structured or unsupported property value")
                if ((tag[0] in (4, 5, 12) and tag[4] != {4: 4, 5: 8, 12: 4}[tag[0]])
                        or (tag[0] in (7, 8) and tag[4] < 1)):
                    raise RuntimeError("Invalid ReadPropertyMultiple value length")
                decoded = _decode_app_value(body, position)
                if decoded is None:
                    raise RuntimeError("Invalid ReadPropertyMultiple value")
                types.append(tag[0])
                values.append(decoded[1])
                position = decoded[2]
            if result_tag == 5:
                if types != [9, 9]:
                    raise RuntimeError("Invalid ReadPropertyMultiple property error")
                result = {"ok": False, "error": f"class={values[0]} code={values[1]}"}
            else:
                if len(values) != 1:
                    raise UnsupportedMultipleValue("property value is not a single BACnet value")
                result = {"ok": True, "value": values[0]}
            key = (obj_type, instance, prop, index)
            if key in results:
                raise RuntimeError(f"Duplicate ReadPropertyMultiple result: {key}")
            results[key] = result
    return results


def read_device_properties(controller, session, target, timeout, read_property, identity_verified=False):
    mac, instance = target["mac_address"], target["instance"]
    local_mac = controller.status()["ts"]
    frames = {}

    def capture(entry):
        if (entry["ok"] and entry["src"] == mac and entry["dst"] == local_mac
                and entry["service"] in ("ReadProperty", "ReadPropertyMultiple")):
            frames[(entry["service"], entry["invoke_id"])] = entry["hex"]

    session.subscribe(capture)

    def read(prop, index=None):
        response = read_property(controller, session, mac, 8, instance, prop, timeout, index)
        if not response.get("ok"):
            return response
        invoke_id = response.get("invoke_id")
        raw = frames.pop(("ReadProperty", invoke_id), None)
        if raw is None:
            raise RuntimeError("ReadProperty response frame was not captured")
        body = _ack_body(raw, 12, invoke_id)
        return {"ok": True, "value": _property_value(body, instance, prop, index)}

    def array(prop):
        count = read(prop, 0)
        if not count.get("ok"):
            return read(prop)
        size = count["value"]
        if type(size) is not int or size < 0:
            raise RuntimeError(f"Invalid array length for property {prop}: {size!r}")
        values = []
        for index in range(1, size + 1):
            item = read(prop, index)
            if not item.get("ok"):
                return {"ok": False, "error": f"index {index}: {item.get('error', item)}"}
            values.append(item["value"])
        return {"ok": True, "value": values}

    identity = ({"ok": True, "value": (8, instance)} if identity_verified else read(75))
    if not identity.get("ok") or identity.get("value") != (8, instance):
        raise RuntimeError(f"Device identity could not be verified: {identity}")
    reported = array(PROPERTY_LIST)
    if reported.get("ok"):
        ids = reported["value"]
        ids = ids if isinstance(ids, list) else [ids]
        ids = [75, 77, 79, PROPERTY_LIST, *ids]
    else:
        print("Property_List unavailable; trying ReadPropertyMultiple ALL.", flush=True)
        with controller._lock:
            invoke_id = controller.node.send_read_property_multiple(mac, [(8, instance, [8])])
        try:
            response = controller.wait_response(invoke_id, timeout=timeout, src=mac)
        except TimeoutError as exc:
            raise RuntimeError("ReadPropertyMultiple ALL timed out") from exc
        if session.error:
            raise RuntimeError(f"MS/TP communication failed: {session.error}")
        if not response.get("ok"):
            raise RuntimeError(f"Cannot enumerate device properties: {response}")
        raw = frames.pop(("ReadPropertyMultiple", invoke_id), None)
        if raw is None:
            raise RuntimeError("ReadPropertyMultiple response frame was not captured")
        ids = [75, 77, 79, *_rpm_properties(_ack_body(raw, 14, invoke_id), instance)]

    if any(type(prop) is not int or not 0 <= prop <= 4194303 for prop in ids):
        raise RuntimeError(f"Invalid property identifier in Device property list: {ids!r}")
    for prop in sorted(set(ids)):
        if prop == 75:
            result = identity
        elif prop == PROPERTY_LIST and reported.get("ok"):
            result = {"ok": True, "value": reported["value"]}
        elif prop == OBJECT_LIST:
            result = array(prop)
        else:
            result = read(prop)
            if not result.get("ok") and (
                    result.get("pdu") == "Abort"
                    or result.get("error") == "segmented response was not reassembled"):
                result = array(prop)
        yield {
            "id": prop,
            "name": PROPERTY_NAMES.get(prop, f"property-{prop}"),
            "value": result.get("value"),
            "error": None if result.get("ok") else str(result.get("error", result)),
        }
