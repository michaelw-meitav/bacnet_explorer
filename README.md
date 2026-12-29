# BACnet Explorer

Discover devices over RS-485 using Python and the MS/TP implementation in
[BACnetTools](https://github.com/JustinANelson/BACnetTools). No `bacwi.exe`
or C compiler is required. Python 3.11+ and a suitable USB-to-RS-485 adapter
are required.

## Setup

The project has an isolated environment in `.venv`. To recreate it:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

Edit `serial_config.json`: set the COM port and baud rates for your network.
`baudrate` is tried first, followed by `fallback_baudrates` in order.
The supplied configuration tries 38400, 19200, then 9600 baud.
The configuration also accepts 1200, 2400, 4800, 19200, 57600, 76800, and
115200 baud. Set the rates to those supported by the adapter and device; the
additional rates have not been verified on this network. Only the configured
rates are tried automatically.
Choose an unused MS/TP master MAC address from 0 to 127, no greater than
`max_master`. The port uses 8 data bits, no parity and 1 stop bit (8N1).
The older `bacwi_executable` setting, if present, is ignored.
The scanner and configurator print each COM port opening attempt. If the port
cannot be opened, they retry after
3, 5, and 7 seconds, then report the final error. Close other programs using
the port before retrying.

For targeted reads and configurator commands, the scanner switches speeds only
if the initial Device Object Identifier read times out. It closes each session
before opening the next speed and prints the selected rate. Wrong
identities and serial errors are reported without switching. Later read or write
failures do not restart the operation, and a timed-out write is never repeated.
Each identification attempt can take `scan_timeout_seconds`. Use an empty
`fallback_baudrates` list or omit it to use only `baudrate`. Existing
configurations with a single `fallback_baudrate` remain supported, but must
not specify both fallback settings.

On an identification timeout, diagnostics show the target MAC and invoke ID,
any recent decoded response from that MAC, and logged frame counts, CRC errors,
aborted incoming frames, noise bytes and frame types. Logged totals include local
transmissions; frames attributed to the target MAC may be unrelated traffic.

Discovery also tries the fallback if no device responds or no token is received.
An empty scan or identification timeout does not prove that the configured speed
is wrong. Scanning at the wrong speed can disturb an active MS/TP bus; coordinate
with the network operator.

Run:

```powershell
.\.venv\Scripts\python.exe bacnet_poller.py
```

To use another configuration, append `--config path\to\serial_config.json`.
The scan waits `scan_timeout_seconds` for responses and prints device instance,
local MS/TP MAC, vendor ID and maximum APDU size. If a device does not respond
to Who-Is, add its known MAC and instance to `known_devices` in the JSON file.
The scanner verifies each missing device with a read-only Object Identifier
request, waiting up to `scan_timeout_seconds` per device. A dash means vendor
ID or maximum APDU was not obtained by that direct request.
Discovery is limited to the
local MS/TP segment. Multiple devices claiming the same MAC can overwrite each
other in the results.

To read the Present_Value of every object on a configured known device:

```powershell
.\.venv\Scripts\python.exe bacnet_poller.py --read-values 315001
```

The device instance must appear exactly once in `known_devices`. The scanner
verifies its identity, then prints the Device object's name, System_Status,
vendor name and identifier, model name, firmware revision, application software
version and database revision. Unsupported properties are marked `not supported`.
It reads the object list and each remaining object's name and Present_Value
with separate sequential ReadProperty requests. Remaining objects are ordered
by numeric BACnet object type, then instance. The elapsed time includes connection,
identity, object-list and value reads, plus printing; it is also shown if a read fails.
The elapsed-time line includes the verified link speed, or `not verified` if
device identification did not succeed.
Objects without Present_Value are marked `not supported`; other read errors are
reported. A timeout stops the read. This can take considerable time and generate
substantial traffic on a large network.

For fewer requests, optionally use ReadPropertyMultiple:

```powershell
.\.venv\Scripts\python.exe bacnet_poller.py --read-values 315001 --bulk
```

Identity and Device identification properties are still read individually.
The object-list entries are requested in batches of up to 16, and object names
and Present_Value properties in batches of up to four objects. If the device
rejects or aborts a batch, sends a segmented response, or returns a value the
bulk decoder cannot handle, a warning is printed and the remaining reads fall
back to individual requests. Individual property errors are reported as usual.
A timeout or malformed or incomplete response stops the read rather than
silently returning partial data. Without `--bulk`, behavior is unchanged.

To read a known device's Device object properties without reading the values of
its other objects:

```powershell
.\.venv\Scripts\python.exe bacnet_poller.py --device-properties 315001
```

The scanner verifies the device identity and enumerates its Property_List,
falling back to ReadPropertyMultiple ALL if the list is unavailable. It reads
the reported properties individually and expands Object_List by array index.
The elapsed time is shown even if a read fails. Devices that support neither
enumeration method cannot provide a complete list through this command.
The elapsed-time line also shows the verified link speed.
Structured or unsupported values are shown as raw BACnet hex; rejected,
segmented, malformed and timed-out responses are reported rather than silently
treated as complete. Large lists can take a long time to read over MS/TP.
Protocol object-type and service capability bit strings are also displayed
with each bit's name and whether the device reports it as supported. Unknown
bit positions are labeled by index. These are device-reported capabilities,
not a guarantee that every operation or object is available.

## Change a value

The configurator writes only Present_Value on a device listed in
`known_devices`. For example, to request 23 on analog-value 0:

```powershell
.\.venv\Scripts\python.exe bacnet_configurator.py --device 315001 --object-type analog-value --object-instance 0 --value 23
```

It reads the device identity, object name and current value, then requires you
to type `WRITE` before sending the change. The default priority is 16; use
`--priority` to choose another priority from 1 to 16 (6 is reserved). Binary
values must be 0 or 1; multi-state values are positive integers. The device
decides whether an object is writable. To release a command at a priority,
replace `--value 23` with `--release` and specify the same priority.

The script reads back the effective value after an acknowledgment. A higher
priority or device logic can prevent the requested value from becoming effective.
If a write times out, its outcome is unknown: check the device before retrying.
Writes can affect equipment; coordinate with the network operator.

No responses do not prove that the bus is empty: check wiring, baud rate,
MAC uniqueness, adapter direction control and scan time. MS/TP is timing
sensitive; USB adapter latency can affect communication. Scanning sends traffic
and joins the token network; coordinate with the network operator first.
