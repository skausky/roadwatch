# iOS dashboard: context for the firmware work

Read alongside [DESIGN.md](DESIGN.md). It describes the phone side, which already exists, so the firmware has to match it.

## Hard constraints from iOS

- The user has **an iPhone only**. iOS apps cannot sniff Wi-Fi, cannot see real BLE MAC addresses, and iOS browsers cannot use Web Serial. All detection happens on the ESP32s; the phone only displays results.
- **Safari has no Web Bluetooth.** The dashboard runs in **Bluefy** (a free App Store browser that supports Web Bluetooth).
- Web Bluetooth only works on **HTTPS pages**, so the dashboard is hosted on **GitHub Pages**: `https://skausky.github.io/roadwatch/`.
- The phone must stay on cellular (for Waze and music), so **no board may require the phone to join its Wi-Fi hotspot**. The phone link is BLE only.
- In the car, Bluefy stays in the foreground with the screen on. The dashboard requests a screen wake lock.

## The dashboard (already built: `dashboard/index.html`)

It is a single self-contained HTML file. Copy it into the repo at `dashboard/index.html`, which is also where the GitHub Pages deployment reads it from. What it does:

- Connects with `navigator.bluetooth.requestDevice` using these filters: service UUID `6e400001-b5a3-f393-e0a9-e50e24dcca9e`, **or** a device name starting with `RoadWatch`.
- Subscribes to notifications on characteristic `6e400003-b5a3-f393-e0a9-e50e24dcca9e` (Nordic UART TX).
- Buffers incoming bytes, splits them on `\n`, and parses **each line as JSON**. A line that isn't JSON is silently ignored.
- Shows a hero panel colored by category, a 10-minute detection list, per-category alert sounds, a "getting closer" ping, GPS tagging, a CSV log export, auto-reconnect, and a Demo mode.
- Currently connects to **one** board at a time.

## Wire protocol the firmware must emit (one JSON object per line, `\n` terminated)

Keep every line under about 180 bytes. The firmware requests an MTU of 185, and anything longer than MTU minus 3 is truncated in a single notify.

Detection:

```json
{"m":"00:25:df:xx:xx:11","l":"Axon device","c":0,"s":"b","r":-62,"t":4,"n":3,"nm":"","new":1}
```

| Field | Meaning |
|---|---|
| `m` | MAC address, lowercase, colon-separated. Used as the device key. |
| `l` | Human label (for example "Axon device", "Cradlepoint router", "Flock camera") |
| `c` | Category: `0` police gear (blue), `1` emergency or fleet vehicle router (amber), `2` license plate camera or Flock (magenta) |
| `s` | Source: `"b"` BLE, `"w"` Wi-Fi |
| `r` | RSSI in dBm, smoothed (EMA) |
| `t` | Trend: change in smoothed RSSI since this device's last message (positive means getting closer) |
| `n` | Hit count |
| `nm` | Name or SSID, sanitized to printable ASCII without `"` or `\`, at most 20 characters |
| `new` | `1` on first sighting, or on a re-sighting after 60 seconds unseen; otherwise `0` |

Heartbeat, every 2 seconds:

```json
{"hb":1,"ch":6,"up":123,"tr":2}
```

`ch` is the current Wi-Fi channel (send 0 if Wi-Fi is off), `up` is uptime in seconds, and `tr` is the number of devices seen in the last 30 seconds. The dashboard shows "Connected, no data from detector" if no heartbeat arrives for 6 seconds.

Rate limit: send a detection immediately when it's new, then at most once per second per device.

### Additions requested for the new confidence tiers

The firmware now has confidence levels T0–T4 and detection methods. Add these as **optional** fields. The current dashboard ignores unknown fields, so adding them won't break it:

| Field | Meaning |
|---|---|
| `cf` | Confidence 0–4 (T0–T4) |
| `md` | Detection method, a short string: `"oui"`, `"addr1"`, `"probe_sig"`, `"axon_cid"`, `"axon_uuid"`, `"ssid"`, `"name"` |
| `b` | Board ID: `"A"` (WaveShare) or `"B"` (Inland), for the two-board merge |

The **text line format** from the recent firmware work (`POLICE Axon T2 -61dBm BLE 00:25:df:... axon`) is fine as a debugging fallback for nRF Connect, but the NUS TX stream must carry the **JSON** lines, or the dashboard shows nothing. If a human-readable debug stream is still wanted, put it on USB serial only.

## Two-board plan (next dashboard work)

- Both boards advertise NUS under different names: `RoadWatch-A` and `RoadWatch-B`.
- The dashboard will call `requestDevice` twice (once per board), keep two GATT connections open, track reconnects separately, and merge detections keyed by MAC address. If the same MAC is reported by both boards, the entry with the stronger RSSI wins.
- Show which board and source each hit came from, plus a status indicator for each board's connection.

## Board roles

The context document assigned **Wi-Fi to the Inland and BLE to the WaveShare**, but `platformio.ini` now puts the **WaveShare on Wi-Fi**. Either works. Pick one, document it in DESIGN.md, and keep `DEVICE_NAME` / `b` consistent with it. Whichever board does Wi-Fi sniffing and has the buzzer is the only one that beeps; alerts from the other board sound on the phone.

## Testing without a car

- Rename the phone's hotspot to `IBR900-test` and turn it on. It should match the Cradlepoint SSID rule and produce an amber alert.
- nRF Connect or Bluefruit Connect (UART view) can show the raw JSON lines to confirm the protocol before opening the dashboard.
