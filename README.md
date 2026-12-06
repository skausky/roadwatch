# RoadWatch

Passive RF fingerprinting of networked roadside and vehicle devices. Three ESP32 boards in a car listen to 2.4 GHz Wi-Fi and Bluetooth Low Energy, identify ALPR cameras, body cameras and fleet routers from what those devices broadcast, and alert on an iPhone dashboard and a buzzer.

> **Receive-only.** Nothing is jammed, spoofed or connected to. The only transmissions are standard BLE scan requests and the links between my own boards and phone. Drive logs stay local and are not in this repo, because they contain other people's device addresses.

Write-up (results, lessons, defender's view): [portfolio page](https://github.com/skausky/cybersecurity-portfolio/tree/main/projects/16-roadwatch)

## What it detects

Every Wi-Fi frame and BLE advertisement carries fields that identify the vendor: the **OUI** (first three bytes of the MAC address), the SSID, BLE **company IDs** and **service UUIDs**. RoadWatch matches them against:

- **Police equipment:** Axon body cams and tasers (BLE company ID / service UUID), WatchGuard, Motorola Solutions, Digital Ally and others by OUI, and police SSIDs or BLE names.
- **Fleet routers:** Cradlepoint, Sierra Wireless, Peplink, Inseego and similar in-vehicle routers, with transit buses demoted when a sibling network gives them away.
- **Flock and other ALPR cameras:** Flock's registered OUI, the probe-request signature of its camera firmware, and its BLE battery and GATT signatures.
- **Drones** (DJI, Parrot, Skydio, Teal) and **low-priority cameras** (Ring, CCTV vendors), shown but quieter.

## How it works

```
                 Car USB charger
   ┌──────────────────┼──────────────────┐
   ▼                  ▼                  ▼
RoadWatch-C        RoadWatch-A          RoadWatch-B
ESP32-S3           WaveShare S3 + LCD   ESP32 + piezo
Wi-Fi sniffer      hub: Wi-Fi sweep,    BLE scanner,
ch 11/6/1          screen, merge, SD    buzzer
   └── BLE link ──▶     ▲     ◀── BLE link ──┘
                        │ BLE (JSON lines)
                        ▼
              iPhone dashboard (this repo's index.html,
              served by GitHub Pages, opened in Bluefy)
```

- **C** sniffs the three busiest Wi-Fi channels. **A** sweeps the rest, merges A and C hits on the same device, drives the screen and SD log, and is the phone's only connection. **B** scans BLE and owns the buzzer, beeping for all three boards' hits.
- Each board link reconnects on its own; losing B or C never drops the phone, and B warns on the buzzer if it loses A.
- A priority queue sheds low-value hits first under load, and drop counters ride in every heartbeat so loss is visible, not silent.

### Alerts: on change, not on presence

| | First seen | While it approaches | After 2 min nearby (parked, followed) |
|---|---|---|---|
| Police | abrupt stutter burst | Geiger ticks, faster as it gets stronger | ticks stop; faint reminder every 5 min |
| Police / fleet close (≥ -70 dBm) | alarm once on crossing | | alarm again only if 8 dB closer |
| Fleet router | 2 beeps | ping when strong and closing | silent |
| Flock / ALPR | 1 long beep | ping when strong and closing | silent |
| Flock? (wildcard probe from a shared chip prefix, no fingerprint) | silent, shown on phone and screen | | |
| Drone | 2 faint blips (max 1 per minute) | | |
| Ring / CCTV | silent | | |

The rules live in pure C++ (`firmware/src/raw/rw_policy.h`) and are host-tested scenario by scenario.

## Repo layout

```
index.html              iPhone dashboard (Web Bluetooth; GitHub Pages serves it)
firmware/
  platformio.ini        one env per board
  src/raw/rw_*.h        RoadWatch: link, policy, road signatures, survey, display
  src/raw/flockyou_promiscious.cpp   sniffer base (from Flock-You, extended)
  test_host/            host-side replay and policy tests (no board needed)
  tools/                OUI database build + header generator, miss analysis
  docs/DESIGN.md        design notes and drive-test history
  docs/PROTOCOL.md      phone <-> board JSON protocol
```

## Build and flash

Needs [PlatformIO](https://platformio.org/).

```sh
cd firmware
pio run -e roadwatch_b_inland    -t upload --upload-port /dev/ttyUSB0   # B: Inland ESP32
pio run -e roadwatch_a_waveshare -t upload --upload-port /dev/ttyACM0   # A: WaveShare ESP32-S3-LCD-1.47
pio run -e roadwatch_c_s3n8r2    -t upload --upload-port /dev/ttyACM1   # C: ESP32-S3-WROOM-1 N8R2
```

Ports vary; `ls /dev/serial/by-id/` tells them apart. Then open `https://skausky.github.io/roadwatch/` in Bluefy on the phone and connect to `RoadWatch-A`.

**Your own lists** (fixed sites to ignore, your own devices to watch): copy `firmware/src/raw/rw_local.example.h` to `rw_local.h`. It's gitignored, so locations never end up in the repo.

**Tests:**

```sh
cd firmware
g++ -std=c++17 -Wall -Isrc/raw test_host/test_replay.cpp -o rw_test && ./rw_test
```

**OUI list refresh:** download the IEEE `oui.csv`, Wireshark `manuf` and Nmap `nmap-mac-prefixes` into a folder, then

```sh
python3 tools/build_oui_db.py <folder>    # -> master_oui.db (gitignored)
python3 tools/gen_surveil_ouis.py         # -> src/raw/surveil_ouis.h
```

## Credit

RoadWatch is built on [OUI-SPY Unified](https://github.com/colonelpanichacks/oui-spy-unified-blue) and [Flock-You](https://github.com/colonelpanichacks/flock-you) by **colonelpanichacks**, MIT licensed. The single-board sniffer, the Flock-You signature set and the firmware framework are theirs. The three-board system, board links and merging, alert policy, road signatures, survey mode, screen UI, iPhone dashboard, tests and tooling are mine. See [LICENSE](LICENSE).

## License

MIT. See [LICENSE](LICENSE).
