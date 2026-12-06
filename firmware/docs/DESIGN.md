# RoadWatch: design notes

Working design notes for RoadWatch, kept as the project evolved (newest sections last). It covers the goal, the hardware on hand, what's been written, what's verified versus assumed, and what's next.

## Goal

A passive, receive-only detector for use while driving that alerts on:

- **Police gear**: Axon body cams and tasers (BLE), and in-car routers such as Cradlepoint and Sierra Wireless (Wi-Fi).
- **Flock Safety ALPR cameras** (Wi-Fi and BLE).

Alerts show on an **iPhone** dashboard, with sound, and on a physical buzzer. The detector complements a radar detector and Waze. It catches officers who aren't transmitting radar.

## User and constraints


- **iPhone only.** iOS can't sniff Wi-Fi and hides BLE MAC addresses, so all detection happens on the ESP32s. The phone only displays results.
- **No soldering equipment.** Anything that needs soldering is out for now.
- Legal context: My state allows radar detectors in passenger vehicles (they're banned in commercial vehicles over 10,001 lbs). Passive reception of 2.4 GHz and BLE broadcasts is legal. Nothing jams, spoofs, or connects to other devices. The only transmissions are BLE active-scan requests and the link to the phone.
- Real-world data point: an earlier ESP32-S3 with a PCB antenna gave about **10 seconds of warning at 70 mph** (roughly 300–600 m).

## Hardware on hand

| Item | Details | Notes |
|---|---|---|
| WaveShare ESP32-S3-LCD-1.47  | ESP32-S3R8 (8 MB **octal** PSRAM), 16 MB flash, BLE 5, onboard antenna, 1.47" 172×320 ST7789 LCD, RGB LED, microSD slot, USB-A plug | Edge holes (9–13, RXD, TXD, 3V3, GND, 5V, ...) have **no pins** and would need solder. Pins (Waveshare wiki): LCD MOSI 45, SCLK 40, CS 42, DC 41, RST 39, BL 48; WS2812 LED 38; TF card SDMMC CMD 15, CLK 14, D0 16, D1 18, D2 17, D3 21; BOOT 0. |
| Inland ESP32 Development Board Type-C | Classic ESP32 (ESP32-WROOM-32E), 4 MB flash, PCB antenna, USB-C | Headers pre-attached, so jumper wires plug on directly. |
| ESP32-S3 N8R2 dev board (2026-10-05) | ESP32-S3-WROOM-1-N8R2: 8 MB flash, 2 MB **quad** PSRAM (`qio_qspi`), PCB antenna (WROOM-1U would have U.FL — to confirm). Two USB-C ports: **UART/COM** (USB-UART bridge) and **USB** (native) | DevKitC-1 style: BOOT = GPIO 0, onboard WS2812 on GPIO 48 (GPIO 38 on v1.1 layouts). Spare S3 boards on hand for later. |
| OSEPP piezo buzzer, 5-pack (3–24V, active, wire leads) | Red = signal, black = GND | Goes on the Inland board: GPIO 25 and GND, via female jumpers. |
| Earlier ESP32-S3 board | Already in use | Not part of the current design. |

Also planned: a short USB-A extension cable so the WaveShare mounts high on the windshield, a 3-port car USB charger (or a 2-port plus splitter), USB-C data cables, and optionally a microSD card.

## System design (three boards, no wires between them) — 2026-10-05

```
Car USB charger (3 ports)
 ├── USB-C cable   → ESP32-S3 N8R2       "RoadWatch-C"  (high: windshield top / mirror)
 │                    MAIN Wi-Fi sniffer: hops 11/6/1, no BLE scanning
 │                    BLE peripheral (A connects to it)
 ├── USB extension → WaveShare ESP32-S3  "RoadWatch-A"  (hub, visible)
 │                    complementary Wi-Fi sniffer: sweeps 11..1
 │                    screen, RGB LED, SD log (all three boards)
 │                    BLE peripheral to the phone + BLE central to B and C
 └── USB-C cable   → Inland ESP32        "RoadWatch-B"  (console)
                      BLE scanner ~90% duty, buzzer on GPIO 25

iPhone (Bluefy) ──BLE NUS──▶ RoadWatch-A ──BLE NUS──▶ RoadWatch-B
                                         └─BLE NUS──▶ RoadWatch-C
   A merges its own Wi-Fi hits with C's by MAC (stronger RSSI wins, one alert)
   A relays B's and the merged A/C hits to the phone ("b":"A"/"B"/"C")
   A writes A's and C's hits to B (B's buzzer); B beeps for its own
   B's and C's survey lines go to A's SD card
```

Why three boards: each ESP32 has one 2.4 GHz radio that time-shares Wi-Fi sniffing, BLE scanning and BLE links. C does nothing but sniff Wi-Fi on the three main US channels, so a router or camera on 1/6/11 is heard within one 450 ms pass. A, which also has to serve the phone and two board links, covers the in-between channels C skips. B keeps BLE scanning off both Wi-Fi radios.

The phone connects **only to RoadWatch-A** (`https://skausky.github.io/roadwatch/` in Bluefy). One connection carries all three boards' detections. Losing B or C never drops the phone: each board link is its own BLE client on A, found and rebuilt independently by A's link task; A's phone-side server is never touched. The buzzer on B and the screen/LED on A react to hits from **all three** boards.

### Board roles and specs

| | A — WaveShare ESP32-S3-LCD-1.47 | B — Inland ESP32 | C — ESP32-S3 N8R2 |
|---|---|---|---|
| PlatformIO env | `roadwatch_a_waveshare` | `roadwatch_b_inland` | `roadwatch_c_s3n8r2` |
| BLE name / `b` | `RoadWatch-A` / `"A"` | `RoadWatch-B` / `"B"` | `RoadWatch-C` / `"C"` |
| Chip / flash / PSRAM | S3R8 / 16 MB / 8 MB octal (`qio_opi`) | ESP32-WROOM-32E / 4 MB / none | S3-WROOM-1-N8R2 / 8 MB / 2 MB quad (`qio_qspi`) |
| Partitions | `partitions.csv` (6 MB app) | `partitions_4mb.csv` (Mode 3 only) | `partitions.csv` (6 MB app + 1.9 MB SPIFFS = 8 MB) |
| Wi-Fi | sweeps 11,10,…,1, 150 ms dwell | off | 11,6,1, 150 ms dwell, interleave off |
| BLE | phone server + central to B and C; scans only to find/reconnect B or C | active scan ~90% | peripheral only (link to A) |
| Alerts | screen, RGB LED (GPIO 38) | buzzer GPIO 25 | LED only (GPIO 48) |
| USB to flash | native (USB-A plug), `/dev/ttyACM*` | bridge, `/dev/ttyUSB*` | **UART/COM** port (bridge), CDC on boot **off** |
| Mount | visible (screen) | console | as high as possible |

NimBLE on A: `CONFIG_BT_NIMBLE_MAX_CONNECTIONS=4` (phone + B + C + 1 spare; default was 3), 48 mbufs. Hard ceiling: the S3 controller in this Arduino core allows 6 BLE activities (`CONFIG_BT_CTRL_BLE_MAX_ACT`), and advertising + scanning use two.

### Wi-Fi channel plan

| Board | Pattern | Cycle | Why |
|---|---|---|---|
| C (main) | 11 → 6 → 1 | 450 ms | Almost all APs and Flock probes are on 1/6/11; fastest revisit. Descending because cameras hop ascending (nsm_barri). |
| C, interleave on | 11,6,1,**2**,11,6,1,**3**,… through 2,3,4,5,7,8,9,10 | 600 ms; each odd channel every 4.8 s | Turn on only if survey data shows real targets off 1/6/11. |
| A (complement) | 11 → 10 → … → 1 | 1.65 s | Every US channel gets a direct look, so nothing on an odd channel goes unheard. |

All of it is build flags on each env (`FY_HOP_CHANNELS`, `FY_HOP_INTERLEAVE`, `FY_HOP_EXTRA_CHANNELS`, `FY_DWELL_MS`); a one-entry `FY_HOP_CHANNELS` parks a board on that channel. Option once C has proved itself: give A `-DFY_HOP_CHANNELS=10,9,8,7,5,4,3,2` so it spends no time on channels C already covers (A and C overlap on 1/6/11 today, which is redundancy if C drops). Police/fleet hits still hold either hopper on their channel for 1.2 s (channel focus).

**Every Wi-Fi hit carries `"ch"`** (the channel it was heard on) in its phone line and A's SD log, and survey lines carry each device's channel set (`"ch":"1,6"`), for both A and C. To pick channels: compare A's and C's lines for the same MACs on the SD card.

### Merge (A and C hear the same router)

`rwMerge` in `src/raw/rw_policy.h`, host-tested in `test_host/test_replay.cpp`. Per MAC (Wi-Fi hits only): the first line in 55 s keeps `"new":1`, later ones from the other board are cleared (no double alert on the phone, screen or B's buzzer); the board that sent the last line keeps reporting, the other board's line goes through only if stronger or after 3 s of silence from the first, so the phone shows the stronger RSSI and `t` is recomputed against what the phone last got; one `"cl":1` alarm per device per 30 s across boards; police beats fleet, a transit demotion (fleet → low) sticks. The SD log keeps **every** line from both boards, merged-away ones included.

### Sounds (B's buzzer and the phone, same scheme)

B's piezo is an active buzzer with one fixed pitch, so targets differ by rhythm. The phone uses the same rhythms with its own tones.

| Target | First sighting | While in range |
|---|---|---|
| Police (c:0) | 3 short | **Geiger tick**, continuous while police was heard in the last 6 s: every 1.5 s at -95 dBm, down to every 120 ms at -50 dBm (strongest police device, held 1.5 s) |
| Fleet router (c:1) | 2 medium | short ping when strong (> -70) and closing |
| Flock / ALPR (c:2) | 1 long | short ping when strong and closing |
| Police/fleet ≥ -70 dBm | 12-beep alarm, once per device per 30 s (all boards) | — |
| Low priority (c:3) | silent | silent |

Geiger ticks only fill gaps; they never cut a pattern off. A sighting that arrives while a more urgent pattern plays waits and plays after it (180 ms gap) instead of being dropped.

**Buzzer latency (2026-12-03).** B's sequencer runs in its own FreeRTOS task (core 1, priority 5, above `loop()`), fed by a queue: a beep starts the moment a hit is classified, and SPIFFS autosaves, serial bursts or SD writes can no longer hold the piezo on or delay it. B and C ask A for a 30–50 ms connection with slave latency 0 (was 100–120 ms, latency 4: up to 600 ms before B heard a write from A). B decides "first sighting" for relayed hits itself (`rwRemoteIsNew`: unheard for 60 s = new), so a `"new":1` line A dropped while its link to B was rebuilding no longer silences that device. UART boards get a 4 KB serial TX buffer; the buzzer pin runs at full drive strength. Fleet routers still wait `RW_FLEET_HOLD_MS` (1.5 s) for a transit sibling before their first beep. **Test sounds** (dashboard button) cycles police → fleet → Flock → alarm → "police approaching" (8 s Geiger ramp from -95 to -45 dBm), on the phone and on B's buzzer via `{"cmd":"bz","p":N}`, which A passes on to B; A answers `{"ack":"bz","bl":0|1}` and the dashboard warns if B isn't linked.

### Review fixes (2026-12-05, host-tested, not yet drive-tested)

- **Agency routers now come out as police.** A Cradlepoint's beacon queues its plain-OUI hit before its SSID hit, both at tier 2, and the tracker only changed category on a higher tier, so "TWN Ring" stayed amber "Cradlepoint router". `rwTrackAdopt` (rw_policy.h) lets an SSID rule override a fleet router's bare vendor OUI (agency -> police, Ford Pro -> low). A router that turns police goes out at once, even mid fleet-hold. The host test used to assume the SSID won; it now replays the real order and fails on the old rule.
- **Turning more urgent re-alerts.** B (`rwAlertDecide`) and the dashboard treat a device whose category becomes more urgent (fleet -> police, silent Flock? -> Flock) as a new arrival. Before, neither would sound, because A's merge and the phone only key "new" on time.
- **Flock? probes are silent.** A wildcard probe from a shared chip prefix (Liteon, Espressif, Atheros "(Flock?)"), without the IE fingerprint, is now `c:3` "Flock camera?". Laptops and IoT gear send wildcard probes too. The fingerprint (tier 4), Flock's own OUI and the BLE signatures still beep.
- **SSID rules:** transit and consumer rules now come before the local-agency tokens ("City Transit" on a bus Cradlepoint is a bus, not the city's squad car). Joke home SSIDs ("Police Surveillance Van", "Not The Police") no longer match the police rules.
- **Echo hits** (addr1 / addr3, another station talking to the device) no longer move a device's RSSI once it has been heard directly, and never fire the close alarm.
- **Channel focus** only for police / fleet devices first tracked within the last 30 s (`rwWantsFocus`), so ignored sites, transit-demoted buses and a router you're parked next to no longer pin the hopper.
- **C's link** asks for slave latency 4 (`RW_PEER_LATENCY`). C only sends, and latency never delays a peripheral's own notifications; skipped idle events go back to Wi-Fi. B stays at 0 for buzzer writes from A.
- **SPIFFS session file off** (`FY_SESSION_PERSIST=0` on all three boards). It was Flock-You's Flask history, unread by RoadWatch, rewriting ~30 KB a minute. Flash writes pause both cores, the buzzer task included, so the buzzer task alone didn't fully remove those stalls.
- **BLE scan restart** checked every 20 ms instead of 500 ms: no deaf gap at the end of each 30 s active-scan round.

Left alone on purpose: police-prefix matches on random BLE addresses (a phone's address hits one about 1 in 2 million times), and the breadth of the police OUI list (Motorola Solutions, Genetec, Cellebrite may also sit on fixed commercial gear). Settle that from drive logs: police hits that recur at the same place go on the ignore list or get their prefix recategorised in `tools/gen_surveil_ouis.py`.

### Heartbeat additions

A's heartbeat: `"bl"`/`"ba"` (B linked / BLE adverts per 2 s) and `"lc"`/`"cw"` (C linked / Wi-Fi frames per 2 s). Screen status: `h:mm:ss w<A frames> b<B adverts> c<C frames>`, then **"B linked / C linked"** (green, or "B lost"/"C lost" in red), then PHONE / SD. Dashboard top line: "…, B linked (BLE n/s), C linked (Wi-Fi n pkt/s)". Phone **Mark** is passed on to B and C, so all three boards snapshot.

## iOS / phone side (already built — firmware must match it)

- **iPhone only.** iOS can't sniff Wi-Fi, hides real BLE MACs, and has no Web Serial. All detection is on the ESP32s; the phone only displays.
- **Safari has no Web Bluetooth**, so the dashboard runs in the **Bluefy** browser. It's one self-contained `index.html` on GitHub Pages (`https://skausky.github.io/roadwatch/`, separate public repo; Web Bluetooth needs HTTPS). It lives at the root of this repo, which GitHub Pages serves.
- The phone stays on **cellular** (Waze, music): **no board may ever require the phone to join its Wi-Fi AP.** The phone link is BLE only.
- Bluefy stays in the foreground with the screen on; the dashboard takes a wake lock.
- Full spec: [`PROTOCOL.md`](PROTOCOL.md). Summary: `requestDevice` filtered on NUS service `6e400001-b5a3-f393-e0a9-e50e24dcca9e` or a name starting `RoadWatch`; subscribes to TX `6e400003-…`; buffers bytes, splits on `\n`, parses **each line as JSON** and silently ignores anything else.

### Wire protocol on NUS TX (implemented in `src/raw/rw_link.h`)

One JSON object per line, under ~180 bytes (MTU 185 requested):

```json
{"m":"00:25:df:xx:xx:11","l":"Axon device","c":0,"s":"b","r":-62,"t":4,"n":3,"nm":"","new":1,"cf":2,"md":"axon_uuid","b":"B"}
{"hb":1,"ch":6,"up":123,"tr":2,"b":"A","bl":1}
```

- `c`: 0 police (blue), 1 fleet/emergency router (amber), 2 Flock/ALPR (magenta). `s`: `"b"`/`"w"`. `r`: EMA-smoothed RSSI (α 0.4). `t`: change since that device's last send. `new`: 1 on first sighting or after 60 s unseen. Sent immediately when new, then at most once per second per device.
- Optional: `cf` confidence 0–4 (T0–T4), `md` method (`oui`, `addr1`, `probe`, `probe_sig`, `axon_cid`, `axon_uuid`, `ssid`, `name`, `mfg`, `gatt`, `mac`), `b` board. Heartbeat extras: `b`, and on A `bl` (1 = link to B up); A's `tr` includes B's.
- **`c:3` = low priority** (handled by the dashboard (`index.html` at the repo root) as of 2026-09-29; older dashboard copies play the Flock sound for it): Ring, CCTV (Hikvision, Dahua, …), drones, and the user's own `target_macs` watchlist ("Watchlist device"). Sent to the phone at most every 10 s per device, **never beeps**, never takes the screen's top panel, and is listed after important hits. If the dashboard can't cope with `c:3` yet, build RoadWatch-A with `-DRW_PHONE_LOW=0`; the screen still shows them.
- `(Flock?)` vendor prefixes (Liteon, Espressif, Samsung…) without wildcard-probe behaviour stay on USB serial only, because those prefixes are shared with ordinary laptops, phones and IoT gear.
- The human-readable debug lines (`POLICE Axon T2 -61dBm BLE …`) and the Flask JSON are on **USB serial only**.

## What to flash to what (two-board state, 2026-09-29 — superseded by the three-board design above)

Both boards run this repo's **Mode 3 (Flock-You)** firmware, built per board with PlatformIO. Each build boots straight into Mode 3 (no selector AP, BOOT button inert); build flags set the role.

| | WaveShare ESP32-S3-LCD-1.47 | Inland ESP32 |
|---|---|---|
| PlatformIO env | `roadwatch_a_waveshare` | `roadwatch_b_inland` |
| BLE name / `b` | `RoadWatch-A` / `"A"` | `RoadWatch-B` / `"B"` |
| Role | Wi-Fi sniffer full time (Flock, police/fleet routers) | BLE scan ~90% duty (Axon 0x034D/0xFC81, Flock BLE, police OUIs) |
| BLE roles | Peripheral (phone) + central (to B), link task reconnects on its own | Peripheral (A connects to it) |
| Mount | High on windshield | Console |
| Buzzer | none | active piezo, GPIO 25: 3 short = police, 2 = fleet, 1 long = Flock (both boards' hits); short tick when a hit is strong and closing |
| LED | WS2812 GPIO 38: blue / amber / magenta, faster when closer | blue LED GPIO 2 (important hits only) |
| Screen | ST7789: category-coloured hero, signal bar, trend, recent list, status (phone / link / SD) | — |
| SD | `/roadwatch_NNNNN.jsonl` per boot, both boards' hits | — |
| Flash / PSRAM | 16 MB / 8 MB OPI (`qio_opi`) | 4 MB (`partitions_4mb.csv`, 3 MB app, Mode 3 only) / none |

### Survey mode (added 2026-09-30, not yet compiled)

After the first drive (Ring and Cradlepoint hits only, all weak; a parked-next-to Flock camera and a police cruiser were both missed; board B logged nothing; the WaveShare was mounted low), both boards got a survey mode (`RW_SURVEY=1`, `src/raw/rw_survey.h`) that runs alongside normal alerting:

- Every Wi-Fi transmitter and every BLE advertiser is aggregated per address and logged as `{"sv":"new|sum|gone",...}` lines: signal, hit count, channels, frame kinds, SSIDs, randomized flag (Wi-Fi); name, address type, company ID, manufacturer bytes, service UUIDs (BLE).
- Output: USB serial on each board, and A's SD card. B sends its lines to A over the link, so one card holds both. Survey lines never go to the phone.
- **BOOT button = mark** on either board: writes `{"sv":"mark","k":N}` plus an `"at"` snapshot of the strongest devices heard in the last 15 s, and shows "MARK N" on the screen.
- Radio health: the heartbeat now carries `fr` (Wi-Fi frames per 2 s, A) and `ad`/`ba` (BLE adverts per 2 s from B). The screen status line shows `w<frames> b<adverts>`, and the dashboard's top line shows both. `b0` while linked means B's scanner hears nothing.
- The Inland now scans **actively** (`FY_BLE_ACTIVE=1`) so scan-response names arrive, in 30 s rounds so unanswered advertisers don't pile up in RAM.
- **Phone Devices view (debug, off by default):** the dashboard's **Devices** button lists everything heard (address, OUI, vendor, channels, frame kinds, SSIDs/BLE names, company ID, service UUIDs, signal), alerting devices first in their colours; **Raw** shows the raw lines; **Copy survey** exports them with phone time + GPS. The **Stream** toggle sends `{"cmd":"sv","on":1}` on NUS RX and resets to off on every page load; with it off, only mark snapshots reach the phone. **Mark** (phone button or BOOT) snapshots everything heard in the last 60 s — always sent to the phone — so after a miss you can see what was around, or that nothing was. No SD card or laptop needed.
- Dashboard status shows Wi-Fi packets/s and board B's BLE adverts/s (labelled as rates: a bare number read like a 5 GHz channel; both boards are 2.4 GHz only).
- Open item: `tools/survey_report.py` (log summariser) was not finished.
- Likely causes to confirm with the survey: many in-vehicle routers run **5 GHz only** and the ESP32 hears only 2.4 GHz; low mounting costs a lot of range. Three Cradlepoints seen on every drive look like fixed business routers and are candidates for an ignore list.

### Detection reliability + road rules (2026-10-01, built and host-tested, not yet drive-tested)

**Missed "TWN Ring" Cradlepoint (00:30:44:xx:xx:13, -94 dBm).** The survey heard it; no detection reached the phone. Nothing in the classification blocks a Cradlepoint, so the loss was in delivery. Two silent drop points, both fixed:
- **BLE buffers:** NimBLE had 12 mbufs; a survey sweep burst emptied them and `notify()` (returns void) dropped lines without a trace. Now `CONFIG_BT_NIMBLE_MSYS1_BLOCK_COUNT` is 40 (A) / 32 (B), `fyNusSend` checks the pool and sends a whole line or nothing, and detection lines go through a retrying **outbox** (`rwSendImportant`); survey lines and heartbeats are best-effort (`rwSendBulk`) and never go ahead of a detection. A->B buzzer writes have their own outbox.
- **Alert queue:** plain-OUI hits (Ring, CCTV, "(Flock?)" chip vendors) are shed once the 256-slot queue is 3/4 full, so police/fleet/Flock/SSID hits always have room (`rwQueueAdmit`). Heartbeat now reports `qd` (important hits refused — should be 0), `ql` (plain-OUI shed), `od` (outbox overflow — should be 0); the dashboard shows "LOST n hits" if qd/od are nonzero.

**Alerting:** a first sighting is never rate-limited (`rwShouldSend`); new fleet routers wait 1.5 s so a civilian SSID on the same router can demote them. **Strong-signal alarm:** police/fleet at >= -70 dBm sends `"cl":1`, plays a 12-beep pattern on the buzzer and phone, ignoring rate limit, hold and tier mute (once per device per 30 s). **Channel focus:** a police/fleet Wi-Fi hit holds the hopper on its channel for 1.2 s.

**Rules (`src/raw/rw_roadsig.h`, `src/raw/rw_policy.h`, both pure C++):**
- Police (c:0): SSIDs / probe requests / BLE names with police, sheriff, trooper, `xxPD`, `xxSO`, WatchGuard, 4RE, Arbitrator, Mobile-Vision, Coban, Axon, TASER. **Local agency tokens** (`TWN`, village, city, county, squad, unit, PSAP) only on a fleet-vendor router -> "Agency router".
- Fleet (c:1): Cradlepoint / Sierra / Peplink / Inseego Skyus default SSIDs; OUIs Cradlepoint, Sierra, Inseego, Peplink, Panasonic Connect, Havis. Extra BSSIDs (LA bit set, e.g. 06:30:44) count as the vendor.
- Low (c:3, demotes the router): transit (Transit "Free WIFI on…", city transit, commuter rail, Kajeet), consumer hotspots on fleet hardware (Verizon-…, FX3100, MiFi, Jetpack), Ford Pro vans.
- Police OUIs added: Utility/BodyWorn, Decatur radar, L3Harris. `rw_ignore_macs[]` for fixed sites you pass every day, filled from the gitignored `src/raw/rw_local.h`.
- On all 1268 logged SSID/MAC pairs the rules match only the 9 intended networks.

**Tests:** `g++ -std=c++17 -Wall -Isrc/raw test_host/test_replay.cpp -o /tmp/rw_test && /tmp/rw_test` replays the TWN Ring and Transit lines. After each drive: `python3 tools/check_misses.py <log>` lists police/fleet devices heard without an alert.

**Not covered (hardware):** 5 GHz Wi-Fi (many in-car routers and in-car video use it) — needs a dual-band ESP32-C5 board (e.g. Seeed XIAO ESP32-C5 with its U.FL antenna) as a third sniffer; it needs ESP-IDF 5.5 / Arduino 3.x, not this repo's espressif32@6. Range is set by antenna and mounting: a U.FL board with a roof or high-windshield antenna is the biggest single gain.

Key flags: `FY_ENABLE_WIFI`, `FY_ENABLE_BLE_SCAN`, `FY_NUS_NAME`, `FY_BOARD_ID`, `RW_LINK_CENTRAL`, `RW_LINK_PEER`, `RW_LINK_PEER2`, `RW_DISPLAY`, `RW_SDLOG`, `OUISPY_FIXED_MODE`, `FY_HOP_CHANNELS`, `FY_HOP_INTERLEAVE`, `FY_HOP_EXTRA_CHANNELS`, `FY_DWELL_MS`.

Build and flash: `pio run -e roadwatch_a_waveshare -t upload`, `pio run -e roadwatch_b_inland -t upload`, `pio run -e roadwatch_c_s3n8r2 -t upload` (C: UART/COM port, ideally the only board plugged in). If an upload fails, hold BOOT while plugging in (WaveShare) or during "Connecting..." (Inland, N8R2).

Status: the WaveShare flashed successfully with the pre-link firmware. The screen, board link, JSON protocol and SD log are written but not yet compiled or tested. Open items: whether the ST7789 column offset (34, applied by the Adafruit library for 172-wide panels) is right for this panel, and the WS2812 colour order.

The original `RoadWatch.ino` plan below is kept for reference:

| | WaveShare ESP32-S3 | Inland ESP32 |
|---|---|---|
| `DEVICE_NAME` | `"RoadWatch-A"` | `"RoadWatch-B"` |
| `BUZZER_PIN` | `-1` (no buzzer) | `25` |
| Arduino board | ESP32S3 Dev Module | ESP32 Dev Module |
| Flash size | 16MB | default (4MB) |
| PSRAM | OPI PSRAM | n/a |
| USB CDC On Boot | Enabled | n/a |
| Partition scheme | 16M Flash (3MB APP/9.9MB FATFS) | Huge APP (3MB No OTA) |
| If upload fails | Hold BOOT while plugging in | Hold BOOT during "Connecting..." |

Toolchain: Arduino IDE, Boards Manager **esp32 by Espressif 3.x**, Library Manager **NimBLE-Arduino by h2zero 2.x**. Serial Monitor runs at 115200 baud.

The current dashboard connects to **one** board at a time; its device picker matches the `RoadWatch` name prefix. A two-board dashboard is on the roadmap.

## Files

- `RoadWatch.ino`: firmware. **Not yet compiled.** The sandbox couldn't reach the Arduino and PlatformIO package servers, so expect small API fixes, especially around the NimBLE 2.x signatures.
- `index.html`: the iPhone dashboard. It is hosted on **GitHub Pages**, because Web Bluetooth requires HTTPS, and opened in **Bluefy**, because Safari has no Web Bluetooth.
- `ROADWATCH_CONTEXT.md`: this file.

## Firmware details (`RoadWatch.ino`)

- **BLE link:** Nordic UART Service. Service `6e400001-b5a3-f393-e0a9-e50e24dcca9e`; TX notify characteristic `6e400003-b5a3-f393-e0a9-e50e24dcca9e`. MTU is requested at 185, and messages are kept under about 180 bytes. Because it's standard NUS, Bluefruit Connect and nRF Connect also work as backup viewers.
- **Wi-Fi:** promiscuous mode capturing management and data frames. Hops channels **1, 6, and 11 every 150 ms**. It matches the transmitter address (addr2) against OUIs, and matches SSIDs from beacons, probe responses, and probe requests.
- **BLE scan:** NimBLE, active scan, duplicates on for live RSSI, `setMaxResults(0)`, runs continuously, restarted every 2 seconds if it stops. It matches OUI and name patterns. For Axon it also matches **company ID 0x034D** (TASER International) and **service UUID 0xFC81**, because Axon hardware may not expose its OUI.
- **Tracking:** 48 device slots. RSSI is smoothed (EMA with alpha 0.4). A device counts as new again after 60 seconds unseen. Each device sends at most one update per second. A trend is sent as the change in smoothed RSSI since the last send.
- **Buzzer patterns (active buzzer, non-blocking):** police = 3 short beeps, vehicle router = 2, ALPR = 1 long. A quick ping plays when a signal is getting closer (EMA above -70 and trend of +4 or more, at most every 3 seconds).
- **Radio callbacks** only match and push to a FreeRTOS queue. All processing happens in `loop()`.

### Watchlist (`RULES[]`)

| Label | Category | Match | Confidence |
|---|---|---|---|
| Axon device | 0 police | OUI `00:25:DF`, plus company ID 0x034D and UUID 0xFC81 (BLE) | Good (the last two confirmed by OUI-SPY research) |
| Cradlepoint router | 1 vehicle | OUI `00:30:44` | Likely correct; verify at the IEEE registry |
| Sierra router | 1 vehicle | OUI `00:A0:D5` | **Unverified** |
| Cradlepoint router | 1 vehicle | SSID contains `ibr900`, `ibr1700`, `r1900` | Default-SSID heuristic |
| Flock camera | 2 ALPR | Name or SSID contains `flock`, `penguin`, `pigvision`, `fs ext battery` | Community heuristics, prone to false positives ("penguin" especially) |

Categories: 0 = police gear, 1 = emergency-vehicle router (**also used by EMS, fire, buses, and utility trucks**), 2 = license plate camera.

### Message protocol (one JSON line per notify, ending in `\n`)

Detection:

```json
{"m":"00:25:df:xx:xx:11","l":"Axon device","c":0,"s":"b","r":-62,"t":4,"n":3,"nm":"","new":1}
```

The fields are: `m` MAC address, `l` label, `c` category, `s` source (`b` = BLE, `w` = Wi-Fi), `r` smoothed RSSI, `t` trend, `n` hit count, `nm` sanitized name or SSID (up to 20 characters), and `new` (1 on first sighting or re-sighting).

Heartbeat, every 2 seconds:

```json
{"hb":1,"ch":6,"up":123,"tr":2}
```

The fields are: `ch` current Wi-Fi channel, `up` uptime in seconds, `tr` devices seen in the last 30 seconds.

## Dashboard (`index.html`)

- A single self-contained file. Font: Barlow Condensed from Google Fonts, falling back to Arial Narrow and the system font. It supports dark and light themes.
- **Hero panel:** fills with the category color (blue for police, amber for vehicle routers, magenta for ALPR) and shows the label, source, a signal meter, RSSI, and "Getting closer / Moving away / Holding steady". It picks the strongest recent hit, with priority given to police, then vehicle, then ALPR.
- **List:** detections from the last 10 minutes, with category color, source, MAC, name, RSSI, and age.
- **Sounds:** a different Web Audio pattern per category, plus a "closing" ping. It sets `navigator.audioSession.type='playback'` where supported.
- **Other features:** auto-reconnect with backoff, screen wake lock, GPS tag on each new detection, a localStorage log (last 2000 entries), Copy log as CSV, Clear, and a Demo mode that simulates detections.
- Hosting steps: create a public GitHub repo named `roadwatch`, upload `index.html`, go to Settings, Pages, and deploy from the `main` branch root. The page is then at `https://skausky.github.io/roadwatch/`; open it in Bluefy.

## Test method

Rename the phone's hotspot to `IBR900-test` and turn it on. It matches the Cradlepoint SSID rule and should produce an amber alert. (**Not with the current Mode 3 firmware:** SSID matching is off and its keywords are Flock-only, so this test needs an SSID rule for fleet routers first.) Park the phone by a road and drive toward it to measure real detection distance.

## Performance expectations (estimates, not measured)

- **Wi-Fi from a cruiser router:** roughly a quarter mile with a PCB antenna mounted high. Around half a mile is possible only with a roof-mounted external antenna and line of sight.
- **BLE from body cams:** tens of meters up to about 100 m. It confirms presence rather than giving early warning.
- **Warning time:** about 10–20 seconds for a parked officer at 35–70 mph; cut that in half for oncoming cars.
- Hills, curves, trucks, and metallic window tint all reduce range a lot. Some cruisers have no Wi-Fi router, or it's turned off.

## Reference projects (actively maintained; reuse their research)

- **OUI-SPY Unified** (`colonelpanichacks/oui-spy-unified-blue`): multi-mode firmware for the XIAO ESP32-S3. Its Flock-You mode is Wi-Fi promiscuous on channels 1, 6, and 11 with a **39-entry Flock OUI list**, receiver-address (addr1) matching, and a **wildcard probe-request signature** (probe request, zero-length SSID, known OUI). In a drive test that signature caught 11 of 12 cameras with 2 false positives. Its detector mode's database has the Axon signatures listed above. It has no iPhone path: output goes over USB serial to a Flask app, or through the board's own Wi-Fi hotspot. MIT licensed (Copyright (c) 2026 colonelpanichacks); RoadWatch keeps that notice in its `LICENSE`.
- **flock-you** (`colonelpanichacks/flock-you`, MIT): the original Flock detector plus its Flask dashboard.
- **flock-you-esp32** (`simeononsecurity/flock-you-esp32`): a port to classic ESP32 DevKit boards, including a build with BLE running alongside. Relevant to the Inland board.
- **nyanBOX** (`jbohack/nyanBOX`): its "LE Gear Detector" covers 40+ law-enforcement vendors. Good source for expanding the OUI list.
- **DeFlock**: a crowdsourced map of ALPR camera locations.

## Roadmap

The original two-board roadmap (2026-09-29) is done or superseded by the three-board design:

- **Board roles:** done as per-env build flags (`FY_ENABLE_WIFI`, `FY_ENABLE_BLE_SCAN`, `RW_LINK_CENTRAL`, …) in `platformio.ini`, not `ROLE_BLE`/`ROLE_WIFI`.
- **Two-board dashboard:** superseded. The phone connects only to RoadWatch-A, which relays B and merges A/C hits (`rwMerge`).
- **OUI-SPY Flock detection** (OUI list, addr1 matching, wildcard probe signature): ported.
- **WaveShare screen and RGB LED alerts:** done (`rw_display.h`, WS2812 on GPIO 38).
- **microSD logging:** done on A, holding all three boards' hits and survey lines.
- **Confidence and detection method:** done (`cf`, `md` in the protocol and dashboard).
- **EMS / fire / transit filtering:** transit and consumer-hotspot demotion done (`rw_roadsig.h`); EMS and fire are not yet told apart from police fleet.

Next:

1. **Drive-test and measure** warning distance and time per target type, and replace the estimates under "Performance expectations".
2. **5 GHz coverage:** a dual-band ESP32-C5 board as a further sniffer (needs ESP-IDF 5.5 / Arduino 3.x).
3. **External antenna:** a U.FL board (for example an ESP32-WROOM-32U or XIAO ESP32-S3) plus an MHF1-to-RP-SMA pigtail, mounted on the roof or high on the windshield.
4. **Narrow A's channel sweep** to `10,9,8,7,5,4,3,2` once C has proved reliable.
5. **`tools/survey_report.py`**, the survey log summariser, is unfinished.

## Open questions

- Whether the ST7789 column offset (34) is right for this panel, and the WS2812 colour order.
- Which signal (Wi-Fi or BLE) triggered the earlier 10-second detection.
