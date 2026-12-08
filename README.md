# DeauthFinder WIDS

A 2.4 GHz IEEE 802.11 deauthentication (`0xC0`) and disassociation (`0xA0`) Wireless Intrusion Detection System (WIDS) built for **ESP32-S3** microcontrollers, paired with a browser-based Web Serial / Web USB control and analysis interface.

## Key Features

- **Mutually Exclusive OTG & AP/OTA Modes:**
  - **Silent USB-OTG Mode:** Disables the Wi-Fi SoftAP and OTA web server so deauth floods cannot disrupt your monitoring link, while streaming live JSON telemetry at `115200` baud and supporting channel hopping (`Ch 1–13`) or channel lock.
  - **Wireless AP / OTA Mode:** Hosts a local portal (`DeauthFinder-Setup` at `http://192.168.4.1/`) with live capture monitoring, auto-detected ESP32-S3 hardware telemetry, Wi-Fi AP settings, and `.bin` over-the-air firmware updates (`/update`).
  - **Hardware Mode Toggle:** Hold **BOOT (`GPIO 0`)** for 2 seconds on the ESP32-S3 to switch modes.
- **Flood & Proximity Analysis:**
  - Tracks per-source frame windows (`5,000 ms` sliding window, flagging high-rate bursts at `>= 20` frames / 5 s by default).
  - Estimates relative distance from RSSI using a log-distance path-loss model (`RSSI_1m = -40 dBm`, `n = 2.7` by default).
- **Web Interface & Reporting:**
  - **Live Dashboard:** Connects over USB/OTG Web Serial in Chromium-based browsers (`Chrome` / `Edge`).
  - **Interactive Demo:** Simulates deauth flood, proximity walk, and background traffic scenarios locally.
  - **Web USB Flasher:** Flashes merged ESP32-S3 firmware directly from the browser via `esp-web-tools`.
  - **Baseline & Incident Reports:** Save/export/compare JSON baselines and export HTML incident reports or CSV event logs.

## Repository Structure

```text
.
├── index.html                    # Main web interface
├── style.css                     # Interface styling
├── app.js                        # Web Serial, demo simulator, baseline & report logic
├── manifest.json                 # ESP Web Tools firmware manifest
├── DeauthFinder_v2.ino.merged.bin# Merged ESP32-S3 firmware binary
├── netlify.toml                  # Netlify static deployment config
