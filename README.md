# NetSentinel Pi: Raspberry Pi 4 Home SOC & DNS Threat Shield

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)
[![Google Cloud WAF: 5 Pillars Verified](https://img.shields.io/badge/Google_Cloud_WAF-5_Pillars_Verified-brightgreen.svg)](https://cloud.google.com/architecture/framework)
[![Hardware: Raspberry Pi 4 | 1920x720 Touch Kiosk](https://img.shields.io/badge/Hardware-Raspberry_Pi_4_%7C_1920x720_Touch-1A73E8.svg)](#quick-start-guide)
[![AI Triage: Gemini 3.8 Flash | 4 Carbon](https://img.shields.io/badge/Gemini_AI-3.8_Flash_%7C_4_Carbon_(Optional)-9334E6.svg)](#key-innovations-in-netsentinel)
[![Accessibility: Revised Section 508 | WCAG 2.1 AA](https://img.shields.io/badge/Accessibility-Section_508_%7C_WCAG_2.1_AA-1A73E8.svg)](#google-cloud-waf--compliance-traceability-summary)
[![SecOps-MCP: AST & Security Verified](https://img.shields.io/badge/Security-AST_%26_SSRF_Guard_Verified-brightgreen.svg)](#google-cloud-waf--compliance-traceability-summary)

**NetSentinel Pi** is a self-contained, production-hardened **Home Security Operations Center (SOC) & DNS Threat Shield** engineered for the **Raspberry Pi 4** paired with a **ROADOM 10.25" 1920x720 capacitive touchscreen**. Built in alignment with the **Google Cloud Well-Architected Framework (WAF)**, **US Federal Revised Section 508 (WCAG 2.1 Level AA)** accessibility standards, and **Zero-Trust defense-in-depth** principles, NetSentinel turns an Ethernet-connected Pi 4 into a dedicated LAN DNS sinkhole, lateral-movement honeypot, and real-time touch command console.

By unifying **AdGuard Home** (encrypted DNS-over-HTTPS upstreams and 5 auto-updating threat blocklists) with an asynchronous **Python FastAPI Threat Engine**, **SQLite WAL persistence**, **LAN Canary decoy traps**, an **ARP rogue-device watchdog**, **SSRF-safe ThreatFox/GeoIP enrichment**, and optional **Gemini AI plain-English threat triage**, homeowners gain enterprise-grade visibility and 1-tap containment (Permanent Block, Allowlist, 5-Minute Shield Pause, and Per-Client DNS Quarantine) with zero cloud lock-in and zero-touch SD card provisioning.

---

## Key Innovations in NetSentinel

1. **AdGuard Home DNS Threat Sinkhole & Encrypted DoH Resolution**:
   * **5 Curated Auto-Updating Threat Feeds**: Enforces `URLhaus Malicious URL Blocklist`, `Phishing Army Extended`, `HaGeZi Threat Intelligence Feeds (TIF)`, `OISD Basic Blocklist`, and `NoCoin Cryptojacking Filter` refreshed every 12 hours, alongside AdGuard SafeBrowsing, DNSSEC validation, `refuse_any: true`, and 60 req/s per-client rate limiting.
   * **Encrypted Parallel DoH Upstreams**: Forwards clean DNS queries over HTTPS to Cloudflare Security (`https://security.cloudflare-dns.com/dns-query`, `1.1.1.2`) and Quad9 (`https://dns.quad9.net/dns-query`, `9.9.9.9`) in parallel mode with a 1-second fastest-response timeout, preventing plaintext ISP DNS snooping.
   * **Loopback-Only Control Plane**: Binds AdGuard Home's REST API exclusively to `127.0.0.1:3000` with per-install bcrypt credentials (`auth_attempts: 5`, 15-minute lockout) so administrative controls are never exposed to untrusted LAN hosts.

2. **Zero-False-Positive Async LAN Canary Traps & ARP Rogue Watchdog**:
   * **4 Low-Interaction TCP Decoys (`backend/app/canary.py`)**: Listens on LAN TCP ports `:2222` (OpenSSH banner), `:2323` (RouterOS Telnet prompt), `:8088` (IP-Camera HTTP 401 Basic Auth), and `:4450` (SMB decoy). Any unauthorized lateral port scan or credential probe captures up to 512 bytes (sanitized to 180 ASCII characters under a 2.5s timeout) and immediately broadcasts a `CRITICAL` intrusion alert.
   * **Layer-2 ARP & Rogue Device Discovery (`backend/app/arp_watchdog.py`)**: Polls Linux `/proc/net/arp` and `ip -4 neigh show` every 15 seconds without spawning a shell (`shell=False`), enriches MAC addresses via a built-in OUI vendor catalog, resolves hostnames via bounded 1.5s reverse DNS, auto-trusts initial baseline devices on first boot, and raises `HIGH` alerts on unrecognized MAC joins or IP-to-MAC spoofing conflicts.

3. **SSRF-Guarded Threat Intelligence & Optional Gemini AI Threat Triage**:
   * **Live IOC & GeoIP Enrichment (`backend/app/threat_intel.py`)**: On tap, enriches domains and globally routable IPs against **ThreatFox (`threatfox-api.abuse.ch/api/v1/`)**, **GeoIP (`ipwho.is`)**, and optional **AbuseIPDB v2**, caching payloads for 6 hours (`21600s`) in SQLite `intel_cache`. A strict `is_public_ip()` SSRF guard blocks RFC1918, loopback, link-local (`169.254.169.254`), multicast, and reserved ranges from external lookup.
   * **Prompt-Injection-Hardened Gemini Triage (`backend/app/gemini_triage.py`)**: Uses the unified `google-genai` SDK defaulting to `GEMINI_MODEL_ID=gemini-3.8-flash` (with full support for `gemini-4-carbon`) and a startup `validate_gemini_model_id()` guard that rejects deprecated legacy model generations. Sanitizes all untrusted network telemetry, enforces strict JSON output (`summary` + `recommended_action`) under a 15s bounded timeout, and remains cleanly disabled when `GEMINI_API_KEY` is unset.

4. **ROADOM 10.25" 1920x720 Capacitive Touch Kiosk UI**:
   * **Pre-Built Zero-Node Frontend (`frontend/dist/`)**: Built with React 18 and Vite 8 and served directly by FastAPI on `127.0.0.1:8080`, eliminating Node.js runtime overhead on the Pi 4. Launched by `launch-kiosk.sh` in Chromium `--kiosk --window-size=1920,720 --touch-events=enabled` with X11 `unclutter` / DPMS suppression and Wayland `labwc` autostart support.
   * **Pantheon Light-Default + Dark SOC Dual Theme & 1-Tap Containment**: Features a 3-column widescreen SOC layout (KPI cards + 24-hour hourly sparkline + touch filters, Live Threat & Alert Stream, and LAN Device Watchlist) fed by an auto-reconnecting WebSocket (`/ws/live`). Tap any alert or device to open touch drawers for ThreatFox/GeoIP inspection, Gemini explanation, **Block Forever** (`||domain^`), **Allowlist** (`@@||domain^`), **Quarantine Device DNS** (`disallowed_clients`), **Acknowledge**, or **5-Minute Shield Pause**.

5. **Zero-Touch SD Card Provisioning, Defense-in-Depth & WAF Governance**:
   * **One-Command Windows SD Card Staging (`pi-setup/deploy-to-sdcard.ps1`)**: Auto-detects the Raspberry Pi OS FAT32 `bootfs` partition, builds `frontend/dist`, normalizes LF line endings, copies the bundle to `bootfs/netsentinel/`, and optionally injects a self-cleaning `cmdline.txt` `systemd.run` first-boot hook (`firstrun-netsentinel.sh` -> `install.sh`).
   * **Hardened Authentication, Secrets & Persistence**: Generates a unique 256-bit `NETSENTINEL_API_TOKEN` and random AdGuard password into `chmod 600 /etc/netsentinel/.env`; authenticates mutating endpoints via constant-time `hmac.compare_digest` against either `Authorization: Bearer` or a loopback-issued `HttpOnly; SameSite=Strict` HMAC-SHA256 kiosk cookie (`netsentinel_session`); stores all state in strictly parameterized SQLite WAL (`/var/lib/netsentinel/netsentinel.db`); and runs `netsentinel.service` with `NoNewPrivileges=true` and `PrivateTmp=true`.

---

## Architectural Blueprints

### 1. High-Level Reference Architecture (Retina `@2x`)

![NetSentinel Pi High-Level Reference Architecture](./documentation/images/high-level-architecture.png)

### 2. Simplified Iconography High-Level Architecture (`1920x1080`)

![NetSentinel Pi Simplified Iconography High-Level Architecture](./documentation/images/simplified-icon-architecture.png)

### 3. End-to-End Data Flow & Normalization Topology (Retina `@2x`)

![NetSentinel Pi End-to-End Data Flow and Normalization Topology](./documentation/images/data-flow-topology.png)

### 4. Simplified Iconography Data Flow & Normalization (`1920x1080`)

![NetSentinel Pi Simplified Iconography Data Flow and Normalization](./documentation/images/simplified-data-flow-topology.png)

### Complete Architecture Diagram Reference Catalog

All four architectural blueprints adhere strictly to the `google-detailed-architecture-diagram` 4-Diagram Suite standard: Retina `@2x` PNGs with tightly optimized bottom whitespace for deep-dive technical reference diagrams, `1920x1080` (`16:9` Full HD) slide-ready PNGs for iconography diagrams, official Google Cloud SVG iconography, zero emojis, orthogonal gutter routing, and zero DOM bounding-box overlaps:

| Figure | Diagram Title & Operational Scope | High-Resolution Image | Source Vector HTML |
| :--- | :--- | :--- | :--- |
| **FIG-01** | **Master High-Level Reference Architecture (`5720x3040` `@2x`)**: End-to-end Home LAN, Raspberry Pi 4 appliance boundary, AdGuard Home sinkhole, FastAPI Threat Engine, SQLite WAL store, ROADOM 10.25" 1920x720 kiosk, DoH upstreams, ThreatFox/GeoIP, Gemini AI, and SD provisioning. | [View PNG](./documentation/images/high-level-architecture.png) | [Source HTML](./documentation/HTML/src_html/high-level-architecture.html) |
| **FIG-02** | **Simplified Iconography High-Level Architecture (`1920x1080`)**: Executive slide-ready iconography topology illustrating all NetSentinel services, boundaries, and 9 numbered data/control flows without dense text. | [View PNG](./documentation/images/simplified-icon-architecture.png) | [Source HTML](./documentation/HTML/src_html/simplified-icon-architecture.html) |
| **FIG-03** | **End-to-End Data Flow & Normalization Topology (`3840x2160` `@2x`)**: Detailed 5-stage telemetry pipeline from LAN DNS/Canary/ARP capture through validation, SHA-256 deduplication, SQLite WAL storage, SSRF-guarded enrichment, WebSocket push, and 1-tap AdGuard enforcement. | [View PNG](./documentation/images/data-flow-topology.png) | [Source HTML](./documentation/HTML/src_html/data-flow-topology.html) |
| **FIG-04** | **Simplified Iconography Data Flow & Normalization (`1920x1080`)**: Executive slide-ready 5-stage iconography data lineage showing source ingest, normalization, ThreatFox/Gemini enrichment, and active kiosk enforcement feedback loop. | [View PNG](./documentation/images/simplified-data-flow-topology.png) | [Source HTML](./documentation/HTML/src_html/simplified-data-flow-topology.html) |

---

## Executive Deliverables & Documentation Hub

| Document | Purpose & Description | Primary Formats |
| :--- | :--- | :--- |
| [**Master Repository Overview**](./README.md) | Executive overview, 4-Diagram Suite blueprints, multi-path deployment guide, and WAF traceability summary. | [Markdown](./README.md) |
| [**Environment Configuration Template**](./.env.example) | Complete reference of runtime bindings, canary ports, polling intervals, AdGuard API settings, and optional Gemini / AbuseIPDB keys. | [Env Template](./.env.example) |
| [**Windows SD Card Deployment Script**](./pi-setup/deploy-to-sdcard.ps1) | Automated PowerShell script that builds the React UI, stages `bootfs/netsentinel/`, normalizes LF line endings, and enables unattended first-boot provisioning. | [PowerShell](./pi-setup/deploy-to-sdcard.ps1) |
| [**Idempotent Pi 4 Installer & First-Boot Hook**](./pi-setup/install.sh) | Unattended Debian Bookworm installer for AdGuard Home ARM64, per-install secrets, Python venv, systemd units, and Chromium kiosk autostart. | [Bash (`install.sh`)](./pi-setup/install.sh) · [First-Boot Wrapper](./pi-setup/firstrun-netsentinel.sh) |
| [**AdGuard Home Hardened Template**](./pi-setup/AdGuardHome.yaml.tmpl) | Pre-configured DNS sinkhole policy with 5 threat blocklists, DNSSEC, parallel Cloudflare/Quad9 DoH, and loopback-only bcrypt Control API. | [YAML Template](./pi-setup/AdGuardHome.yaml.tmpl) |
| [**ROADOM 10.25" 1920x720 Display & Kiosk Config**](./pi-setup/launch-kiosk.sh) | Full-screen Chromium touch kiosk launcher, XDG desktop autostart entry, systemd unit, and optional `config.txt` HDMI CVT hint. | [Kiosk Script](./pi-setup/launch-kiosk.sh) · [Display Snippet](./pi-setup/config-1920x720-snippet.txt) · [Systemd Unit](./pi-setup/netsentinel.service) |
| [**Automated Security & API Test Suite**](./backend/tests/test_api.py) | Pytest verification covering legacy Gemini model guardrails, SSRF `is_public_ip()` checks, ARP parsers, SQLite WAL persistence, Canary hits, and HMAC/Bearer auth. | [Python (`pytest`)](./backend/tests/test_api.py) |

---

## Quick Start Guide

### Option A: SD Card Zero-Touch Deployment (Recommended)

Flash **Raspberry Pi OS Desktop (64-bit, Bookworm)** onto a microSD card using Raspberry Pi Imager (keep the SD card plugged into your Windows PC), then run:

```powershell
# 1. Stage pre-built NetSentinel bundle onto the Pi OS FAT32 bootfs partition with unattended first-boot enabled
.\pi-setup\deploy-to-sdcard.ps1 -EnableAutoFirstBoot

# (Optional) Specify the SD card drive letter explicitly if multiple removable drives are attached
.\pi-setup\deploy-to-sdcard.ps1 -DriveLetter F -EnableAutoFirstBoot
```

1. Safely eject the microSD card, insert it into your **Raspberry Pi 4** connected via **Ethernet** and the **ROADOM 10.25" 1920x720 HDMI + USB touch screen**, and power on.
2. On first boot, `firstrun-netsentinel.sh` automatically strips its `cmdline.txt` hook (preventing boot loops), runs `install.sh` (~2–3 minutes, logged to `bootfs/netsentinel/install.log`), reboots once, and opens the full-screen **1920x720 NetSentinel Touch SOC**.
3. Point your home router's **DHCP Primary DNS** (or individual test devices) to the Pi 4 IP address shown in the top bar (`DNS: <Pi-IP>`).

---

### Option B: Direct Raspberry Pi 4 SSH / Terminal Installation

If your Raspberry Pi 4 is already booted on the network, clone the repository (or stage it manually onto `/boot/firmware/netsentinel`) and run the idempotent installer:

```bash
# 1. Run the idempotent Pi 4 installer (frees port 53, installs AdGuard Home + FastAPI + Kiosk autostart)
sudo bash /boot/firmware/netsentinel/pi-setup/install.sh

# 2. (Optional) Enable Gemini AI Threat Triage or AbuseIPDB enrichment
sudo nano /etc/netsentinel/.env
# Set GEMINI_API_KEY=<your-key> (defaults to GEMINI_MODEL_ID=gemini-3.8-flash)
# Set ABUSEIPDB_API_KEY=<your-key>
sudo systemctl restart netsentinel.service

# 3. Verify live service health & structured JSON logs
curl -fsS http://127.0.0.1:8080/api/health
journalctl -u netsentinel.service -f
```

> **Note on ROADOM 10.25" Display**: Raspberry Pi OS Bookworm KMS normally auto-negotiates `1920x720` via HDMI EDID. If your panel does not automatically lock to `1920x720`, append the uncommented lines from [pi-setup/config-1920x720-snippet.txt](./pi-setup/config-1920x720-snippet.txt) to `/boot/firmware/config.txt` and reboot.

---

### Option C: Local Development & Automated Security / Test Verification

Run the FastAPI backend, React 18 frontend build, unit/security test suite, and Google Cloud WAF compliance scanners locally on any workstation:

```powershell
# 1. Run backend automated security, SSRF, ARP parser, Canary & API auth tests
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
pytest -v

# 2. Build the pre-compiled React 18 + Vite 8 touch kiosk frontend
cd ..\frontend
npm install
npm run build

# 3. Run the FastAPI server locally (serves API + WebSocket + built UI on http://127.0.0.1:8080)
cd ..\backend
uvicorn app.main:app --host 127.0.0.1 --port 8080
```

```bash
# 4. Run automated WAF AST security scan & Enterprise README + 4-Diagram verification
python3 ~/.gemini/config/skills/google-arch/scripts/waf_ast_compliance_scan.py .
python3 ~/.gemini/config/skills/google-arch/scripts/verify_enterprise_readme.py .
```

---

## Google Cloud WAF & Compliance Traceability Summary

| WAF Pillar / Domain | Requirement IDs | Core Architectural Requirements | NetSentinel Pi Native Implementation | Status |
| :--- | :--- | :--- | :--- | :--- |
| **Operational Excellence** | WAF-OPS-1 – OPS-4 | Structured observability, idempotent zero-touch provisioning, automated health & diagram verification | Structured JSON logging (`journald`), idempotent `install.sh` + self-cleaning `firstrun-netsentinel.sh`, `/api/health` readiness endpoint, automated `pytest` + 4-Diagram validation suite. | **Fully Satisfied** |
| **Security, Privacy & Compliance** | WAF-SEC-1 – SEC-6 | Zero-trust local control plane, SSRF prevention, parameterized SQL, zero hardcoded secrets, prompt-injection defense | Loopback-only control plane (`127.0.0.1:3000` & `:8080`), HMAC-SHA256 `HttpOnly; SameSite=Strict` kiosk cookie + Bearer token (`hmac.compare_digest`), `is_public_ip()` SSRF guard, parameterized SQLite, `chmod 600 .env`, `NoNewPrivileges=true` systemd unit, zero `shell=True`. | **Fully Satisfied** |
| **Reliability** | WAF-REL-1 – REL-4 | Bounded outbound/socket timeouts, resilient state persistence, graceful degradation when optional feeds are offline | Bounded timeouts across `httpx` (5s/6s), asyncio Canary reads (2.5s), rDNS (1.5s), WebSocket sends (2.0s), and Gemini executor (15s); SQLite WAL concurrency; auto-reconnecting WebSocket + 20s poll fallback. | **Fully Satisfied** |
| **Cost Optimization** | WAF-COST-1 – COST-3 | Right-sized current-generation Gemini model tiering, response caching, zero mandatory cloud runtime spend | Optional `gemini-3.8-flash` default (supports `gemini-4-carbon`) with `validate_gemini_model_id()` blocking deprecated legacy generations; 6-hour SQLite `intel_cache`; runs 100% free locally when API keys are omitted. | **Fully Satisfied** |
| **Performance & Accessibility** | WAF-PERF-1 / SEC-508 | Low-footprint ARM64 execution, touch-ergonomic 1920x720 Pantheon dual-theme UI, WCAG 2.1 AA / Section 508 | Pre-compiled static React 18 SPA served by FastAPI (zero Node.js on Pi), 4 MB optimistic AdGuard DNS cache, Pantheon Light-default + Dark SOC theme toggle, accessible ARIA dialogs/labels, and zero-emoji vector diagrams. | **Fully Satisfied** |

---

## Repository Structure

```text
netsentinel-pi/
├── README.md                                           # Enterprise README, 4-Diagram Suite, Quick Start & WAF traceability
├── .env.example                                        # Documented environment variable template (copied to /etc/netsentinel/.env)
├── .gitignore                                          # Excludes virtualenvs, node_modules, SQLite DBs & local .env secrets
├── backend/
│   ├── pyproject.toml                                  # Python package & pytest configuration
│   ├── requirements.txt                                # FastAPI, Uvicorn, httpx, Pydantic, google-genai, pytest dependencies
│   ├── app/
│   │   ├── __init__.py                                 # Package marker
│   │   ├── main.py                                     # FastAPI app, REST/WS routes, SPA static hosting, DNS & ARP poll loops
│   │   ├── config.py                                   # Environment settings loader & legacy Gemini model guard
│   │   ├── security.py                                 # HMAC kiosk session cookie, Bearer auth, regex & is_public_ip() SSRF guard
│   │   ├── database.py                                 # Thread-safe parameterized SQLite WAL store (threats, devices, intel_cache, kv_state)
│   │   ├── adguard_client.py                           # Async AdGuard Home REST API client, threat classifier & client quarantine
│   │   ├── canary.py                                   # Async TCP LAN Canary honeypots (:2222 SSH, :2323 Telnet, :8088 HTTP, :4450 SMB)
│   │   ├── arp_watchdog.py                             # Shell-free Linux /proc/net/arp & ip neigh parser, OUI vendor lookup & rDNS
│   │   ├── threat_intel.py                             # SSRF-safe ThreatFox IOC, GeoIP (ipwho.is) & optional AbuseIPDB enricher
│   │   └── gemini_triage.py                            # Optional google-genai SDK plain-English threat triage (gemini-3.8-flash)
│   └── tests/
│       └── test_api.py                                 # Automated pytest suite for model guards, SSRF, ARP parsers, Canaries & API auth
├── frontend/
│   ├── index.html                                      # HTML entry shell for the 1920x720 ROADOM touch console
│   ├── package.json                                    # React 18 & Vite 8 build manifest
│   ├── vite.config.js                                  # Vite production build & dev proxy configuration
│   ├── dist/                                           # Pre-compiled production SPA assets served directly by FastAPI on the Pi
│   └── src/
│       ├── main.jsx                                    # React 18 DOM bootstrap
│       ├── api.js                                      # Same-origin cookie fetch client & auto-reconnecting /ws/live socket helper
│       ├── App.jsx                                     # 1920x720 touch SOC console, Threat/Device drawers, 1-tap actions & theme toggle
│       └── styles.css                                  # Pantheon Light-default & Dark SOC dual-theme responsive touch stylesheet
├── pi-setup/
│   ├── deploy-to-sdcard.ps1                            # Windows zero-touch FAT32 bootfs SD card staging & cmdline.txt hook script
│   ├── firstrun-netsentinel.sh                         # Self-cleaning first-boot systemd.run wrapper with bootfs install logging
│   ├── install.sh                                      # Idempotent Pi 4 installer (AdGuard Home, secrets, venv, systemd, kiosk)
│   ├── AdGuardHome.yaml.tmpl                           # Hardened AdGuard Home template (5 threat lists, parallel DoH, loopback API)
│   ├── netsentinel.service                             # Sandboxed systemd unit (NoNewPrivileges=true, PrivateTmp=true)
│   ├── launch-kiosk.sh                                 # Chromium --kiosk --window-size=1920,720 launcher with health-wait & unclutter
│   ├── netsentinel-kiosk.desktop                       # XDG desktop autostart entry for Raspberry Pi OS Desktop
│   └── config-1920x720-snippet.txt                     # Optional HDMI CVT override snippet for /boot/firmware/config.txt
└── documentation/
    ├── HTML/
    │   └── src_html/
    │       ├── high-level-architecture.html            # FIG-01 source 2860x1520 HTML/SVG Detailed Reference Architecture
    │       ├── simplified-icon-architecture.html       # FIG-02 source 1920x1080 HTML/SVG Iconography High-Level Architecture
    │       ├── data-flow-topology.html                 # FIG-03 source 1920x1080 HTML/SVG Detailed End-to-End Data Flow
    │       └── simplified-data-flow-topology.html      # FIG-04 source 1920x1080 HTML/SVG Iconography Data Flow & Normalization
    └── images/
        ├── high-level-architecture.png                 # FIG-01 rendered Retina @2x (5720x3040) PNG Reference Architecture
        ├── simplified-icon-architecture.png            # FIG-02 rendered 1920x1080 PNG Iconography Architecture
        ├── data-flow-topology.png                      # FIG-03 rendered Retina @2x (3840x2160) PNG Detailed Data Flow
        └── simplified-data-flow-topology.png           # FIG-04 rendered 1920x1080 PNG Iconography Data Flow
```

---

## Authors & Maintainers

* **Author & Maintainer**: **Rob Higareda** — Independent Personal Open-Source Project (`https://github.com/robhigareda/netsentinel-pi`)
* **Disclaimer**: NetSentinel Pi is a **100% personal open-source project** and is **not** an official Google product, nor is it owned by, endorsed by, or affiliated with Google LLC.

---

## License

Copyright 2026 Rob Higareda.

Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License. You may obtain a copy of the License at

```text
http://www.apache.org/licenses/LICENSE-2.0
```

Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the [LICENSE](./LICENSE) file for the specific language governing permissions and limitations under the License.
