# ucss-pack v0.2.0 (Ubuntu Multi-Scanner Pack)

A lightweight, **zero-Docker, zero-system-pollution, blue-TUI interactive** wrapper (`whiptail`/`dialog` with plain-text fallback) that lets you **choose** which of **Trivy**, **Syft + Grype**, and **OSV-Scanner** to install and run, normalizes their findings, collects **generic runtime kernel evidence**, and produces a **single-file 5-tab HTML report** with **SVG donut charts, collapsible host cards, inline diff, and exception tracking**.

> **Zero hardcoding**: The tool never hardcodes specific CVE IDs or kernel module names. It collects generic runtime state (`uname -r`, reboot-required status, full `lsmod`, Livepatch status, OS EOL) so it stays useful for future vulnerabilities.

---

## Features (Day 0 ～ Day 2)

- **Day 0 — Incremental Setup**
  - Auto-downloads official release binaries (`trivy`, `syft`, `grype`, `osv-scanner`) into `./bin/` with SHA256 checksum verification.
  - Checks upstream `releases/latest` and skips re-downloading when already up to date.
  - Centralizes vulnerability DB caches under `./cache/`.
- **Day 1 — Unified Scanning & Decision Report**
  - Single interactive entrypoint: **`./scanpack.sh`** (no flags required).
  - Supports **local host**, **collected offline directories** (Ubuntu/Debian/Rocky/Alpine + Python/Node lockfiles), and **Podman/Docker image archives (`.tar`)**.
  - Normalizes `UBUNTU-CVE-*` and `DEBIAN-CVE-*` prefixes to `CVE-*` for cross-tool consensus (`3/3`, `2/3`, `1/3`).
  - Generates a standalone, zero-build **4-layer `report.html`** + `findings.csv` + `summary.json` + `raw/`:
    1. Executive KPIs & traffic-light status cards (3-second verdict)
    2. Top 5 prioritized action plan (consensus × fixable × severity)
    3. Cross-tool consensus bar & blind-spot warnings (e.g., EOL discrepancies)
    4. Generic `lsmod` module search & filterable findings table
- **Day 2 — Operations & Safe Cleanup**
  - **Diff**: Compare any two `summary.json` snapshots to output `added / resolved / persisted` (`diff.html`, `diff.csv`).
  - **Exceptions**: Record accepted/reviewed items in `exceptions/ignore.json` with reason and expiry date (transparently counted and toggleable in the HTML report).
  - **Safe Cleanup**: Interactive per-category cleanup (`work/`, `reports/`, `cache/`) with size preview and `y/N` confirmation.
  - **Automation Ready**: Includes non-interactive `auto update | scan | diff` hook for Cron / Systemd Timer.

---

## Requirements

- Linux (`amd64`), Bash, `curl`, `tar`, `sha256sum`, `python3` (standard library only — zero pip dependencies)
- Recommended disk space: `~8 GiB` free for local DB caches (Trivy `~1.9G`, Grype `~4.1G`, OSV lockfile DBs `~253M`)
- Internet access for initial binary download, DB updates, and OSV-Scanner API queries on large OS SBOMs

---

## Quick Start

```bash
chmod +x scanpack.sh report_gen.py
./scanpack.sh
```

Follow the numbered menu:
1. Install / check updates for binaries & vulnerability DBs
2. Start a scan (offline folder / Podman `.tar` / local host)
3. List recent reports (`report.html` / `diff.html`)
4. Compare two scans (Day 2 Diff)
5. Manage exceptions (`exceptions/ignore.json`)
6. Safe cleanup (`work/` / `reports/` / `cache/`)

### Optional Cron Example (Day 2 Automation)

```cron
0 3 * * 1 /path/to/scanpack/scanpack.sh auto update >> /var/log/scanpack.log 2>&1
30 3 * * 1 /path/to/scanpack/scanpack.sh auto scan collected /path/to/collected trivy,grype,osv >> /var/log/scanpack.log 2>&1
```

---

## Limitations & Safety Notes

- Read-only assessment tool: does **not** automatically patch packages, unload kernel modules, or reboot hosts.
- Cannot eliminate zero-day advisory database lag; always update DBs before critical audits.
- Never commit `bin/`, `cache/`, `reports/`, `work/`, or live `exceptions/ignore.json` containing internal host data.

---

## License

MIT
