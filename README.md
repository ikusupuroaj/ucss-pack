# ucss-pack v0.2.3 (Ubuntu Multi-Scanner Pack)

A lightweight, **zero-Docker, zero-system-pollution, blue-TUI interactive** wrapper (`whiptail`/`dialog` kept on-screen via `--gauge`, plain-text fallback) that lets you **choose** which of **Trivy**, **Syft + Grype**, and **OSV-Scanner** to install and run, normalizes their findings, collects **generic runtime kernel evidence**, and produces a **single-file 5-tab HTML report** with **SVG donut charts, collapsible host cards, per-host diff (CVEs + package changes), and exception tracking**.

> **Zero hardcoding**: The tool never hardcodes specific CVE IDs or kernel module names. Works as any non-root user and from any clone directory.

## References

- Canonical Announcement: [Ubuntu Certified Security Scanner Program](https://canonical.com/blog/canonical-launches-the-ubuntu-certified-security-scanner-program)
- **Trivy**: [trivy.dev](https://trivy.dev/) / [GitHub](https://github.com/aquasecurity/trivy) — fast OS, container & lockfile scanning (`~1.9G` DB)
- **Syft + Grype**: [Syft](https://github.com/anchore/syft) / [Grype](https://github.com/anchore/grype) — standard SBOM, EPSS/Risk ranking & OpenVEX (`~4.1G` DB)
- **OSV-Scanner**: [Docs](https://google.github.io/osv-scanner/) / [GitHub](https://github.com/google/osv-scanner) — Python/Node lockfiles & guided remediation (`~253M` PyPI/npm DB)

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
  - Generates a standalone, zero-build **5-tab `report.html`** + `findings.csv` + `summary.json` + `tool_versions.json` + `raw/`:
    1. Executive KPIs, traffic-light status cards & per-engine breakdown (`Trivy` / `Grype` / `OSV-Scanner`)
    2. Top 6 prioritized action plan (consensus × fixable × severity) & per-host collapsible cards with per-engine counts
    3. Installed scanner engine versions (also shown in TUI), cross-tool consensus bar & blind-spot warnings
    4. Generic `lsmod` module search & engine-filterable findings table (`全部` | `Trivy` | `Grype` | `OSV` | `三工具共識`)
- **Day 2 — Operations & Safe Cleanup**
  - **Slim HTML & Lazy-Loaded Diff**: `report.html` stays lightweight by omitting the full `summary.json` blob and lazy-loading `./summary.json` + baseline `../<dir>/summary.json` on demand in the **與上次比較** tab (with per-engine diff filtering and offline file picker), alongside the non-interactive `auto diff` CLI (`diff.html`, `diff.csv`).
  - **Exceptions**: Record accepted/reviewed items in `exceptions/ignore.json` with reason and expiry date (transparently counted and toggleable in the HTML report).
  - **Safe Cleanup**: Interactive per-category cleanup (`work/`, `reports/`, `cache/`) with size preview and `y/N` confirmation (`collected/` and `images/` are preserved).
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

Follow the startup welcome screen and the 6-item blue TUI menu:
1. Install / update selected tools & DBs (skips downloading if already latest)
2. Start a scan (guards against missing tools; defaults to `collected/` for folders and `images/` for `.tar` archives)
3. List recent reports (`report.html` / `diff.html`)
4. Launch temporary HTTP preview inside the blue TUI (customizable port, default `18473`, with `ufw` & SSH tunnel reminder)
5. Manage exceptions (`exceptions/ignore.json`)
6. Safe cleanup (`work/` / `reports/` / `cache/`, keeping `collected/` and `images/` untouched)
0. Exit

### Optional Cron Example (Day 2 Automation)

```cron
0 3 * * 1 /path/to/scanpack/scanpack.sh auto update >> /var/log/scanpack.log 2>&1
30 3 * * 1 /path/to/scanpack/scanpack.sh auto scan collected /path/to/collected trivy,grype,osv >> /var/log/scanpack.log 2>&1
```

---

## Limitations & Safety Notes

- Read-only assessment tool: does **not** automatically patch packages, unload kernel modules, or reboot hosts.
- Cannot eliminate zero-day advisory database lag; always update DBs before critical audits.
- Never commit `bin/`, `cache/`, `reports/`, `work/`, `collected/`, `images/`, or live `exceptions/ignore.json` containing internal host data.

---

## License

MIT
