<h1 align="center">🦉 OBannerGrab</h1>

<p align="center"><b>Service Banner & Version Probe</b><br/>
Multi-threaded probing · SSL/TLS fingerprinting · CIDR expansion · CVE hints · GUI + command line · scan comparison</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-ORecon-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.9%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OBannerGrab/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Probe only hosts you own or have explicit written permission to test. Unauthorised use is illegal.

## 📌 Overview

OBannerGrab is a multi-threaded service banner and version probe for reconnaissance on authorised targets. It performs active service probing with SSL/TLS fingerprinting, expands CIDR targets and port ranges, and surfaces CVE hints based on identified banners. It runs as a window with live progress or fully from the command line, and compares a scan with an earlier one to show what changed.

## ✨ Features

- Multi-threaded banner grabbing with active service probing
- **Window and command line** — the same engine behind both; the command line needs no desktop
- **TLS certificate details** — names, issuer, validity, key, signature, SHA-256
- **Deep TLS check** — is the certificate trusted, and which protocol versions are accepted
- **Risk hints** with severity — known CVEs from version banners; expired, self-signed, weak or
  wrong-name certificates; outdated protocols
- **Compare two scans** — newly open, closed and changed ports, replaced certificates, new risks
- CIDR, range, host-file and stdin targets; port ranges and presets
- **Reports** — HTML (one self-contained page, light and dark), JSON, CSV, TXT, Markdown
- Exit codes for automation (`--fail-on`, `--baseline`)

## ⚙️ Requirements

- **Linux** and **Python 3.9+**, standard library only
- For the window: a desktop session and `tkinter` (on some distributions the `python3-tk` package)

## 📥 Install

```bash
git clone https://github.com/owlsecx/OBannerGrab.git
cd OBannerGrab
pip install .          # installs the `OBannerGrab` command
# or run it without installing:
python3 -m obannergrab
```

## 🚀 Usage

```bash
OBannerGrab                                              # open the window
OBannerGrab 192.168.1.10                                 # scan the default ports
OBannerGrab 10.0.0.0/24 -p 22,80,443 -o scan.html        # report format from the file name
OBannerGrab example.com --preset web --tls-deep          # certificate trust and protocols
OBannerGrab -i hosts.txt -p 1-1024 -o today.json         # targets from a file

OBannerGrab --compare last-week.json today.json          # what changed between two scans
OBannerGrab 10.0.0.5 --baseline last-week.json           # scan now and compare
OBannerGrab 10.0.0.5 --fail-on high                      # exit code 3 on a high risk

OBannerGrab --smoke-test                                 # offline checks
OBannerGrab --help
```

| Exit code | Meaning |
|---|---|
| 0 | finished |
| 1 | error, e.g. no target could be resolved |
| 2 | wrong command line |
| 3 | `--fail-on` was reached, or a comparison found newly open ports or new risks |
| 130 | stopped with Ctrl+C; the results so far are still reported |

Risk hints are read from banners and certificates. Distributions often fix a flaw without
changing the version number, so confirm a hint before acting on it.

## 🗂️ Project layout

A Python package (`obannergrab/`): `constants`, `targets`, `probe` (banners),
`tls` (certificates), `scanner` (engine), `report` (exports and comparison), `progress`, `gui`, `cli`, `deps` and `entry_point`.

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OBannerGrab/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
