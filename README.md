<h1 align="center">🦉 OBannerGrab</h1>

<p align="center"><b>Service Banner & Version Probe</b><br/>
Multi-threaded probing · SSL/TLS fingerprinting · CIDR expansion · CVE hints · GUI · CSV/JSON/TXT/HTML</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-ORecon-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center"><a href="https://owlsec.org"><b>owlsec.org</b></a></p>

---

> ⚠️ **AUTHORISED USE ONLY** — Probe only hosts you own or have explicit written permission to test. Unauthorised use is illegal.

## 📌 Overview

OBannerGrab is a multi-threaded service banner and version probe for reconnaissance on authorised targets. It performs active service probing with SSL/TLS fingerprinting, expands CIDR targets and port ranges, and surfaces CVE hints based on identified banners. A graphical interface shows live progress and results export to CSV, JSON, TXT and HTML.

## ✨ Features

- Multi-threaded banner grabbing with active service probing
- SSL/TLS fingerprinting on encrypted ports
- CIDR target expansion and flexible port-range parsing
- Product/version fingerprinting with CVE/risk hints
- Real-time progress display in a GUI
- Export results to CSV, JSON, TXT and HTML

## ⚙️ Requirements

- **Linux** with a desktop session (GUI)
- **Python 3.8+** with `tkinter` (standard library; on some distributions install the `python3-tk` package)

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
OBannerGrab                 # open the GUI
OBannerGrab --smoke-test    # offline parser/fingerprint checks
OBannerGrab --version
OBannerGrab --help

# without installing:
python3 -m obannergrab --help
```

## 🗂️ Project layout

A Python package (`obannergrab/`): `deps`, `constants`, `targets`, `probe`, `progress`, `gui` and `entry_point`.

## 📦 Part of OwlSec Toolkit

275+ original security and privacy tools — [owlsec.org](https://owlsec.org).

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC — [GNU GPL-3.0](LICENSE).
