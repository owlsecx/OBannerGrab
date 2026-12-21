#!/usr/bin/env python3
# ╔══════════════════════════════════════════════════════════════════════════╗
#  Tool      : OBannerGrab — Service Banner & Version Probe
#  Category  : ORecon
#  Purpose   : Multi-threaded banner grabbing with active service probing,
#              SSL/TLS fingerprinting, CVE hints, port-range parsing,
#              CIDR target expansion, real-time progress, and full export
#  Developer : khaled.s.haddad
#  Website   : owlsec.org
#  Version   : v1.0
#  Year      : 2026
# ╠══════════════════════════════════════════════════════════════════════════╣
#  Requires  : Python 3.8+  ·  stdlib only
#  Platform  : Debian/Linux, macOS, Windows
#  AUTHORISED SECURITY TESTING USE ONLY
# ╚══════════════════════════════════════════════════════════════════════════╝

from .entry_point import main
