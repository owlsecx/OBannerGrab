from .deps import os

# ══════════════════════════════════════════════════════════════════════════
#  PALETTE & TYPOGRAPHY
# ══════════════════════════════════════════════════════════════════════════
BG     = "#0d1117"
SB     = "#161b22"
SB2    = "#1c2128"
BORDER = "#30363d"
BORDER2= "#21262d"
CY     = "#39c5cf"
CY2    = "#1f6feb"
MG     = "#c678dd"
GR     = "#3fb950"
RD     = "#f85149"
YL     = "#e3b341"
OR     = "#d29922"
DM     = "#8b949e"
WH     = "#e6edf3"
PINK   = "#ff7b72"

FONT_MONO  = ("Consolas", 10)
FONT_S     = ("Consolas", 9)
FONT_BOLD  = ("Consolas", 10, "bold")
FONT_SMALL = ("Consolas", 8)
FONT_TITLE = ("Consolas", 20, "bold")
FONT_STAT  = ("Consolas", 15, "bold")
FONT_BIG   = ("Consolas", 26, "bold")

# ══════════════════════════════════════════════════════════════════════════
#  META
# ══════════════════════════════════════════════════════════════════════════
TOOL_NAME = "OBannerGrab"
VERSION   = "1.0"
DEV       = "khaled.s.haddad"
SITE      = "owlsec.org"
YEAR      = "2026"
CATEGORY  = "ORecon"

# ══════════════════════════════════════════════════════════════════════════
#  DEFAULTS & CONSTANTS
# ══════════════════════════════════════════════════════════════════════════
MAX_THREADS     = 50
DEFAULT_TIMEOUT = 4.0
DEFAULT_PORTS   = "21,22,23,25,53,80,110,143,443,445,3306,3389,8080"
RECV_SIZE       = 4096

SSL_PORTS = {443, 465, 636, 990, 993, 995, 8443, 8883}

# Expanded service map
SERVICE_MAP = {
    20: "FTP-DATA", 21: "FTP",      22: "SSH",      23: "Telnet",
    25: "SMTP",     53: "DNS",      67: "DHCP",     69: "TFTP",
    79: "Finger",   80: "HTTP",     88: "Kerberos",  110: "POP3",
    111: "RPCBind", 119: "NNTP",    123: "NTP",      135: "MSRPC",
    137: "NetBIOS", 138: "NetBIOS", 139: "NetBIOS",  143: "IMAP",
    161: "SNMP",    162: "SNMPT",   179: "BGP",      194: "IRC",
    389: "LDAP",    443: "HTTPS",   445: "SMB",      465: "SMTPS",
    500: "IKE",     512: "rexec",   513: "rlogin",   514: "rsh",
    515: "LPD",     587: "SMTP",    631: "IPP",      636: "LDAPS",
    873: "rsync",   902: "VMware",  993: "IMAPS",    995: "POP3S",
    1080: "SOCKS",  1194: "OpenVPN",1433: "MSSQL",   1521: "Oracle",
    1723: "PPTP",   2049: "NFS",    2082: "cPanel",  2083: "cPanelS",
    2222: "SSH-ALT",2375: "Docker", 2376: "Docker",  3000: "Grafana",
    3128: "Squid",  3306: "MySQL",  3389: "RDP",     4369: "RabbitMQ",
    5000: "Flask",  5432: "PgSQL",  5672: "AMQP",    5900: "VNC",
    5985: "WinRM",  6379: "Redis",  6443: "K8sAPI",  7001: "WebLogic",
    8000: "HTTP",   8008: "HTTP",   8080: "HTTP-ALT",8443: "HTTPS-ALT",
    8888: "Jupyter",9000: "SonarQ", 9200: "Elastic", 9300: "Elastic",
    27017:"MongoDB",27018:"MongoDB",50070:"Hadoop",  51820:"WireGuard",
}

# Port presets
PORT_PRESETS = {
    "Top 20":   DEFAULT_PORTS,
    "Web":      "80,443,8000,8008,8080,8443,8888,9000",
    "Database": "1433,1521,3306,5432,6379,9200,27017,27018",
    "Remote":   "22,23,3389,5900,5985,2222",
    "Mail":     "25,110,143,465,587,993,995",
    "Full-100": ",".join(str(p) for p in sorted(SERVICE_MAP)),
    "1-1024":   "1-1024",
}

# CVE hint patterns: (banner_regex, cve_hint)
CVE_HINTS = [
    (r"OpenSSH_([34]\.|5\.[0-8])",  "⚠ Old OpenSSH — check for CVE-2016-0777"),
    (r"OpenSSH_7\.[0-6]",           "⚠ CVE-2018-15473 user enum possible"),
    (r"vsftpd 2\.3\.4",             "🔴 CVE-2011-2523 Backdoor!"),
    (r"ProFTPD 1\.[23]\.",          "⚠ CVE-2010-4221 stack overflow"),
    (r"Apache/2\.[0-3]\.",          "⚠ Old Apache — multiple CVEs"),
    (r"Apache/2\.4\.(0|[1-3][0-9])","⚠ Check CVE-2021-41773 / CVE-2021-42013"),
    (r"nginx/(0\.|1\.[0-9]\.)",     "⚠ Old nginx — check for CVEs"),
    (r"Microsoft-IIS/[567]\.",      "⚠ Legacy IIS — multiple CVEs"),
    (r"Postfix smtpd",              "ℹ Postfix — check STARTTLS stripping"),
    (r"MySQL 5\.[01]\.",            "⚠ EOL MySQL 5.x"),
    (r"Redis",                      "⚠ Redis — check auth and bind config"),
    (r"MongoDB",                    "⚠ MongoDB — check auth enforcement"),
    (r"ElasticSearch",              "⚠ Elastic — check cluster auth"),
    (r"SMB|Samba",                  "⚠ Check EternalBlue / PrintNightmare"),
    (r"OpenSSH_8\.[0-7]",           "⚠ Check CVE-2023-38408 / agent forwarding"),
    (r"Apache/2\.4\.(4[89]|5[0-3])","⚠ Check recent Apache 2.4.x advisories"),
    (r"nginx/1\.(1[0-9]|2[0-3])\.", "⚠ Older nginx 1.x — review security advisories"),
    (r"Exim 4\.(9[0-5]|8[0-9])",   "⚠ Old Exim — check CVE-2019-10149 era issues"),
    (r"Dropbear",                   "⚠ Dropbear — verify up-to-date build"),
    (r"Courier",                    "⚠ Courier MTA — review TLS/auth config"),
    (r"Dovecot",                    "ℹ Dovecot — verify auth & TLS settings"),
]

MAX_CIDR_HOSTS = 1024
SETTINGS_PATH = os.path.expanduser("~/.obannergrab_settings.json")
