# Menu Toolkit

A menu-driven, cross-platform (Windows / Linux / macOS) command-line toolkit
for everyday network, system, and security tasks, built with Python and
[Typer](https://typer.tiangolo.com/).

```
Enter Number Item:
 >> 1. network menu (24)
 >> 2. system menu (5)
 >> 3. security menu (14)
 > 00. exit
```

## Features

39 tools across three menus:

### Network (24)
ping · port scan · whois · http headers · ssl checker · dns lookup ·
speed test · ping sweep · wi-fi info · packet sniffer (educational) ·
tcp check · network monitor · http file server · ip blacklist check ·
website status monitor · port forward checker · local network info ·
domain expiry checker · full dns records · robots.txt / sitemap viewer ·
lan file/message transfer · email records (SPF/DKIM/DMARC) · file
download (resume) · mtu finder

### System (5)
system info · process viewer · open connections · disk usage · usb
devices (list / inspect)

### Security (14)
encrypt / decrypt · hash generator · password tool · security audit ·
url safety checker · hosts file checker · email header analyzer ·
startup programs viewer · token / key generator · 2FA code generator
(TOTP) · username osint · phone osint · website osint · email osint

## Requirements

- Python 3.10+ (the menu uses `match`/`case`, added in 3.10)
- Dependencies in `requirements.txt`: `typer`, `psutil`, `cryptography`

## Installation

```bash
git clone https://github.com/sudo-root-750/Menu-Toolkit.git
cd Menu-Toolkit
pip install -r requirements.txt
```

## Usage

```bash
python main.py
```

Navigate the numbered menus; `0` goes back one level, `00` exits from
anywhere.

## Project structure

```
Menu-Toolkit/
├── main.py              # menu loop and tool dispatch
├── requirements.txt
├── network/              # 24 network tools + shared helpers (common.py, dns_client.py)
├── system/                # 5 system tools
└── security/              # 14 security tools
```

## Platform notes

Windows, Linux and macOS are all supported; tools that need an OS-specific
command (e.g. `wifi_info`, `mtu_finder`, `network_monitor`) branch
internally on the detected platform. A few features (packet capture, some
wifi details) need the program to run with elevated/administrator
privileges to see full results.

## Disclaimer

These tools are for learning, diagnostics, and testing systems and
networks you own or are authorized to assess. `packet_sniffer` in
particular only captures traffic for inspection and is meant for
educational use on your own network — do not use any tool here against a
network or system without permission.

## Contributing

Issues and pull requests are welcome. Please keep new tools consistent
with the existing style: a single `menu()`-style entry function per file,
imported into `main.py` and added to the relevant menu.

## License

No license file is included yet. Until one is added, all rights are
reserved by the author — open an issue if you'd like to use this code and
need clarification on terms.
