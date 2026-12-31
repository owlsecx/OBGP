<h1 align="center">🦉 OBGP</h1>

<p align="center"><b>Offline BGP Route &amp; RPKI Analyzer</b><br/>
bogons · MOAS · RPKI/ROA validation · AS-path &amp; communities · hijack scoring</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-ONet-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Go-1.22%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Deps-stdlib%20only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OBGP/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Analyse only route data you are authorised to review. OBGP is offline and speaks BGP to no peer. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OBGP is fully open source.** The complete source code is published in this
> repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

OBGP reads a BGP table or UPDATE dump (simple format or `show ip bgp`) and flags
routing-security problems: bogon prefixes, MOAS (multiple-origin AS) conflicts,
RPKI/ROA validation, suspicious AS-path patterns and communities — and scores
each route for hijack likelihood.

---

## 💭 Why I built this

Reviewing a BGP table for trouble means cross-checking a lot of things at once:
is this prefix a bogon, is it originated by more than one AS, does it pass RPKI
against the ROAs, does the AS-path look prepended or spoofed. Doing that by hand
across a full table is error-prone. I wanted one offline tool I can point at a
dump (and a ROA file) that runs all those checks and gives each route a hijack
score with a grade — no live BGP session, no pulling from a looking glass. That
is OBGP.

— Khaled.s.Haddad

---

## ✨ Features

- Parses simple BGP tables and `show ip bgp` output
- **Bogon** prefix / private-ASN detection
- **MOAS** (multiple-origin AS) conflict detection
- **RPKI / ROA** validation against a supplied ROA file
- **AS-path** and prefix statistics, community analysis
- **Per-route hijack risk score** and an overall grade
- Reports: TXT / JSON / Markdown / CSV / SARIF / HTML; interactive menu + CLI
- Sample table + ROA generator (`--demo`); `--analyze/--rpki/--hijack` exit `3` on HIGH/CRITICAL
- **Comparison** with an earlier report: new and withdrawn routes, new and resolved findings
- **HTML** report

---

## ⚙️ Requirements

- **Linux**
- From source: Go 1.22 or newer (standard library only)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OBGP` from the
[v2.0.0 release](https://github.com/owlsecx/OBGP/releases/tag/v2.0.0):

```bash
chmod +x OBGP
./OBGP
```

**From source:**

```bash
git clone https://github.com/owlsecx/OBGP.git
cd OBGP
go build -o OBGP .
./OBGP
```

---

## 🚀 Usage

```bash
OBGP                                       # interactive menu
OBGP --demo sample                         # write sample table + sample.roa
OBGP --file table.txt --analyze --json
OBGP --file table.txt --roa roas.txt --rpki
OBGP --file table.txt --hijack --save report.sarif

OBGP --file monday.txt --analyze --save monday.json
OBGP --file today.txt --analyze --baseline monday.json
```

---

## 🗂️ Project layout

A single Go module (`package main`), standard library only:

```
analysis.go
app.go
banner.go
compare.go
cli.go
config.go
doc.go
format.go
help.go
html.go
input.go
main.go
model.go
modules.go
reports.go
rpki.go
settings.go
ui.go
```

---

## 🔍 Transparency

OBGP is fully open source: the complete code is in this repository, so you can read
exactly what it does. **No telemetry, no analytics, no licence check-in.** It uses
only the Go standard library. Verify it yourself — read the source.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OBGP/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
