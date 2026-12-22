<h1 align="center">🦉 ONomadX</h1>

<p align="center"><b>HashiCorp Nomad Security Auditor</b><br/>
agent HCL/JSON · job specs · ACL policies · TLS · gossip · drivers · volumes · templates · Vault · perms</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-OScan-0a0a0a?style=flat-square&labelColor=b30000" alt="Category OScan"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-3.0-only"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000" alt="Python 3.8+"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000" alt="Version 1.0"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/ONomadX/releases/tag/v1.0"><b>⬇️ Download v1.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Audit Nomad configurations only on clusters you own or are permitted to assess. ONomadX is read-only and never connects to Nomad. Unauthorised use is illegal.

## 📌 Overview

> 🔓 Fully open source (GNU GPL-3.0) · pure Python standard library · no runtime dependencies.

ONomadX audits **HashiCorp Nomad** configurations **off disk**. A stdlib
HCL-subset (and JSON) parser builds a document model from **agent configs**,
**job specs** and **ACL policies**, then a catalogue of checks covers TLS (HTTP
/ RPC), **gossip encryption**, **ACL** enforcement, task **drivers**, **volumes**,
**templates**, **artifacts**, **Vault** integration, secret exposure and file
permissions. Findings map to **CWE** and **MITRE ATT&CK**, carry a score and an
A–F grade, and come with hardened templates. Reports export to TXT, Markdown,
JSON, CSV and SARIF.

## 💭 Why I built this

Nomad schedules your whole fleet, and a single `tls { http = false }`,
unencrypted gossip, or `acl { enabled = false }` quietly opens the cluster to
anyone who can reach it. The config spans agent HCL, job specs and ACL policies,
each with its own footguns. I wanted one offline tool that parses them the way
Nomad does, knows the full checklist, maps each gap to CWE/ATT&CK, grades it,
hands back a hardened template, and emits SARIF for CI — without ever touching a
live cluster.

## ✨ Features

- **Parsers** — HCL-subset + JSON → document model (agent / job / ACL)
- **Transport** — TLS for HTTP & RPC, **gossip encryption**
- **ACL** policy enforcement checks
- **Workload** — task drivers, volumes, templates, artifacts
- **Vault** integration review
- **Secrets** scanning + **file permissions** across all files
- **CWE + MITRE ATT&CK** mapping, score, A–F grade, hardened templates
- Export: **TXT · Markdown · JSON · CSV · SARIF**
- Interactive menu TUI and a full non-interactive CLI, `--demo` self-test

## ⚙️ Requirements

- **Linux**
- Prebuilt binary: nothing else needed
- From source: Python 3.8+, standard library only

## 📥 Install

```bash
git clone https://github.com/owlsecx/ONomadX.git
cd ONomadX
pip install .          # installs the `ONomadX` command
# or: python3 -m onomadx
```

## 🚀 Usage

```bash
ONomadX                                 # interactive menu
ONomadX /etc/nomad.d                     # audit agent configs in a directory
ONomadX job.nomad                        # audit a job spec
ONomadX /etc/nomad.d --format sarif       # SARIF for CI
ONomadX --demo --format json             # self-test on built-in samples
ONomadX --list-rules                     # show the rule catalogue
```

## 🗂️ Project layout

A Python package (`onomadx/`): `colour_design_system`, `banner`, `ui_primitives`,
`config`, `finding_model`, `rule_catalogue`, `hcl_parser`, `value_helpers`,
`document_loading`, `audit_context`, `shared_knowledge`, the check modules
(`agent_checks`, `job_checks`, `acl_checks`, `secret_perms`), `orchestration`,
`scoring`, `rendering`, `exports`, `hardened_templates`, `rule_catalogue_output`,
`demo_selftest`, `interactive_modules`, `main_menu`, `cli_non_interactive_mode`
and `entry_point`.

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/ONomadX/issues).

See [TRUST.md](https://github.com/owlsecx/owl-os/blob/main/TRUST.md) for release verification and licensing information.

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC — [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
