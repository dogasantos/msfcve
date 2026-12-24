<div align="center">

# msfcve

**Look up any CVE and get its Metasploit modules, as plain JSON.**

[![Update Metasploit CVE Database](https://github.com/dogasantos/msfcve/actions/workflows/list-metasploit-cves.yml/badge.svg)](https://github.com/dogasantos/msfcve/actions/workflows/list-metasploit-cves.yml)
[![Latest release](https://img.shields.io/github/v/release/dogasantos/msfcve?label=release)](https://github.com/dogasantos/msfcve/releases/latest)
[![Data: Metasploit Framework](https://img.shields.io/badge/data-Metasploit%20Framework-blue)](https://github.com/rapid7/metasploit-framework)

[Quick start](#quick-start) · [Schema](#schema) · [Latest modules](#latest-modules) · [Run it yourself](#run-it-yourself) · [Credits](#credits)

</div>

<!-- summary:start -->
| CVEs covered | Modules with a CVE | Ranked Excellent | Modules scanned |
|:---:|:---:|:---:|:---:|
| **3,295** | **3,169** | **1,257** | **4,569** |

<sub>Data last changed on 2026-12-24.</sub>
<!-- summary:end -->

<img alt="Column chart of CVEs with a Metasploit module, by CVE year." src="assets/cves-by-year.svg" width="100%">

A Metasploit module for a CVE means that anyone can exploit it with little effort, which is a good reason to patch it first. This repository indexes the exploit, auxiliary and post modules of the [Metasploit Framework](https://github.com/rapid7/metasploit-framework) by CVE. A GitHub Action rebuilds the index every day at 00:00 UTC and publishes a release when the CVE data changes.

## Quick start

Download the file once, then look up as many CVEs as you need:

```bash
curl -sLO https://github.com/dogasantos/msfcve/releases/latest/download/metasploit_cves.json
jq '.cves["CVE-2021-44228"].modules[] | {module_path, rank, name}' metasploit_cves.json
```

From Python, with no dependencies:

```python
import json
from urllib.request import urlopen

URL = "https://github.com/dogasantos/msfcve/releases/latest/download/metasploit_cves.json"
cves = json.load(urlopen(URL))["cves"]

for module in cves.get("CVE-2021-44228", {}).get("modules", []):
    print(module["rank"], module["module_path"], module["name"])
```

The same file is on the [`main` branch](https://raw.githubusercontent.com/dogasantos/msfcve/main/metasploit_cves.json).

## Schema

`cves` is keyed by CVE ID, and each CVE has a list of modules:

```json
{
  "metadata": { "generated_at": "...", "total_cves": 0, "...": "..." },
  "cves": {
    "CVE-2021-44228": {
      "modules": [{ "module_path": "exploits/multi/http/log4shell_header_injection", "...": "..." }]
    }
  }
}
```

| Field | Type | Content |
|---|---|---|
| `module_path` | string | Path under `modules/`, without the file extension |
| `name`, `description` | string | Module title and summary |
| `authors` | string array | Module authors |
| `rank` | string | [Reliability rank](https://docs.metasploit.com/docs/using-metasploit/intermediate/exploit-ranking.html), from `Excellent` to `Manual` |
| `platform` | string array | Target platforms, in lowercase |
| `targets` | string array | Target names, for exploit modules |
| `privileged` | boolean | The module sets the `Privileged` flag |
| `disclosure_date` | string | `YYYY-MM-DD`, or empty |
| `references` | object array | `type` and `value`, such as `CVE` and `2021-44228` |
| `github_url`, `raw_url` | string | Module source |
| `usage_commands` | string array | Starting point for `msfconsole`. Check `show options` for what the module needs |

In `metadata`, `total_module_cve_mappings` counts module and CVE pairs, and `generated_at` is the time the CVE data last changed.

> [!NOTE]
> A CVE is listed when a module declares it in its references, name or description. Some auxiliary modules only detect the vulnerability, so check `module_path` before you treat a CVE as exploitable. Use the modules only on systems you are authorized to test.

## Latest modules

By disclosure date:

<!-- latest:start -->
| Disclosed | CVE | Module | Rank |
|---|---|---|---|
| 2026-12-08 | CVE-2026-142748 | [Microsoft IIS ASP.NET Dynamic Compilation Code Injection (NemesIIS)](https://github.com/rapid7/metasploit-framework/blob/master/modules/exploits/windows/iis/iis_nemesiis.rb) | Excellent |
| 2026-11-24 | CVE-2026-123903 | [VMware vCenter Server LDAP SASL Authentication Bypass (CVE-2026-123903)](https://github.com/rapid7/metasploit-framework/blob/master/modules/auxiliary/admin/vmware/vcenter_ldap_sasl_auth_bypass.rb) | Normal |
| 2026-11-23 | CVE-2026-120705 +4 | [GeoServer WFS and HSQLDB Unauthenticated Remote Code Execution](https://github.com/rapid7/metasploit-framework/blob/master/modules/exploits/multi/http/geoserver_wfs_hsqldb_unauth_rce.rb) | Excellent |
| 2026-11-19 | CVE-2026-123890 | [VMware vCenter Server SRP Authentication Bypass](https://github.com/rapid7/metasploit-framework/blob/master/modules/auxiliary/admin/vmware/vcenter_srp_auth_bypass.rb) | Normal |
| 2026-11-11 | CVE-2026-119618 | [Apache HTTP Server mod\_http2 CVE-2026-119618 Version Scanner](https://github.com/rapid7/metasploit-framework/blob/master/modules/auxiliary/scanner/http/apache_mod_http2_cve_2026_119618.rb) | Normal |
| 2026-11-06 | CVE-2026-90436 | [Atlassian Confluence Apache Axis Unauthenticated Remote Code Execution](https://github.com/rapid7/metasploit-framework/blob/master/modules/exploits/multi/http/atlassian_confluence_rce_cve_2026_90436.rb) | Excellent |
| 2026-11-05 | CVE-2026-123158 | [OpenSSH musl-libc crypt() Authentication Bypass](https://github.com/rapid7/metasploit-framework/blob/master/modules/exploits/linux/ssh/openssh_musl_crypt_bypass.rb) | Excellent |
| 2026-10-21 | CVE-2026-109618 +1 | [PHP Apache mod\_php OOM and Session UAF RCE (PHP2Shell)](https://github.com/rapid7/metasploit-framework/blob/master/modules/exploits/linux/http/cve_2026_109618.rb) | Normal |
| 2026-10-15 | CVE-2026-102764 | [BeyondTrust Remote Support MRS Origin Validation File Upload](https://github.com/rapid7/metasploit-framework/blob/master/modules/exploits/linux/http/beyondtrust_rs_mrs_file_upload.rb) | Excellent |
| 2026-10-14 | CVE-2026-76519 | [Cisco Secure Email Gateway AMP Arbitrary File Write RCE](https://github.com/rapid7/metasploit-framework/blob/master/modules/exploits/unix/smtp/cisco_secure_email_gateway_amp_file_write_rce.rb) | Good |
<!-- latest:end -->

## Run it yourself

You need Python 3.10 or later and git. There is nothing to install.

```bash
git clone --depth 1 https://github.com/dogasantos/msfcve.git
cd msfcve
python3 extract_metasploit_modules.py
```

The script downloads only the parts of Metasploit that it reads. Pass `--framework` to use a checkout you already have. It stops without writing when the dataset would lose more than 10% of its CVEs, and `--force` skips that check.

Run the tests with `python3 -m unittest discover tests`.

## Credits

The modules and their metadata come from the [Metasploit Framework](https://github.com/rapid7/metasploit-framework), by [Rapid7](https://www.rapid7.com/) and its contributors, released under a [BSD 3-clause license](https://github.com/rapid7/metasploit-framework/blob/master/LICENSE). Module authors are credited in the `authors` field. This project is independent of Rapid7.
