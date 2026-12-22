#!/usr/bin/env python3
"""Build a CVE-indexed dataset of Metasploit Framework modules.

Standard library and git only. See README.md for the output schema.
"""

import argparse
import html
import json
import re
import subprocess
import sys
import tempfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

SOURCE_URL = "https://github.com/rapid7/metasploit-framework"
RAW_URL = "https://raw.githubusercontent.com/rapid7/metasploit-framework"
# Metasploit generates this file from the loaded modules, so nothing here parses Ruby,
# except for the Privileged flag, which the file leaves out.
METADATA_FILE = "db/modules_metadata_base.json"
MODULE_TYPES = {"exploit": "exploits", "auxiliary": "auxiliary", "post": "post"}

OUTPUT_FILE = "metasploit_cves.json"
CHART_FILE = "assets/cves-by-year.svg"

CVE_PATTERN = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)
PRIVILEGED_PATTERN = re.compile(r"""['"]Privileged['"]\s*=>\s*true""")
RANKS = {600: "Excellent", 500: "Great", 400: "Good", 300: "Normal",
         200: "Average", 100: "Low", 0: "Manual"}

# A sudden drop below this share of the previous run means a broken source.
MIN_RETAINED = 0.9
MAX_LISTED_CVES = 100

# The chart paints its own background, so it stays readable on any page theme.
CHART_COLORS = {
    "background": "#0d1117", "border": "#30363d", "grid": "#262c36",
    "text": "#f0f6fc", "muted": "#9da7b3", "bar": "#338ced",
}


# --- Reading -----------------------------------------------------------------

def clone_framework(directory):
    """Fetch only the metadata file and the module sources."""
    subprocess.run(
        ["git", "clone", "--quiet", "--depth", "1", "--filter=blob:none", "--sparse",
         SOURCE_URL, str(directory)],
        check=True, timeout=300,
    )
    subprocess.run(
        ["git", "-C", str(directory), "sparse-checkout", "set", "db",
         *(f"modules/{folder}" for folder in MODULE_TYPES.values())],
        check=True, timeout=600,
    )


def clean(text):
    return " ".join((text or "").split())


def find_cves(entry):
    """Return the CVE IDs declared in a module's references, name or description."""
    text = " ".join([entry["name"], entry["description"], *entry["references"]])
    return {match.upper() for match in CVE_PATTERN.findall(text)}


def split_reference(reference):
    """Split 'CVE-2021-44228' into its type and value."""
    prefix = "US-CERT-VU" if reference.startswith("US-CERT-VU-") else reference.split("-")[0]
    return {"type": prefix, "value": reference[len(prefix) + 1:].strip()}


def usage_commands(module_path, entry):
    """Return a msfconsole starting point for the module."""
    kind = entry["type"]
    needs_session = kind == "post" or "/local/" in module_path
    commands = [f"use {module_path}", "show options"]
    if kind == "exploit":
        commands.append("show targets")
    if needs_session:
        commands.append("set SESSION <session_id>")
    else:
        commands.append("set RHOSTS <target>")
        if entry.get("rport"):
            commands.append("set RPORT <port>")
    if kind == "exploit":
        commands += ["set LHOST <your_ip>", "set LPORT <your_port>", "set PAYLOAD <payload>"]
    if len(entry["targets"] or []) > 1:
        commands.append("set TARGET <target_index>")
    commands.append("exploit" if kind == "exploit" else "run")
    return commands


def to_module(entry, framework):
    file_path = entry["path"].removeprefix("/")
    module_path = str(Path(file_path).with_suffix("").relative_to("modules"))
    source = (framework / file_path).read_text(encoding="utf-8", errors="ignore")
    return {
        "module_path": module_path,
        "name": clean(entry["name"]),
        "description": clean(entry["description"]),
        "authors": [clean(author) for author in entry["author"]],
        "rank": RANKS.get(entry["rank"], "Unknown"),
        "platform": [p.strip().lower() for p in entry["platform"].split(",") if p.strip()],
        "targets": entry["targets"] or [],
        "privileged": bool(PRIVILEGED_PATTERN.search(source)),
        "disclosure_date": entry["disclosure_date"] or "",
        "references": [split_reference(reference) for reference in entry["references"]],
        "github_url": f"{SOURCE_URL}/blob/master/{file_path}",
        "raw_url": f"{RAW_URL}/master/{file_path}",
        "usage_commands": usage_commands(module_path, entry),
    }


def cve_sort_key(cve_id):
    _, year, number = cve_id.split("-")
    return int(year), int(number)


# --- Building ----------------------------------------------------------------

def build_dataset(framework, generated_at):
    """Build the output document. Its keys and their order are a public contract."""
    metadata = json.loads((framework / METADATA_FILE).read_text(encoding="utf-8"))
    entries = sorted((e for e in metadata.values() if e["type"] in MODULE_TYPES),
                     key=lambda e: e["path"])
    by_cve = {}
    with_cves = 0
    for entry in entries:
        cves = find_cves(entry)
        if cves:
            with_cves += 1
            module = to_module(entry, framework)
            for cve_id in cves:
                by_cve.setdefault(cve_id, {"modules": []})["modules"].append(module)
    return {
        "metadata": {
            "generated_at": generated_at,
            "source": "Metasploit Framework",
            "source_url": SOURCE_URL,
            "total_modules_scanned": len(entries),
            "modules_with_cves": with_cves,
            "total_cves": len(by_cve),
            "total_module_cve_mappings": sum(len(r["modules"]) for r in by_cve.values()),
        },
        "cves": dict(sorted(by_cve.items(), key=lambda item: cve_sort_key(item[0]))),
    }


def check_retention(dataset, previous):
    total = len(dataset["cves"])
    before = len(previous.get("cves", {}))
    if not total:
        raise ValueError("no CVE found in the Metasploit metadata")
    if total < before * MIN_RETAINED:
        raise ValueError(
            f"source has {total} CVEs, previous run had {before}; "
            "refusing to publish (use --force to override)"
        )


def unique_modules(dataset):
    return {
        module["module_path"]: module
        for record in dataset["cves"].values() for module in record["modules"]
    }


# --- Rendering ---------------------------------------------------------------

def render_chart(cves_by_year):
    """Render the CVEs-per-year column chart as a standalone SVG."""
    colors = CHART_COLORS
    width, height, left, right, top, bottom = 880, 340, 68, 24, 76, 44
    plot_width, plot_height = width - left - right, height - top - bottom
    baseline = top + plot_height
    peak_year = max(cves_by_year, key=cves_by_year.get)
    last_year = max(cves_by_year)
    step = next(s for s in (10, 50, 100, 500, 1000, 5000, 10000, 50000)
                if s * 5 >= cves_by_year[peak_year])
    ceiling = step * -(-cves_by_year[peak_year] // step)
    slot = plot_width / len(cves_by_year)
    bar = min(24, slot - 6)
    title = "CVEs with a Metasploit module, by CVE year"

    svg = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" role="img" '
        'aria-labelledby="title" font-family="system-ui,-apple-system,Segoe UI,sans-serif" '
        'font-size="12">',
        f'<title id="title">{title}</title>',
        f'<rect x="0.5" y="0.5" width="{width - 1}" height="{height - 1}" rx="8" '
        f'fill="{colors["background"]}" stroke="{colors["border"]}"/>',
        f'<text x="24" y="36" font-size="15" font-weight="600" fill="{colors["text"]}">'
        f"{title}</text>",
    ]
    for value in range(0, ceiling + 1, step):
        y = baseline - plot_height * value / ceiling
        svg.append(f'<path d="M{left} {y:.1f}H{width - right}" stroke="{colors["grid"]}"/>')
        svg.append(f'<text x="{left - 8}" y="{y + 4:.1f}" text-anchor="end" '
                   f'fill="{colors["muted"]}">{value:,}</text>')
    for position, (year, count) in enumerate(cves_by_year.items()):
        x = left + slot * position + (slot - bar) / 2
        bar_height = plot_height * count / ceiling
        radius = min(4, bar_height)
        y = baseline - bar_height
        svg.append(
            f'<path fill="{colors["bar"]}" d="M{x:.1f} {baseline}V{y + radius:.1f}'
            f'q0 -{radius:.1f} {radius:.1f} -{radius:.1f}h{bar - 2 * radius:.1f}'
            f'q{radius:.1f} 0 {radius:.1f} {radius:.1f}V{baseline}z"/>'
        )
        middle = x + bar / 2
        svg.append(f'<text x="{middle:.1f}" y="{baseline + 18}" text-anchor="middle" '
                   f'fill="{colors["muted"]}">’{year[2:]}</text>')
        if year in (peak_year, last_year):
            svg.append(f'<text x="{middle:.1f}" y="{y - 6:.1f}" text-anchor="middle" '
                       f'font-weight="600" fill="{colors["text"]}">{count:,}</text>')
    svg.append("</svg>")
    return "\n".join(svg) + "\n"


def markdown_cell(text):
    """Escape upstream text so it stays inert inside a Markdown table cell."""
    return re.sub(r"([\\`*_\[\]|~])", r"\\\1", html.escape(text, quote=False))


def render_summary(dataset):
    meta = dataset["metadata"]
    excellent = sum(m["rank"] == "Excellent" for m in unique_modules(dataset).values())
    return "\n".join([
        "| CVEs covered | Modules with a CVE | Ranked Excellent | Modules scanned |",
        "|:---:|:---:|:---:|:---:|",
        f"| **{meta['total_cves']:,}** | **{meta['modules_with_cves']:,}** "
        f"| **{excellent:,}** | **{meta['total_modules_scanned']:,}** |",
        "",
        f"<sub>Data last changed on {meta['generated_at'][:10]}.</sub>",
    ])


def render_latest(dataset, limit=10):
    cves_of = {}
    for cve_id, record in dataset["cves"].items():
        for module in record["modules"]:
            cves_of.setdefault(module["module_path"], []).append(cve_id)
    modules = unique_modules(dataset).values()
    latest = sorted(modules, key=lambda m: (m["disclosure_date"], m["module_path"]),
                    reverse=True)[:limit]
    lines = ["| Disclosed | CVE | Module | Rank |", "|---|---|---|---|"]
    for module in latest:
        cves = cves_of[module["module_path"]]
        label = cves[0] + (f" +{len(cves) - 1}" if len(cves) > 1 else "")
        lines.append(f"| {module['disclosure_date']} | {label} "
                     f"| [{markdown_cell(module['name'])}]({module['github_url']}) "
                     f"| {module['rank']} |")
    return "\n".join(lines)


def replace_section(text, name, body):
    """Replace what sits between <!-- name:start --> and <!-- name:end -->."""
    start, end = f"<!-- {name}:start -->", f"<!-- {name}:end -->"
    before, found_start, rest = text.partition(start)
    _, found_end, after = rest.partition(end)
    if not (found_start and found_end):
        raise ValueError(f"README.md is missing the {name} markers")
    return f"{before}{start}\n{body}\n{end}{after}"


def render_release_notes(dataset, previous):
    meta = dataset["metadata"]
    old, new = previous.get("cves", {}), dataset["cves"]
    lines = [f"{meta['total_cves']:,} CVEs across {meta['modules_with_cves']:,} modules."]
    for title, cve_ids in (
        ("CVEs added", [cve_id for cve_id in new if cve_id not in old]),
        ("CVEs removed", [cve_id for cve_id in old if cve_id not in new]),
    ):
        if cve_ids:
            lines += ["", f"### {title}: {len(cve_ids)}", ""]
            lines += [f"- {cve_id}" for cve_id in cve_ids[:MAX_LISTED_CVES]]
            if len(cve_ids) > MAX_LISTED_CVES:
                lines.append(f"- and {len(cve_ids) - MAX_LISTED_CVES} more")
    lines += ["", f"Source: [Metasploit Framework]({SOURCE_URL}) by Rapid7 and contributors."]
    return "\n".join(lines) + "\n"


# --- Writing -----------------------------------------------------------------

def write_text(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")


def update(root, framework, now, notes=None, force=False):
    """Refresh the dataset under root. Return True when its contents changed."""
    output = root / OUTPUT_FILE
    previous = json.loads(output.read_text(encoding="utf-8")) if output.exists() else {}
    dataset = build_dataset(framework, now.strftime("%Y-%m-%dT%H:%M:%S.%fZ"))
    if not force:
        check_retention(dataset, previous)

    # Keep the old metadata when no CVE data changed, so an idle day yields no diff.
    changed = dataset["cves"] != previous.get("cves")
    if not changed:
        dataset["metadata"] = previous["metadata"]

    # CVE IDs start in 1999. Earlier years are typos in the module references.
    years = Counter(year for year in (cve_id.split("-")[1] for cve_id in dataset["cves"])
                    if year >= "1999")
    write_text(output, json.dumps(dataset, indent=2, ensure_ascii=False))
    write_text(root / CHART_FILE, render_chart(dict(sorted(years.items()))))
    readme = root / "README.md"
    if readme.exists():
        text = readme.read_text(encoding="utf-8")
        text = replace_section(text, "summary", render_summary(dataset))
        text = replace_section(text, "latest", render_latest(dataset))
        write_text(readme, text)
    if notes:
        write_text(notes, render_release_notes(dataset, previous))

    meta = dataset["metadata"]
    print(f"{meta['total_cves']} CVEs across {meta['modules_with_cves']} modules")
    print("dataset changed" if changed else "no changes")
    return changed


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--framework", type=Path,
                        help="existing metasploit-framework checkout (default: fetch it)")
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent,
                        help="directory to update (default: this repository)")
    parser.add_argument("--notes", type=Path, help="also write the release notes here")
    parser.add_argument("--force", action="store_true",
                        help="publish even if the source shrank sharply")
    args = parser.parse_args(argv)
    now = datetime.now(timezone.utc)
    try:
        if args.framework:
            update(args.root, args.framework, now, args.notes, args.force)
        else:
            with tempfile.TemporaryDirectory() as directory:
                clone_framework(directory)
                update(args.root, Path(directory), now, args.notes, args.force)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
