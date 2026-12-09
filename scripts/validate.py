#!/usr/bin/env python3
"""Validate plugins/, packages/, registry/external.json, and index.json."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from urllib.parse import urlparse
from urllib.request import Request, urlopen

from pluginlib import (
    MAX_INDEX_ENTRIES,
    MAX_INDEX_SIZE,
    MAX_PACKAGE_SIZE,
    build_plugin_zip_bytes,
    is_local_path,
    load_external_entries,
    sha256_hex,
    validate_index_entry,
    validate_zip_bytes,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
PLUGINS_DIR = REPO_ROOT / "plugins"
PACKAGES_DIR = REPO_ROOT / "packages"
EXTERNAL_REGISTRY = REPO_ROOT / "registry" / "external.json"
INDEX_FILE = REPO_ROOT / "index.json"


def fetch_remote_zip(url: str, timeout: int = 60) -> bytes:
    req = Request(url, headers={"User-Agent": "acagent-plugins-store-validator"})
    with urlopen(req, timeout=timeout) as resp:
        status = getattr(resp, "status", 200)
        if status != 200:
            raise ValueError(f"HTTP {status}")
        data = resp.read(MAX_PACKAGE_SIZE + 1)
    if len(data) > MAX_PACKAGE_SIZE:
        raise ValueError(f"remote package exceeds {MAX_PACKAGE_SIZE} bytes")
    return data


def validate_package_against_entry(entry: dict[str, object], pkg_bytes: bytes, label: str) -> list[str]:
    errs: list[str] = []
    name = str(entry["name"])
    actual_sha = sha256_hex(pkg_bytes)
    if actual_sha != entry["sha256"]:
        errs.append(f"{label}[{name}]: sha256 mismatch (index={entry['sha256']}, actual={actual_sha})")
    if len(pkg_bytes) != entry["size"]:
        errs.append(f"{label}[{name}]: size mismatch (index={entry['size']}, actual={len(pkg_bytes)})")
    try:
        manifest = validate_zip_bytes(pkg_bytes)
        for field in ("name", "title", "version", "description", "author", "homepage"):
            if manifest[field] != entry[field]:
                errs.append(
                    f"{label}[{name}]: {field} ({entry[field]!r}) does not match plugin.json ({manifest[field]!r})"
                )
    except Exception as exc:
        errs.append(f"{label}[{name}]: {exc}")
    return errs


def validate(verify_remote: bool = False) -> list[str]:
    errors: list[str] = []

    if not INDEX_FILE.is_file():
        return ["missing index.json (run `make build` to generate it)"]

    raw_index = INDEX_FILE.read_bytes()
    if len(raw_index) > MAX_INDEX_SIZE:
        errors.append(f"index.json exceeds {MAX_INDEX_SIZE} bytes")
    try:
        index_doc = json.loads(raw_index.decode("utf-8"))
    except Exception as exc:
        return [f"index.json is not valid JSON: {exc}"]

    if not isinstance(index_doc, dict) or not isinstance(index_doc.get("plugins"), list):
        return ["index.json must be an object with a 'plugins' array"]

    raw_entries = index_doc["plugins"]
    if len(raw_entries) > MAX_INDEX_ENTRIES:
        errors.append(f"index.json has {len(raw_entries)} entries (max {MAX_INDEX_ENTRIES})")

    index_by_name: dict[str, dict[str, object]] = {}
    for idx, item in enumerate(raw_entries):
        try:
            entry = validate_index_entry(item)
        except Exception as exc:
            errors.append(f"index.json[{idx}]: {exc}")
            continue
        name = entry["name"]
        if name in index_by_name:
            errors.append(f"index.json: duplicate plugin name {name!r}")
            continue
        index_by_name[name] = entry

        parsed = urlparse(entry["url"])
        if not parsed.scheme:
            if not is_local_path(entry["url"]):
                errors.append(f"index.json[{name}]: unsafe relative url {entry['url']!r}")
                continue
            pkg_path = REPO_ROOT / entry["url"]
            if not pkg_path.is_file():
                errors.append(f"index.json[{name}]: missing package file {entry['url']}")
                continue
            errors.extend(validate_package_against_entry(entry, pkg_path.read_bytes(), "index.json"))
        elif verify_remote:
            try:
                remote_bytes = fetch_remote_zip(entry["url"])
            except Exception as exc:
                errors.append(f"index.json[{name}]: failed to fetch {entry['url']}: {exc}")
                continue
            errors.extend(validate_package_against_entry(entry, remote_bytes, "remote"))

    # Verify in-repo official plugins reproduce the exact committed packages and index entries.
    expected_entries: dict[str, dict[str, object]] = {}
    expected_zips: set[str] = set()
    if PLUGINS_DIR.is_dir():
        for plugin_dir in sorted(
            p for p in PLUGINS_DIR.iterdir() if p.is_dir() and not p.name.startswith(".")
        ):
            try:
                zip_bytes, manifest = build_plugin_zip_bytes(plugin_dir)
            except Exception as exc:
                errors.append(f"plugins/{plugin_dir.name}: {exc}")
                continue

            name = manifest["name"]
            zip_rel = f"packages/{name}-{manifest['version']}.zip"
            expected_zips.add(zip_rel)
            expected_entry = {
                "name": name,
                "title": manifest["title"],
                "version": manifest["version"],
                "description": manifest["description"],
                "author": manifest["author"],
                "homepage": manifest["homepage"],
                "url": zip_rel,
                "sha256": sha256_hex(zip_bytes),
                "size": len(zip_bytes),
            }
            expected_entries[name] = expected_entry

            pkg_path = REPO_ROOT / zip_rel
            if not pkg_path.is_file():
                errors.append(f"missing built package {zip_rel} (run `make build`)")
            elif pkg_path.read_bytes() != zip_bytes:
                errors.append(
                    f"{zip_rel} is out of date with plugins/{plugin_dir.name} (run `make build`)"
                )

    try:
        for ext in load_external_entries(EXTERNAL_REGISTRY):
            if ext["name"] in expected_entries:
                errors.append(
                    f"registry/external.json: {ext['name']!r} conflicts with an official plugin"
                )
            else:
                expected_entries[ext["name"]] = ext
    except Exception as exc:
        errors.append(f"registry/external.json: {exc}")

    if PACKAGES_DIR.is_dir():
        for pkg in sorted(PACKAGES_DIR.glob("*.zip")):
            rel = pkg.relative_to(REPO_ROOT).as_posix()
            if rel not in expected_zips:
                errors.append(f"unexpected stale package {rel} (run `make build`)")

    expected_index = {"plugins": [expected_entries[k] for k in sorted(expected_entries)]}
    if index_doc != expected_index:
        errors.append(
            "index.json is out of date with plugins/ and registry/external.json (run `make build`)"
        )

    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate ACAgent plugin store")
    parser.add_argument(
        "--verify-remote",
        action="store_true",
        help="Download and verify external plugin URLs from registry/external.json",
    )
    args = parser.parse_args()
    errors = validate(verify_remote=args.verify_remote)
    if errors:
        for err in errors:
            print(f"error: {err}", file=sys.stderr)
        return 1
    print("OK: all plugins, packages, and index.json are valid and up to date.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
