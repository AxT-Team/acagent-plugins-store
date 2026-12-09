#!/usr/bin/env python3
"""Build deterministic official plugin packages in packages/ and regenerate index.json."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from pluginlib import (
    MAX_INDEX_ENTRIES,
    MAX_INDEX_SIZE,
    build_plugin_zip_bytes,
    load_external_entries,
    sha256_hex,
    sign_official,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
PLUGINS_DIR = REPO_ROOT / "plugins"
PACKAGES_DIR = REPO_ROOT / "packages"
EXTERNAL_REGISTRY = REPO_ROOT / "registry" / "external.json"
INDEX_FILE = REPO_ROOT / "index.json"


def _existing_signatures() -> dict[tuple[str, str], str]:
    """Return {(name, sha256): signature} from the current index.json if present."""
    if not INDEX_FILE.is_file():
        return {}
    try:
        doc = json.loads(INDEX_FILE.read_text(encoding="utf-8"))
    except Exception:
        return {}
    if not isinstance(doc, dict) or not isinstance(doc.get("plugins"), list):
        return {}
    sigs: dict[tuple[str, str], str] = {}
    for item in doc["plugins"]:
        if (
            isinstance(item, dict)
            and isinstance(item.get("name"), str)
            and isinstance(item.get("sha256"), str)
            and isinstance(item.get("signature"), str)
            and item["signature"]
        ):
            sigs[(item["name"], item["sha256"])] = item["signature"]
    return sigs


def build(prune: bool = True, require_sign: bool = False) -> int:
    PACKAGES_DIR.mkdir(parents=True, exist_ok=True)

    signing_key = os.environ.get("ACAGENT_SIGNING_KEY", "").strip()
    if require_sign and not signing_key:
        raise ValueError("ACAGENT_SIGNING_KEY environment variable is required with --sign")
    existing_sigs = _existing_signatures()

    entries: list[dict[str, object]] = []
    seen_names: set[str] = set()
    generated_zips: set[Path] = set()

    if PLUGINS_DIR.is_dir():
        plugin_dirs = sorted(
            p for p in PLUGINS_DIR.iterdir() if p.is_dir() and not p.name.startswith(".")
        )
    else:
        plugin_dirs = []

    for plugin_dir in plugin_dirs:
        zip_bytes, manifest = build_plugin_zip_bytes(plugin_dir)
        name = manifest["name"]
        version = manifest["version"]
        if name in seen_names:
            raise ValueError(f"duplicate plugin name: {name!r}")
        seen_names.add(name)

        zip_name = f"{name}-{version}.zip"
        zip_path = PACKAGES_DIR / zip_name
        zip_path.write_bytes(zip_bytes)
        generated_zips.add(zip_path)

        sha = sha256_hex(zip_bytes)
        entry: dict[str, object] = {
            "name": name,
            "title": manifest["title"],
            "version": version,
            "description": manifest["description"],
            "author": manifest["author"],
            "homepage": manifest["homepage"],
            "url": f"packages/{zip_name}",
            "sha256": sha,
            "size": len(zip_bytes),
        }
        sig_status = "unsigned"
        if signing_key:
            entry["signature"] = sign_official(sha, signing_key)
            sig_status = "signed"
        elif (name, sha) in existing_sigs:
            entry["signature"] = existing_sigs[(name, sha)]
            sig_status = "signed (preserved)"

        entries.append(entry)
        print(f"Built packages/{zip_name} ({len(zip_bytes)} bytes, sha256={sha[:12]}..., {sig_status})")

    if prune:
        for existing in sorted(PACKAGES_DIR.glob("*.zip")):
            if existing not in generated_zips:
                existing.unlink()
                print(f"Removed stale {existing.relative_to(REPO_ROOT).as_posix()}")

    for ext in load_external_entries(EXTERNAL_REGISTRY):
        if ext["name"] in seen_names:
            raise ValueError(
                f"external plugin {ext['name']!r} conflicts with an existing plugin name"
            )
        seen_names.add(ext["name"])
        entries.append(ext)

    if len(entries) > MAX_INDEX_ENTRIES:
        raise ValueError(f"index exceeds {MAX_INDEX_ENTRIES} entries")

    entries.sort(key=lambda e: str(e["name"]))
    index_text = json.dumps({"plugins": entries}, ensure_ascii=False, indent=2) + "\n"
    if len(index_text.encode("utf-8")) > MAX_INDEX_SIZE:
        raise ValueError(f"index.json exceeds {MAX_INDEX_SIZE} bytes")

    INDEX_FILE.write_text(index_text, encoding="utf-8")
    print(f"Wrote index.json with {len(entries)} plugin(s)")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Build ACAgent plugin packages and index.json")
    parser.add_argument(
        "--no-prune",
        action="store_true",
        help="Do not delete stale .zip files in packages/",
    )
    parser.add_argument(
        "--sign",
        action="store_true",
        help="Require ACAGENT_SIGNING_KEY and sign every official package in index.json",
    )
    args = parser.parse_args()
    try:
        return build(prune=not args.no_prune, require_sign=args.sign)
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
