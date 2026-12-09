"""Shared validation, deterministic packaging, and signing helpers for ACAgent plugins.

Rules match github.com/AxT-Team/ACAgent/internal/plugin/{plugin,schema,official}.go
and internal/server/plugins/service.go.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import io
import json
import math
import os
import posixpath
import re
import stat
import zipfile
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

MANIFEST_NAME = "plugin.json"
MAX_PACKAGE_SIZE = 64 << 20
MAX_UNPACKED_SIZE = 256 << 20
MAX_FILES = 2000
MAX_PAGE_SIZE = 16 << 20
MAX_MANIFEST_SIZE = 64 << 10
MAX_INDEX_SIZE = 1 << 20
MAX_INDEX_ENTRIES = 500
MIN_INTERVAL_S = 5
MAX_INTERVAL_S = 86400

MAX_SCHEMA_FIELDS = 64
MAX_SCHEMA_OPTIONS = 64
MAX_SCHEMA_LIST_ITEMS = 100
MAX_SCHEMA_STRING_LEN = 2048
MAX_SCHEMA_TEXT_LEN = 8192
MAX_SCHEMA_LABEL_LEN = 120
MAX_SCHEMA_HELP_LEN = 500

SCHEMA_FIELD_TYPES = {
    "string",
    "text",
    "secret",
    "number",
    "integer",
    "boolean",
    "select",
    "string_list",
    "list",
}

NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,39}$")
ID_RE = re.compile(r"^[0-9a-f]{64}$")
KEY_RE = re.compile(r"^[a-z][a-z0-9_]{0,39}$")

SIGNATURE_PREFIX = "acagent-plugin-v1:"
OFFICIAL_PUBLIC_KEYS = (
    "Yl4biMx5zy41JBH5RyBagFhHD6Fie1AOGufp1ybKGFg=",
)

FIXED_ZIP_TIME = (2025, 1, 1, 0, 0, 0)
IGNORED_NAMES = {".DS_Store", "Thumbs.db", "__pycache__"}
IGNORED_SUFFIXES = (".pyc", ".pyo")


def utf8_len(value: str) -> int:
    return len(value.encode("utf-8"))


def is_local_path(name: str) -> bool:
    if not name or "\\" in name or name.startswith("/"):
        return False
    parts = name.split("/")
    if any(p in ("", ".", "..") for p in parts):
        return False
    norm = posixpath.normpath(name)
    return norm == name and not norm.startswith("..") and not norm.startswith("/")


def _is_number(val: Any) -> bool:
    return isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(val)


def _validate_text(val: Any, max_len: int, where: str, field_name: str) -> None:
    if val is None:
        return
    if isinstance(val, str):
        if utf8_len(val) > max_len:
            raise ValueError(f"{where}: {field_name} exceeds {max_len} UTF-8 bytes")
        return
    if isinstance(val, dict):
        for k, s in val.items():
            if not isinstance(k, str) or not isinstance(s, str):
                raise ValueError(
                    f"{where}: {field_name} must be a string or an object of language to string"
                )
            if utf8_len(s) > max_len:
                raise ValueError(f"{where}: {field_name} exceeds {max_len} UTF-8 bytes")
        return
    raise ValueError(f"{where}: {field_name} must be a string or an object of language to string")


def _check_field_value(field: dict[str, Any], val: Any, where: str) -> None:
    ftype = field["type"]
    if ftype in ("string", "secret", "text"):
        limit = MAX_SCHEMA_TEXT_LEN if ftype == "text" else MAX_SCHEMA_STRING_LEN
        if not isinstance(val, str):
            raise ValueError(f"{where}: default must be a string")
        if utf8_len(val) > limit:
            raise ValueError(f"{where}: default is longer than {limit} bytes")
    elif ftype in ("number", "integer"):
        if not _is_number(val):
            raise ValueError(f"{where}: default must be a number")
        if ftype == "integer" and float(val) != math.trunc(float(val)):
            raise ValueError(f"{where}: default must be a whole number")
        if field.get("min") is not None and val < field["min"]:
            raise ValueError(f"{where}: default must be at least {field['min']}")
        if field.get("max") is not None and val > field["max"]:
            raise ValueError(f"{where}: default must be at most {field['max']}")
    elif ftype == "boolean":
        if not isinstance(val, bool):
            raise ValueError(f"{where}: default must be true or false")
    elif ftype == "select":
        option_values = {o["value"] for o in field.get("options", [])}
        if not isinstance(val, str) or val not in option_values:
            raise ValueError(f"{where}: default is not one of the options")
    elif ftype == "string_list":
        if not isinstance(val, list) or len(val) > MAX_SCHEMA_LIST_ITEMS:
            raise ValueError(
                f"{where}: default must be a list of at most {MAX_SCHEMA_LIST_ITEMS} strings"
            )
        for item in val:
            if not isinstance(item, str) or utf8_len(item) > MAX_SCHEMA_STRING_LEN:
                raise ValueError(f"{where}: default must be a list of strings")


def _validate_schema_fields(fields: Any, top: bool) -> None:
    if fields is None:
        return
    if not isinstance(fields, list):
        raise ValueError("config_schema: fields must be an array")
    if len(fields) > MAX_SCHEMA_FIELDS:
        raise ValueError(f"config_schema: more than {MAX_SCHEMA_FIELDS} fields")

    seen: set[str] = set()
    for f in fields:
        if not isinstance(f, dict):
            raise ValueError("config_schema: each field must be a JSON object")
        key = f.get("key", "")
        if not isinstance(key, str) or not KEY_RE.match(key):
            raise ValueError(
                f"config_schema: key {key!r} must be 1-40 characters of a-z, 0-9 and _, starting with a letter"
            )
        where = f"config_schema: field {key!r}"
        if key in seen:
            raise ValueError(f"{where} appears twice")
        seen.add(key)

        _validate_text(f.get("label"), MAX_SCHEMA_LABEL_LEN, where, "label")
        _validate_text(f.get("placeholder"), MAX_SCHEMA_LABEL_LEN, where, "placeholder")
        _validate_text(f.get("help"), MAX_SCHEMA_HELP_LEN, where, "help")

        if "required" in f and not isinstance(f["required"], bool):
            raise ValueError(f"{where}: required must be a boolean")

        fmin = f.get("min")
        fmax = f.get("max")
        if fmin is not None and not _is_number(fmin):
            raise ValueError(f"{where}: min must be a number")
        if fmax is not None and not _is_number(fmax):
            raise ValueError(f"{where}: max must be a number")
        if fmin is not None and fmax is not None and fmin > fmax:
            raise ValueError(f"{where}: min is greater than max")

        ftype = f.get("type", "")
        if not isinstance(ftype, str) or ftype not in SCHEMA_FIELD_TYPES:
            raise ValueError(f"{where}: unknown type {ftype!r}")

        has_default = "default" in f
        subfields = f.get("fields")

        if ftype == "secret":
            if has_default:
                raise ValueError(f"{where}: a secret cannot have a default")
        elif ftype == "select":
            options = f.get("options")
            if not isinstance(options, list) or not options or len(options) > MAX_SCHEMA_OPTIONS:
                raise ValueError(f"{where}: select needs 1-{MAX_SCHEMA_OPTIONS} options")
            opt_values: set[str] = set()
            for opt in options:
                if not isinstance(opt, dict):
                    raise ValueError(f"{where}: each option must be a JSON object")
                oval = opt.get("value", "")
                if (
                    not isinstance(oval, str)
                    or not oval
                    or utf8_len(oval) > MAX_SCHEMA_LABEL_LEN
                    or oval in opt_values
                ):
                    raise ValueError(f"{where}: option values must be unique, non-empty and short")
                _validate_text(opt.get("label"), MAX_SCHEMA_LABEL_LEN, where, "option label")
                opt_values.add(oval)
        elif ftype == "list":
            if not top:
                raise ValueError(f"{where}: a list cannot be inside a list")
            if not isinstance(subfields, list) or not subfields:
                raise ValueError(f"{where}: list needs fields")
            max_items = f.get("max_items", 0)
            if (
                not isinstance(max_items, int)
                or isinstance(max_items, bool)
                or max_items < 0
                or max_items > MAX_SCHEMA_LIST_ITEMS
            ):
                raise ValueError(
                    f"{where}: max_items must be between 1 and {MAX_SCHEMA_LIST_ITEMS}"
                )
            if has_default:
                raise ValueError(f"{where}: a list cannot have a default")
            _validate_schema_fields(subfields, top=False)

        if ftype != "list" and subfields:
            raise ValueError(f"{where}: only a list has fields")

        if has_default:
            _check_field_value(f, f["default"], where)


def validate_config_schema(schema: Any) -> None:
    if schema is None:
        return
    if not isinstance(schema, dict):
        raise ValueError("config_schema must be a JSON object")
    _validate_schema_fields(schema.get("fields"), top=True)


def validate_manifest(manifest: Any, plugin_dir_name: str | None = None) -> dict[str, Any]:
    if not isinstance(manifest, dict):
        raise ValueError("plugin.json must be a JSON object")

    name = manifest.get("name", "")
    if not isinstance(name, str) or not NAME_RE.match(name):
        raise ValueError("name must be 1-40 characters of a-z, 0-9 and -")
    if plugin_dir_name is not None and name != plugin_dir_name:
        raise ValueError(f"directory name {plugin_dir_name!r} does not match manifest name {name!r}")

    version = manifest.get("version", "")
    if not isinstance(version, str) or not version or utf8_len(version) > 32:
        raise ValueError("version is required and at most 32 bytes")

    title = manifest.get("title", "") or name
    description = manifest.get("description", "")
    author = manifest.get("author", "")
    homepage = manifest.get("homepage", "")
    for field_name, val, limit in (
        ("title", title, 64),
        ("description", description, 1024),
        ("author", author, 64),
        ("homepage", homepage, 256),
    ):
        if not isinstance(val, str):
            raise ValueError(f"{field_name} must be a string")
        if utf8_len(val) > limit:
            raise ValueError(f"{field_name} exceeds {limit} UTF-8 bytes")

    if homepage and not (homepage.startswith("https://") or homepage.startswith("http://")):
        raise ValueError("homepage must be an http(s) URL")

    mode = manifest.get("mode", "")
    if mode not in ("", "interval", "daemon"):
        raise ValueError("mode must be interval or daemon")

    interval_s = manifest.get("interval_s", 0)
    if not isinstance(interval_s, int) or isinstance(interval_s, bool):
        raise ValueError("interval_s must be an integer")
    if interval_s != 0 and not (MIN_INTERVAL_S <= interval_s <= MAX_INTERVAL_S):
        raise ValueError(f"interval_s must be between {MIN_INTERVAL_S} and {MAX_INTERVAL_S}")

    timeout_s = manifest.get("timeout_s", 0)
    if not isinstance(timeout_s, int) or isinstance(timeout_s, bool):
        raise ValueError("timeout_s must be an integer")
    if timeout_s != 0 and not (1 <= timeout_s <= 600):
        raise ValueError("timeout_s must be between 1 and 600")

    command = manifest.get("command")
    if command is None:
        command = {}
    if not isinstance(command, dict):
        raise ValueError("command must be an object mapping platform to argv array")
    for platform, argv in command.items():
        if not isinstance(platform, str) or not platform:
            raise ValueError("command platform key must be a non-empty string")
        if (
            not isinstance(argv, list)
            or not argv
            or not all(isinstance(arg, str) for arg in argv)
            or not argv[0]
        ):
            raise ValueError(f"command for {platform!r} must be a non-empty string array")

    page = manifest.get("page", "")
    if not isinstance(page, str):
        raise ValueError("page must be a string")
    if not command and not page:
        raise ValueError("a plugin needs a command, a page, or both")
    if page and not is_local_path(page):
        raise ValueError("page must be a relative file path inside the package")

    if "config_schema" in manifest:
        validate_config_schema(manifest["config_schema"])

    return {
        "name": name,
        "title": title,
        "version": version,
        "description": description,
        "author": author,
        "homepage": homepage,
        "page": page,
        "command": command,
    }


def collect_plugin_files(plugin_dir: Path) -> list[tuple[str, Path]]:
    files: list[tuple[str, Path]] = []
    for root, dirs, filenames in os.walk(plugin_dir, followlinks=False):
        dirs[:] = sorted(
            d for d in dirs if d not in IGNORED_NAMES and not d.startswith(".git")
        )
        root_path = Path(root)
        for d in dirs:
            if (root_path / d).is_symlink():
                raise ValueError(f"symlinks are not allowed in plugins: {root_path / d}")
        for filename in sorted(filenames):
            if filename in IGNORED_NAMES or filename.endswith(IGNORED_SUFFIXES):
                continue
            full_path = root_path / filename
            if full_path.is_symlink():
                raise ValueError(f"symlinks are not allowed in plugins: {full_path}")
            st = full_path.lstat()
            if not stat.S_ISREG(st.st_mode):
                raise ValueError(f"special files are not allowed in plugins: {full_path}")
            rel = full_path.relative_to(plugin_dir).as_posix()
            if not is_local_path(rel):
                raise ValueError(f"unsafe relative path: {rel!r}")
            files.append((rel, full_path))
    files.sort(key=lambda item: item[0])
    return files


def build_plugin_zip_bytes(plugin_dir: Path) -> tuple[bytes, dict[str, Any]]:
    manifest_path = plugin_dir / MANIFEST_NAME
    if not manifest_path.is_file():
        raise ValueError(f"missing {MANIFEST_NAME} in {plugin_dir}")

    raw_manifest = manifest_path.read_bytes()
    if len(raw_manifest) > MAX_MANIFEST_SIZE:
        raise ValueError(f"{MANIFEST_NAME} exceeds {MAX_MANIFEST_SIZE} bytes")
    manifest = validate_manifest(json.loads(raw_manifest.decode("utf-8")), plugin_dir.name)

    files = collect_plugin_files(plugin_dir)
    if len(files) > MAX_FILES:
        raise ValueError(f"plugin has more than {MAX_FILES} files")

    page = manifest["page"]
    if page:
        page_matches = [path for rel, path in files if rel == page]
        if not page_matches:
            raise ValueError(f"declared page {page!r} does not exist in {plugin_dir}")
        if page_matches[0].stat().st_size > MAX_PAGE_SIZE:
            raise ValueError(f"page {page!r} exceeds {MAX_PAGE_SIZE} bytes")

    total_unpacked = 0
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for rel, full_path in files:
            data = full_path.read_bytes()
            total_unpacked += len(data)
            if total_unpacked > MAX_UNPACKED_SIZE:
                raise ValueError(f"unpacked size exceeds {MAX_UNPACKED_SIZE} bytes")
            st = full_path.stat()
            is_exec = bool(st.st_mode & 0o111) or rel.endswith(".sh")
            mode = 0o100755 if is_exec else 0o100644
            info = zipfile.ZipInfo(filename=rel, date_time=FIXED_ZIP_TIME)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.create_system = 3  # Unix
            info.external_attr = mode << 16
            zf.writestr(info, data)

    zip_bytes = buf.getvalue()
    if len(zip_bytes) > MAX_PACKAGE_SIZE:
        raise ValueError(f"package exceeds {MAX_PACKAGE_SIZE} bytes")
    return zip_bytes, manifest


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sign_official(pkg_sha256: str, key_b64: str) -> str:
    if not ID_RE.match(pkg_sha256):
        raise ValueError(f"invalid package sha256: {pkg_sha256!r}")
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    except ImportError as exc:
        raise RuntimeError(
            "cryptography package is required for Ed25519 signing (pip install cryptography)"
        ) from exc

    try:
        seed = base64.b64decode(key_b64.strip(), validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("ACAGENT_SIGNING_KEY is not valid base64") from exc
    if len(seed) != 32:
        raise ValueError(f"ACAGENT_SIGNING_KEY must decode to 32 bytes (got {len(seed)})")

    key = Ed25519PrivateKey.from_private_bytes(seed)
    sig = key.sign(f"{SIGNATURE_PREFIX}{pkg_sha256}".encode("ascii"))
    return base64.b64encode(sig).decode("ascii")


def decode_signature(signature_b64: str) -> bytes:
    if not isinstance(signature_b64, str) or not signature_b64:
        raise ValueError("signature must be a non-empty base64 string")
    try:
        raw = base64.b64decode(signature_b64, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("signature is not valid standard base64") from exc
    if len(raw) != 64:
        raise ValueError(f"signature must decode to 64 bytes (got {len(raw)})")
    if base64.b64encode(raw).decode("ascii") != signature_b64:
        raise ValueError("signature must be canonical standard base64 with '=' padding")
    return raw


def verify_official_signature(pkg_sha256: str, signature_b64: str) -> bool | None:
    """Verify an official Ed25519 signature.

    Returns True if valid, False if invalid/malformed, or None if the
    cryptography package is not installed (after format validation passed).
    """
    if not ID_RE.match(pkg_sha256):
        return False
    try:
        raw_sig = decode_signature(signature_b64)
    except ValueError:
        return False

    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError:
        return None

    msg = f"{SIGNATURE_PREFIX}{pkg_sha256}".encode("ascii")
    for pub_b64 in OFFICIAL_PUBLIC_KEYS:
        pub = Ed25519PublicKey.from_public_bytes(base64.b64decode(pub_b64))
        try:
            pub.verify(raw_sig, msg)
            return True
        except InvalidSignature:
            continue
    return False


def validate_zip_bytes(data: bytes) -> dict[str, Any]:
    if len(data) > MAX_PACKAGE_SIZE:
        raise ValueError(f"package exceeds {MAX_PACKAGE_SIZE} bytes")
    try:
        zf = zipfile.ZipFile(io.BytesIO(data), "r")
    except zipfile.BadZipFile as exc:
        raise ValueError("package is not a valid zip archive") from exc

    with zf:
        infos = zf.infolist()
        if len(infos) > MAX_FILES:
            raise ValueError(f"package has more than {MAX_FILES} files")

        total_unpacked = 0
        file_names: set[str] = set()
        for info in infos:
            trimmed = info.filename.rstrip("/")
            if not is_local_path(trimmed):
                raise ValueError(f"unsafe path in zip: {info.filename!r}")
            unix_mode = info.external_attr >> 16
            if unix_mode != 0:
                ftype = stat.S_IFMT(unix_mode)
                if ftype not in (0, stat.S_IFREG, stat.S_IFDIR):
                    raise ValueError(f"link or special file in zip: {info.filename!r}")
            if not info.is_dir():
                file_names.add(info.filename)
                total_unpacked += info.file_size
        if total_unpacked > MAX_UNPACKED_SIZE:
            raise ValueError(f"unpacked size exceeds {MAX_UNPACKED_SIZE} bytes")

        if MANIFEST_NAME not in file_names:
            raise ValueError(f"zip is missing {MANIFEST_NAME}")
        raw_manifest = zf.read(MANIFEST_NAME)
        if len(raw_manifest) > MAX_MANIFEST_SIZE:
            raise ValueError(f"{MANIFEST_NAME} exceeds {MAX_MANIFEST_SIZE} bytes")
        manifest = validate_manifest(json.loads(raw_manifest.decode("utf-8")))

        page = manifest["page"]
        if page:
            if page not in file_names:
                raise ValueError(f"zip is missing declared page {page!r}")
            if zf.getinfo(page).file_size > MAX_PAGE_SIZE:
                raise ValueError(f"page {page!r} exceeds {MAX_PAGE_SIZE} bytes")
        return manifest


def validate_index_entry(entry: Any, *, require_http_url: bool = False) -> dict[str, Any]:
    if not isinstance(entry, dict):
        raise ValueError("index entry must be a JSON object")

    name = entry.get("name", "")
    if not isinstance(name, str) or not NAME_RE.match(name):
        raise ValueError(f"invalid entry name: {name!r}")

    version = entry.get("version", "")
    if not isinstance(version, str) or not version or utf8_len(version) > 32:
        raise ValueError(f"invalid entry version for {name!r}")

    title = entry.get("title", "") or name
    description = entry.get("description", "")
    author = entry.get("author", "")
    homepage = entry.get("homepage", "")
    url = entry.get("url", "")
    sha = entry.get("sha256", "")
    size = entry.get("size", 0)
    signature = entry.get("signature")

    for field_name, val in (
        ("title", title),
        ("description", description),
        ("author", author),
        ("homepage", homepage),
        ("url", url),
        ("sha256", sha),
    ):
        if not isinstance(val, str):
            raise ValueError(f"{name}: {field_name} must be a string")

    if homepage and not (homepage.startswith("https://") or homepage.startswith("http://")):
        raise ValueError(f"{name}: homepage must be an http(s) URL")

    if not url:
        raise ValueError(f"{name}: url is required")
    parsed = urlparse(url)
    if require_http_url:
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise ValueError(f"{name}: external plugin url must be an http(s) URL")
    else:
        if parsed.scheme and parsed.scheme not in ("http", "https"):
            raise ValueError(f"{name}: url scheme {parsed.scheme!r} is not allowed")

    if not ID_RE.match(sha):
        raise ValueError(f"{name}: sha256 must be 64 lowercase hex characters")

    if not isinstance(size, int) or isinstance(size, bool) or size <= 0 or size > MAX_PACKAGE_SIZE:
        raise ValueError(f"{name}: size must be an integer between 1 and {MAX_PACKAGE_SIZE}")

    if signature is not None:
        if require_http_url:
            raise ValueError(f"{name}: external plugins cannot have an official signature")
        decode_signature(signature)

    out: dict[str, Any] = {
        "name": name,
        "title": title,
        "version": version,
        "description": description,
        "author": author,
        "homepage": homepage,
        "url": url,
        "sha256": sha,
        "size": size,
    }
    if signature is not None:
        out["signature"] = signature
    return out


def load_external_entries(registry_path: Path) -> list[dict[str, Any]]:
    if not registry_path.exists():
        return []
    raw = json.loads(registry_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict) or not isinstance(raw.get("plugins"), list):
        raise ValueError(f"{registry_path} must be an object with a 'plugins' array")
    entries = [validate_index_entry(item, require_http_url=True) for item in raw["plugins"]]
    return entries
