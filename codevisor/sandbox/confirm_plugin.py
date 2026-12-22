"""Inspect an uploaded plugin archive or PHP file and repackage it for `wp plugin install` (stdlib only).

Everything read here is untrusted data: member names, headers and sizes are bounded and validated.
"""

import io
import os
import re
import zipfile

MAX_MEMBERS = 20000
MAX_TOTAL = 256 * 1024 * 1024
MAX_MEMBER = 64 * 1024 * 1024
HEADER_BYTES = 8192
HEADER_FIELDS = (("Plugin Name", "name"), ("Version", "version"), ("Requires at least", "requires_wp"),
                 ("Requires PHP", "requires_php"), ("Tested up to", "tested_up_to"),
                 ("Requires Plugins", "requires_plugins"), ("Text Domain", "text_domain"))
README_FIELDS = ("requires_wp", "requires_php", "tested_up_to")
SLUG = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")
PLUGIN_SLUG = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")


class PluginError(ValueError):
    """The archive is unsafe or exceeds a limit."""


def _clean_value(value):
    value = re.sub(r"\s*(?:\*/|\?>).*", "", value, flags=re.S)
    return value.strip()[:300]


def parse_headers(text):
    """WordPress get_file_data(): first 8 KiB, `\\r` normalised, one header per line."""
    text = text[:HEADER_BYTES].replace("\r", "\n")
    found = {}
    for label, key in HEADER_FIELDS:
        match = re.search(r"^(?:[ \t]*<\?php)?[ \t/*#@]*" + re.escape(label) + r":(.*)$", text, re.I | re.M)
        if match:
            found[key] = _clean_value(match.group(1))
    return found


def parse_readme(text):
    text = text[:HEADER_BYTES].replace("\r", "")
    found = {}
    for label, key in (("Requires at least", "requires_wp"), ("Requires PHP", "requires_php"),
                       ("Tested up to", "tested_up_to")):
        match = re.search(r"^[ \t]*" + re.escape(label) + r"[ \t]*:(.*)$", text, re.I | re.M)
        if match:
            found[key] = match.group(1).strip()[:100]
    return found


def _safe_name(raw):
    name = raw.replace("\\", "/")
    parts = name.split("/")
    if name.startswith("/") or re.match(r"^[A-Za-z]:", name) or ".." in parts or "\x00" in name:
        raise PluginError("Unsafe archive member name")
    return "/".join(part for part in parts if part not in ("", "."))


def read_members(data, wanted=None):
    """Return {name: bytes} for files in a ZIP, validating names, links and limits.

    With `wanted(name)`, a file that is not wanted passes the same checks but is not read and maps to None.
    """
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as error:
        raise PluginError("Not a valid ZIP archive") from error
    infos = archive.infolist()
    if len(infos) > MAX_MEMBERS:
        raise PluginError("Too many archive members")
    members, total = {}, 0
    for info in infos:
        name = _safe_name(info.filename)
        if (info.external_attr >> 16) & 0o170000 == 0o120000:
            raise PluginError("Archive contains a symbolic link")
        if info.is_dir() or not name:
            continue
        if info.flag_bits & 0x1:
            raise PluginError("Encrypted archive member")
        if info.file_size > MAX_MEMBER:
            raise PluginError("Archive member too large")
        total += info.file_size
        if total > MAX_TOTAL:
            raise PluginError("Archive too large when extracted")
        if wanted is not None and not wanted(name):
            members[name] = None
            continue
        with archive.open(info) as handle:
            content = handle.read(MAX_MEMBER + 1)
        if len(content) > MAX_MEMBER or len(content) != info.file_size:
            raise PluginError("Archive member size mismatch")
        members[name] = content
    return members


def members_for(data, name, wanted=None):
    """read_members of an upload: a ZIP, or one .php file."""
    if name.lower().endswith(".php"):
        base = os.path.basename(name)
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,254}", base):
            raise PluginError("Unsafe file name")
        return {base: data}
    return read_members(data, wanted)


def _decode(content):
    return content[:HEADER_BYTES].decode("utf-8", "replace")


def inspect_upload(data, name):
    """Describe the plugin in an upload.

    Returns {"outcome": "ok"|"no_plugin_header"|"multiple_plugins", "php_only": bool, "roots": [...],
    "root": root-or-None}. A root is {"dir", "main_file", "slug", "headers", "sources"}; `sources` tells which
    file supplied each field, because Tested up to and friends often live only in readme.txt.
    """
    members = members_for(data, name)
    php_only = bool(members) and all(member.lower().endswith(".php") for member in members)
    roots = {}
    for member in sorted(members):
        parts = member.split("/")
        if len(parts) > 2 or not member.lower().endswith(".php") or parts[0] == "__MACOSX":
            continue
        headers = parse_headers(_decode(members[member]))
        if not headers.get("name"):
            continue
        directory = parts[0] if len(parts) == 2 else ""
        stem = parts[-1][:-4]
        current = roots.get(directory)
        # Same-directory tie: prefer the file named like the folder.
        if current is None or (directory and stem == directory and current["main_file"][:-4] != directory):
            roots[directory] = {"dir": directory, "main_file": parts[-1], "headers": headers,
                                "slug": slugify(directory or stem)}
    for directory, root in roots.items():
        root["sources"] = {key: "main" for key in root["headers"]}
        prefix = directory + "/" if directory else ""
        readme = next((members[prefix + candidate] for candidate in ("readme.txt", "README.txt", "Readme.txt")
                       if prefix + candidate in members), None)
        if readme is None:
            readme = next((content for member, content in members.items()
                           if member.lower() == prefix + "readme.txt"), None)
        if readme is not None:
            for key, value in parse_readme(_decode(readme)).items():
                if not root["headers"].get(key) and value:
                    root["headers"][key] = value
                    root["sources"][key] = "readme.txt"
    ordered = [roots[key] for key in sorted(roots)]
    outcome = "no_plugin_header" if not ordered else "multiple_plugins" if len(ordered) > 1 else "ok"
    return {"outcome": outcome, "php_only": php_only, "roots": ordered,
            "root": ordered[0] if outcome == "ok" else None}


def slugify(text):
    slug = re.sub(r"[^a-z0-9_-]+", "-", text.lower()).strip("-_")[:64]
    return slug if SLUG.fullmatch(slug or "") else "plugin"


def build_package(data, name, root, slug=None):
    """ZIP with one top folder `slug` holding the chosen plugin root, ready for `wp plugin install`."""
    members = members_for(data, name)
    slug = slug or root["slug"]
    if not SLUG.fullmatch(slug):
        raise PluginError("Invalid plugin slug")
    prefix = root["dir"] + "/" if root["dir"] else ""
    out = io.BytesIO()
    count = 0
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        for member in sorted(members):
            if not member.startswith(prefix) or member.startswith("__MACOSX/"):
                continue
            info = zipfile.ZipInfo(slug + "/" + member[len(prefix):], (1980, 1, 1, 0, 0, 0))
            info.external_attr = 0o644 << 16
            archive.writestr(info, members[member])
            count += 1
    if not count:
        raise PluginError("Plugin root is empty")
    return out.getvalue()


def split_requires_plugins(value):
    """Slugs in a `Requires Plugins` header; invalid entries are returned unchanged for the caller to report."""
    return [item.strip() for item in (value or "").split(",") if item.strip()]


def _version_key(text):
    return tuple(int(part) for part in re.findall(r"\d+", text)[:6])


def find_dependency(folder, slug):
    """Highest-version `<slug>.zip` or `<slug>.<version>.zip` in the owner's folder, or None."""
    if not PLUGIN_SLUG.fullmatch(slug or ""):
        return None
    pattern = re.compile(re.escape(slug) + r"(?:\.(\d+(?:\.\d+){0,5}(?:[-+][A-Za-z0-9.]+)?))?\.zip", re.I)
    best = None
    try:
        names = os.listdir(folder)
    except OSError:
        return None
    for entry in names:
        match = pattern.fullmatch(entry)
        path = os.path.join(folder, entry)
        if match and os.path.isfile(path) and not os.path.islink(path):
            key = _version_key(match.group(1) or "0")
            if best is None or key > best[0]:
                best = (key, entry, match.group(1))
    return {"file": best[1], "file_version": best[2]} if best else None
