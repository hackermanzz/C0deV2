"""Bounded, confined intake for uploaded PHP source archives."""

import os
import re
import shutil
import stat
import tempfile
import unicodedata
import zipfile


MAX_ARCHIVE_BYTES = 64 * 1024 * 1024
MAX_MEMBERS = 10_000
MAX_MEMBER_BYTES = 16 * 1024 * 1024
MAX_TOTAL_BYTES = 256 * 1024 * 1024
MAX_COMPRESSION_RATIO = 200
_DEVICE_NAME = re.compile(r"^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\..*)?$", re.IGNORECASE)


class ArchiveIntakeError(ValueError):
    """Archive is invalid or exceeds safe intake limits."""


def _canonical(parts):
    return tuple(unicodedata.normalize("NFC", part).casefold() for part in parts)


def _member_path(info):
    # orig_filename retains the ZIP spelling even where ZipInfo.filename has
    # already had host-specific normalization applied.
    name = getattr(info, "orig_filename", info.filename)
    if not isinstance(name, str) or not name or "\x00" in name:
        raise ArchiveIntakeError("Invalid archive member name")
    if "\\" in name or name.startswith("/") or re.match(r"^[A-Za-z]:", name):
        raise ArchiveIntakeError("Unsafe or non-portable archive member path")
    normalized = name[:-1] if name.endswith("/") else name
    parts = normalized.split("/")
    if len(name) > 1024 or len(parts) > 64 or any(ord(ch) < 32 for ch in name):
        raise ArchiveIntakeError("Archive path exceeds supported limits or contains control characters")
    if not normalized or any(part in ("", ".", "..") for part in parts):
        raise ArchiveIntakeError("Unsafe archive member path")
    for part in parts:
        if any(char in part for char in '<>:"|?*') or part.endswith((".", " ")):
            raise ArchiveIntakeError("Non-portable archive member name")
        if _DEVICE_NAME.fullmatch(part):
            raise ArchiveIntakeError("Reserved archive member name")
    mode = (info.external_attr >> 16) & 0xFFFF
    file_type = stat.S_IFMT(mode)
    if stat.S_ISLNK(mode) or (file_type and not (stat.S_ISREG(mode) or stat.S_ISDIR(mode))):
        raise ArchiveIntakeError("Non-regular archive member")
    return parts


def _add_tree_node(nodes, key, is_dir):
    """Record a path and implied parents, rejecting file/directory aliases."""
    for index in range(1, len(key)):
        parent = key[:index]
        if nodes.get(parent) is False:
            raise ArchiveIntakeError("Archive file conflicts with a directory path")
        nodes[parent] = True
    previous = nodes.get(key)
    if previous is not None and previous != is_dir:
        raise ArchiveIntakeError("Archive file conflicts with a directory path")
    if previous is not None and not is_dir:
        raise ArchiveIntakeError("Duplicate archive member path")
    nodes[key] = is_dir


def extract_php_archive(archive_path, project_root):
    """Stage PHP members and publish into a new, isolated source subtree.

    Other file types are ignored because the analyzer consumes PHP only. The
    returned path is the new source subtree, containing no previous files.
    """
    if os.path.getsize(archive_path) > MAX_ARCHIVE_BYTES:
        raise ArchiveIntakeError("Archive exceeds compressed size limit")
    os.makedirs(project_root, exist_ok=True)
    root = os.path.realpath(project_root)
    source_root = os.path.join(root, "source")
    if os.path.lexists(source_root):
        raise ArchiveIntakeError("Project source directory already exists")
    staging = tempfile.mkdtemp(prefix=".archive-stage-", dir=root)
    staged = []
    try:
        with zipfile.ZipFile(archive_path, "r") as zf:
            infos = zf.infolist()
            if len(infos) > MAX_MEMBERS:
                raise ArchiveIntakeError("Archive has too many members")
            nodes = {}
            entries = set()
            spellings = {}
            total = 0
            chosen = []
            for info in infos:
                parts = _member_path(info)
                key = _canonical(parts)
                if key in entries:
                    raise ArchiveIntakeError("Duplicate archive member path")
                entries.add(key)
                for depth in range(1, len(parts) + int(info.is_dir())):
                    # Preserve the same directory hierarchy on case-sensitive and
                    # case-insensitive filesystems, including implicit parents.
                    directory = key[:depth]
                    if spellings.setdefault(directory, parts[depth - 1]) != parts[depth - 1]:
                        raise ArchiveIntakeError("Archive uses inconsistent directory spelling")
                is_dir = info.is_dir()
                _add_tree_node(nodes, key, is_dir)
                if is_dir:
                    continue
                if info.file_size < 0 or info.file_size > MAX_MEMBER_BYTES:
                    raise ArchiveIntakeError("Archive member exceeds size limit")
                total += info.file_size
                if total > MAX_TOTAL_BYTES:
                    raise ArchiveIntakeError("Archive exceeds total extracted size limit")
                if info.file_size and (not info.compress_size or info.file_size / info.compress_size > MAX_COMPRESSION_RATIO):
                    raise ArchiveIntakeError("Archive member compression ratio is too high")
                if parts[-1].casefold().endswith(".php"):
                    chosen.append((info, parts, key))
            if not chosen:
                raise ArchiveIntakeError("Archive contains no PHP source files")

            # Reserve output paths in the PHP-only tree before touching disk.
            # Non-PHP members are never extracted and cannot shadow sidecars.
            materialized = {}
            for _, _, key in chosen:
                _add_tree_node(materialized, key, False)
            for _, _, key in chosen:
                for suffix in (".txt", ".json"):
                    _add_tree_node(materialized, (*key[:-1], key[-1][:-4] + suffix), False)

            actual_total = 0
            for info, parts, key in chosen:
                target = os.path.join(staging, *parts)
                os.makedirs(os.path.dirname(target), exist_ok=True)
                written = 0
                with zf.open(info, "r") as src, open(target, "xb") as out:
                    while True:
                        block = src.read(64 * 1024)
                        if not block:
                            break
                        written += len(block)
                        actual_total += len(block)
                        if written > MAX_MEMBER_BYTES:
                            raise ArchiveIntakeError("Archive member exceeds size limit")
                        if actual_total > MAX_TOTAL_BYTES:
                            raise ArchiveIntakeError("Archive exceeds total extracted size limit")
                        out.write(block)
                if written != info.file_size:
                    raise ArchiveIntakeError("Archive member size mismatch")
                staged.append((target, parts))

        # The subtree is created exclusively only after every member is staged.
        os.mkdir(source_root)
        published = []
        try:
            for source, parts in staged:
                target = os.path.join(source_root, *parts)
                os.makedirs(os.path.dirname(target), exist_ok=True)
                os.link(source, target)
                published.append(target)
        except Exception:
            for target in reversed(published):
                try:
                    os.unlink(target)
                except OSError:
                    pass
            shutil.rmtree(source_root, ignore_errors=True)
            raise
        return source_root
    finally:
        shutil.rmtree(staging, ignore_errors=True)
