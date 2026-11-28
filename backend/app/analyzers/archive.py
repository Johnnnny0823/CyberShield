"""Safe, in-memory reading of untrusted uploads (ADR-015; T8, T9). Nothing is extracted to disk or executed."""

import io
import posixpath
import stat
import zipfile
from dataclasses import dataclass, field

from app.config import get_settings

TEXT_EXTENSIONS = {
    ".md",
    ".markdown",
    ".txt",
    ".py",
    ".sh",
    ".bash",
    ".zsh",
    ".js",
    ".mjs",
    ".cjs",
    ".ts",
    ".json",
    ".yaml",
    ".yml",
    ".toml",
    ".ps1",
    ".psm1",
    ".bat",
    ".cmd",
    ".rb",
    ".go",
    ".rs",
    ".java",
    ".cfg",
    ".ini",
    ".env",
    ".html",
    ".css",
    ".xml",
    ".csv",
    ".lock",
    ".sql",
    ".php",
    ".pl",
    ".lua",
    ".r",
    ".swift",
    ".kt",
    ".cs",
    ".c",
    ".h",
    ".cpp",
    "",
}


class UnsafeArchive(ValueError):
    """Raised with a user-facing zh-TW message."""


@dataclass
class Bundle:
    texts: dict[str, str] = field(default_factory=dict)
    binaries: dict[str, int] = field(default_factory=dict)  # path -> size
    skipped: list[str] = field(default_factory=list)


def _safe_name(name: str) -> str:
    n = name.replace("\\", "/")
    if n.startswith("/") or (len(n) > 1 and n[1] == ":") or n.startswith("//"):
        raise UnsafeArchive(f"拒絕絕對路徑：{name[:200]}")
    norm = posixpath.normpath(n)
    if norm == ".." or norm.startswith("../") or "/../" in f"/{n}/":
        raise UnsafeArchive(f"拒絕路徑穿越：{name[:200]}")
    if "\x00" in n:
        raise UnsafeArchive("拒絕含 NUL 字元的檔名")
    return norm


def read_zip(data: bytes) -> Bundle:
    s = get_settings()
    if len(data) > s.max_archive_bytes:
        raise UnsafeArchive(f"壓縮檔超過上限 {s.max_archive_bytes} bytes")
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as e:
        raise UnsafeArchive("不是有效的 zip 檔") from e
    infos = zf.infolist()
    if len(infos) > s.max_archive_members:
        raise UnsafeArchive(f"檔案數量超過上限 {s.max_archive_members}")
    declared = 0
    for info in infos:
        _safe_name(info.filename)
        mode = (info.external_attr >> 16) & 0xFFFF
        if stat.S_ISLNK(mode):
            raise UnsafeArchive(f"拒絕符號連結：{info.filename[:200]}")
        ftype = stat.S_IFMT(mode)
        if ftype and ftype not in (stat.S_IFREG, stat.S_IFDIR):
            raise UnsafeArchive(f"拒絕特殊檔案類型：{info.filename[:200]}")
        if info.flag_bits & 0x1:
            raise UnsafeArchive("不支援加密的 zip")
        declared += info.file_size
        if info.compress_size and info.file_size / info.compress_size > s.max_compression_ratio:
            raise UnsafeArchive("壓縮比異常（疑似壓縮炸彈）")
    if declared > s.max_extracted_bytes:
        raise UnsafeArchive("解壓後總大小超過上限")

    bundle = Bundle()
    total = 0
    for info in infos:
        if info.is_dir():
            continue
        name = _safe_name(info.filename)
        with zf.open(info) as fh:
            # Read with an independent limit: headers may lie about sizes.
            content = fh.read(s.max_text_bytes + 1)
            remaining = fh.read(1)
        total += len(content)
        if total > s.max_extracted_bytes:
            raise UnsafeArchive("解壓後總大小超過上限")
        ext = posixpath.splitext(name)[1].lower()
        if len(content) > s.max_text_bytes or remaining:
            bundle.skipped.append(f"{name}（超過單檔上限，未分析）")
            continue
        if ext in TEXT_EXTENSIONS:
            try:
                bundle.texts[name] = content.decode("utf-8")
                continue
            except UnicodeDecodeError:
                pass
        bundle.binaries[name] = len(content)
    return bundle


def single_text(name: str, data: bytes) -> Bundle:
    s = get_settings()
    if len(data) > s.max_text_bytes:
        raise UnsafeArchive(f"檔案超過上限 {s.max_text_bytes} bytes")
    try:
        return Bundle(texts={_safe_name(name or "SKILL.md"): data.decode("utf-8")})
    except UnicodeDecodeError as e:
        raise UnsafeArchive("檔案不是 UTF-8 文字") from e
