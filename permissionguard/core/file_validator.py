import stat
import zipfile
from pathlib import Path, PurePosixPath

from permissionguard.config import (
    MAX_APK_BYTES,
    MAX_ARCHIVE_ENTRIES,
    MAX_COMPRESSION_RATIO,
    MAX_MANIFEST_BYTES,
    MAX_TOTAL_UNCOMPRESSED,
)


class APKValidationError(ValueError):
    pass


def validate_apk(path: str | Path, max_apk_bytes: int = MAX_APK_BYTES) -> dict:
    p = Path(path)
    if p.suffix.lower() != ".apk":
        raise APKValidationError("File extension must be .apk")
    if not p.is_file():
        raise APKValidationError("Selected path is not a regular file")
    size = p.stat().st_size
    if size <= 0 or size > max_apk_bytes:
        raise APKValidationError(
            f"APK size must be between 1 byte and {max_apk_bytes // 1024 // 1024} MiB"
        )
    if not zipfile.is_zipfile(p):
        raise APKValidationError("File is not a valid ZIP based APK archive")
    try:
        with zipfile.ZipFile(p) as archive:
            entries = archive.infolist()
            if len(entries) > MAX_ARCHIVE_ENTRIES:
                raise APKValidationError("Archive contains too many entries")
            if not any(e.filename == "AndroidManifest.xml" for e in entries):
                raise APKValidationError("APK does not contain AndroidManifest.xml")
            manifest_info = next(e for e in entries if e.filename == "AndroidManifest.xml")
            if manifest_info.file_size <= 0 or manifest_info.file_size > MAX_MANIFEST_BYTES:
                raise APKValidationError("Android manifest is empty or exceeds its safety limit")
            total = 0
            names = set()
            for item in entries:
                name = item.filename
                pure = PurePosixPath(name)
                if name in names:
                    raise APKValidationError("Archive contains duplicate entry names")
                names.add(name)
                if pure.is_absolute() or ".." in pure.parts or "\\" in name or ":" in name:
                    raise APKValidationError("Archive contains an unsafe path")
                mode = item.external_attr >> 16
                if mode and stat.S_ISLNK(mode):
                    raise APKValidationError("Archive contains a symbolic link")
                total += item.file_size
                if total > MAX_TOTAL_UNCOMPRESSED:
                    raise APKValidationError("Archive uncompressed size exceeds the safety limit")
                if item.file_size and item.compress_size == 0:
                    raise APKValidationError(
                        "Archive contains a suspicious zero-size compressed entry"
                    )
                if (
                    item.compress_size
                    and item.file_size / item.compress_size > MAX_COMPRESSION_RATIO
                ):
                    raise APKValidationError("Archive compression ratio exceeds the safety limit")
            bad = archive.testzip()
            if bad:
                raise APKValidationError("Archive CRC validation failed")
            return {"size": size, "entries": len(entries), "uncompressed_size": total}
    except (zipfile.BadZipFile, OSError, RuntimeError) as exc:
        if isinstance(exc, APKValidationError):
            raise
        raise APKValidationError("APK archive is malformed or unreadable") from exc
