import hashlib
from pathlib import Path


def hash_file(path: str | Path, chunk_size: int = 1024 * 1024) -> dict[str, str]:
    digests = {name: hashlib.new(name) for name in ("sha256", "sha512", "sha1", "md5")}
    with Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(chunk_size), b""):
            for digest in digests.values():
                digest.update(chunk)
    return {name: digest.hexdigest() for name, digest in digests.items()}
