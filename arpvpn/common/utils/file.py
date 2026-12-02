import os
from typing import Optional


def write_lines(content: str, path: str, mode: Optional[int] = None):
    """Write content to path. With mode, the file gets exactly those permissions,
    whether it is new or already there (used for files that hold private keys)."""
    if mode is None:
        with open(path, "w") as file:
            file.writelines(content)
        return
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w") as file:
        os.fchmod(fd, mode)
        file.writelines(content)


def get_filename_without_extension(path: str) -> str:
    filename, extension = os.path.splitext(path)
    return os.path.basename(filename)
