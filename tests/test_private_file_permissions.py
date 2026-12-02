import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from arpvpn.common.utils.file import write_lines  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]


def test_write_lines_with_mode_restricts_new_and_existing_files(tmp_path):
    new_file = tmp_path / "wg0.conf"
    write_lines("[Interface]\n", str(new_file), mode=0o600)
    assert os.stat(new_file).st_mode & 0o777 == 0o600

    existing = tmp_path / "wg1.conf"
    existing.write_text("old")
    os.chmod(existing, 0o644)
    write_lines("[Interface]\n", str(existing), mode=0o600)
    assert os.stat(existing).st_mode & 0o777 == 0o600
    assert existing.read_text() == "[Interface]\n"


def test_write_lines_without_mode_keeps_default_behaviour(tmp_path):
    path = tmp_path / "plain.txt"
    write_lines(["a\n", "b\n"], str(path))
    assert path.read_text() == "a\nb\n"


def test_private_key_files_are_written_owner_only():
    models = (ROOT / "arpvpn/core/models.py").read_text(encoding="utf-8")
    assert "write_lines(self.generate_conf(), self.conf_file, mode=0o600)" in models
    config = (ROOT / "arpvpn/core/managers/config.py").read_text(encoding="utf-8")
    assert "os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600" in config
