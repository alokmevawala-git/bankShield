"""The start scripts must not start twice: that would lose the numbers of the first processes, and stop could not stop them."""
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


def copy(tmp_path, folder, pid):
    shutil.copytree(ROOT / "deploy" / folder, tmp_path / "deploy" / folder)
    (tmp_path / "run").mkdir()
    (tmp_path / "run" / "backend.pid").write_text(f"{pid}\n")


@pytest.mark.skipif(sys.platform != "win32", reason="Windows script")
def test_windows_refuses_a_second_start(tmp_path):
    copy(tmp_path, "windows", os.getpid())
    run = subprocess.run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(tmp_path / "deploy/windows/start.ps1")],
                         capture_output=True, text=True, timeout=60)
    assert run.returncode != 0 and "already runs" in run.stderr
    assert (tmp_path / "run" / "backend.pid").read_text().strip() == str(os.getpid())


@pytest.mark.skipif(sys.platform == "win32", reason="Linux script")
def test_linux_refuses_a_second_start(tmp_path):
    running = subprocess.Popen(["sleep", "60"], start_new_session=True)
    try:
        copy(tmp_path, "linux", running.pid)
        python = tmp_path / "backend" / ".venv" / "bin" / "python"
        python.parent.mkdir(parents=True)
        python.symlink_to(sys.executable)
        run = subprocess.run(["bash", str(tmp_path / "deploy/linux/start.sh")], capture_output=True, text=True, timeout=60)
        assert run.returncode == 1 and "already runs" in run.stderr
        assert (tmp_path / "run" / "backend.pid").read_text().strip() == str(running.pid)
    finally:
        running.kill()
        running.wait()
