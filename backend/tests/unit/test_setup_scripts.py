"""setup.ps1 / setup.sh produce a .env with random, non-placeholder secrets and never overwrite an existing one."""

import shutil
import subprocess

import pytest

from app.config import REPO_ROOT, Settings, insecure_settings

pytestmark = pytest.mark.nodb


def _check(env):
    s = Settings(_env_file=str(env))
    assert insecure_settings(s) == []
    assert len(s.setup_code) == 19 and len(s.mfa_encryption_key) == 43
    assert not env.read_bytes().startswith(b"\xef\xbb\xbf")  # no BOM: docker compose would misread the first key
    return env.read_text(encoding="utf-8")


@pytest.mark.skipif(shutil.which("powershell") is None, reason="Windows PowerShell not available")
def test_setup_ps1(tmp_path):
    env = tmp_path / ".env"
    cmd = [
        "powershell",
        "-NoProfile",
        "-ExecutionPolicy",
        "Bypass",
        "-File",
        str(REPO_ROOT / "setup.ps1"),
        "-NoStart",
        "-EnvPath",
        str(env),
    ]
    subprocess.run(cmd, check=True, capture_output=True)
    first = _check(env)
    subprocess.run(cmd, check=True, capture_output=True)
    assert env.read_text(encoding="utf-8") == first  # not overwritten
    other = tmp_path / "b.env"
    subprocess.run(cmd[:-1] + [str(other)], check=True, capture_output=True)
    assert _check(other) != first  # random every time


@pytest.mark.skipif(shutil.which("sh") is None, reason="POSIX sh not available")
def test_setup_sh(tmp_path):
    env = tmp_path / "sh.env"
    run = lambda: subprocess.run(["sh", str(REPO_ROOT / "setup.sh"), "--no-start"], check=True, capture_output=True,  # noqa: E731
                                 env={"PATH": __import__("os").environ["PATH"], "ENV_PATH": str(env)})  # fmt: skip
    run()
    first = _check(env)
    run()
    assert env.read_text(encoding="utf-8") == first
