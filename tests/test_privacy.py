import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
SCRIPT = REPO / "scripts" / "privacy_check.py"


def run(path):
    return subprocess.run([sys.executable, "-I", str(SCRIPT), str(path)],
                          capture_output=True, text=True, timeout=60)


def test_flags_real_looking_home_path(tmp_path):
    (tmp_path / "a.md").write_text("see /home/zed42/projects for details\n")  # privacy-check: allow
    result = run(tmp_path)
    assert result.returncode == 1
    assert "a.md:1" in result.stdout


def test_flags_personal_email(tmp_path):
    (tmp_path / "b.py").write_text('OWNER = "someone@gmail.com"\n')  # privacy-check: allow
    assert run(tmp_path).returncode == 1


def test_allows_placeholders(tmp_path):
    (tmp_path / "c.md").write_text(
        "/home/alice/x and /home/<name>/y, ~/.config, alice@example.com, "
        "1+octo@users.noreply.github.com\n")
    result = run(tmp_path)
    assert result.returncode == 0, result.stdout


def test_repo_is_clean():
    result = run(REPO)
    assert result.returncode == 0, result.stdout
