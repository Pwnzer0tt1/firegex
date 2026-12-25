"""What `run.py` writes, stores and asks Docker for.

A copy of it is run in a directory of its own with a `docker` that only takes notes, so
nothing here touches the firegex this machine may be running.
"""

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

RUN_PY = Path(__file__).resolve().parents[2] / "run.py"

DOCKER = """#!/bin/sh
echo "$@" >> "$FAKE_DIR/calls"
case "$1 $2" in
  "ps --format") cat "$FAKE_DIR/running" 2>/dev/null ;;
  "inspect -f") cat "$FAKE_DIR/image" 2>/dev/null ;;
  "volume ls") cat "$FAKE_DIR/volumes" 2>/dev/null ;;
esac
case "$*" in
  *" up "*) cp .firegex-compose.yml "$FAKE_DIR/started_with"
            exit "$(cat "$FAKE_DIR/up_code" 2>/dev/null || echo 0)" ;;
esac
exit 0
"""


class Clone:
    def __init__(self, path: Path):
        self.path = path
        shutil.copy(RUN_PY, path / "run.py")
        (path / "bin").mkdir()
        docker = path / "bin" / "docker"
        docker.write_text(DOCKER)
        docker.chmod(0o755)

    def run(self, *args: str) -> subprocess.CompletedProcess:
        env = {**os.environ, "FAKE_DIR": str(self.path),
               "PATH": f"{self.path / 'bin'}:{os.environ['PATH']}"}
        return subprocess.run([sys.executable, str(self.path / "run.py"), *args], env=env,
                              stdin=subprocess.DEVNULL, capture_output=True, text=True,
                              timeout=60)

    def note(self, name: str, text: str):
        (self.path / name).write_text(text + "\n")

    @property
    def calls(self) -> list[str]:
        calls = self.path / "calls"
        return calls.read_text().splitlines() if calls.exists() else []

    @property
    def stored(self) -> dict:
        stored = self.path / ".firegex-conf.json"
        return json.loads(stored.read_text()) if stored.exists() else {}

    @property
    def service(self) -> dict:
        return json.loads((self.path / ".firegex-compose.yml").read_text())["services"]["firewall"]

    @property
    def env(self) -> dict:
        return dict(entry.split("=", 1) for entry in self.service["environment"])


@pytest.fixture
def clone(tmp_path):
    return Clone(tmp_path)


def test_a_port_that_is_not_one_is_refused_and_not_stored(clone):
    """It was stored before anything looked at it: `config` said no, and every later start
    came up on a port that does not exist."""
    refused = clone.run("config", "--port", "99999")
    assert refused.returncode != 0
    assert "99999" in refused.stderr
    assert clone.stored == {}


def test_one_stored_that_way_already_does_not_last(clone):
    clone.note(".firegex-conf.json", '{"port": 99999, "host": null}')
    assert "Port: 4444" in clone.run("config", "--show").stdout


def test_settings_are_remembered_and_showing_the_status_changes_none(clone):
    assert clone.run("config", "--port", "8080", "--env", "A=1", "--threads", "3").returncode == 0
    clone.run("status", "--port", "9090")
    assert clone.stored["port"] == 8080
    assert clone.stored["env"] == {"A": "1"}
    clone.run("config", "--env", "A=")
    assert clone.stored["env"] == {}


def test_every_command_writes_the_whole_configuration(clone):
    """`compose` and `stop` wrote a file without the settings they have no option for, so
    "run.py compose up -d" brought the instance back open to everybody."""
    clone.run("config", "--allowed-ips", "10.0.0.0/8, 127.0.0.1/32", "--threads", "3",
              "--unsafe-disable-auth")
    assert clone.run("compose", "up", "-d").returncode == 0
    assert clone.env["ALLOWED_IPS"] == "10.0.0.0/8, 127.0.0.1/32"
    assert clone.env["NTHREADS"] == "3"
    assert clone.env["UNSAFE_DISABLE_AUTH"] == "1"


def test_an_operators_value_reads_back_as_it_was_written(clone):
    """The $ is doubled: compose interpolates variables in its own file."""
    value = """a: b # "c" 'd' $HOME"""
    clone.run("start", "--psw-on-web", "--env", f"FGEX_ODD={value}")
    assert clone.env["FGEX_ODD"] == value.replace("$", "$$")


def test_the_password_is_not_left_in_the_compose_file(clone):
    clone.run("start", "-P", "a-password")
    assert "PSW_HASH_SET" not in clone.env


@pytest.mark.parametrize("extra", [[], ["--unsafe-disable-auth"]], ids=["", "no-auth"])
def test_an_explicit_password_reaches_the_first_boot(clone, extra):
    """Also with authentication off: turning it back on would find an instance in its
    initial-setup state, where anyone able to reach it chooses the password."""
    clone.run("start", "-P", "a-password", *extra)
    started_with = json.loads((clone.path / "started_with").read_text())
    assert any(entry.startswith("PSW_HASH_SET=")
               for entry in started_with["services"]["firewall"]["environment"])


def test_a_start_that_fails_says_so_to_whoever_ran_it(clone):
    clone.note("up_code", "17")
    assert clone.run("start", "--psw-on-web").returncode == 17


def test_arguments_for_compose_are_passed_as_they_are(clone):
    clone.run("compose", "exec", "firewall", "sh", "-c", "echo a  b; id")
    assert clone.calls[-1].endswith("exec firewall sh -c echo a  b; id")


def test_a_restart_goes_on_with_the_image_that_is_running(clone):
    """The options choosing it belong to `start`: a `--version` instance was restarted on
    the latest one, and a prebuilt one in a clone was built from source."""
    clone.note("running", "firegex")
    clone.note("image", "ghcr.io/pwnzer0tt1/firegex:4.2.0")
    clone.note("Dockerfile", "# cf1795af-3284-4183-a888-81ad3590ad84")
    assert clone.run("restart").returncode == 0
    assert clone.service["image"] == "ghcr.io/pwnzer0tt1/firegex:4.2.0"
    assert "build" not in clone.service
    assert any("up -d --force-recreate" in call for call in clone.calls)

    clone.note("image", "firegex-firewall")
    clone.run("restart")
    assert clone.service["build"] == "."


def test_clear_by_itself_clears_and_starts_nothing(clone):
    clone.note("volumes", "firegex_firegex_data")
    assert clone.run("--clear").returncode == 0
    assert "volume rm firegex_firegex_data" in clone.calls
    assert not any(" up " in call for call in clone.calls)


def test_clear_comes_before_a_start_and_after_a_stop(clone):
    clone.note("volumes", "firegex_firegex_data")
    clone.run("--clear", "start", "--psw-on-web")
    did = [call for call in clone.calls if "volume rm" in call or " up " in call]
    assert "volume rm" in did[0] and " up " in did[1], did

    clone.note("calls", "")
    clone.note("running", "firegex")
    refused = clone.run("--clear", "start")
    assert refused.returncode != 0 and not any("volume rm" in call for call in clone.calls), \
        "the data of a running instance was deleted"


@pytest.mark.parametrize("host,url", [
    ("any", "http://localhost:4444"), ("0.0.0.0", "http://localhost:4444"),
    ("10.0.0.1", "http://10.0.0.1:4444"), ("fd00::1", "http://[fd00::1]:4444"),
])
def test_the_address_shown_is_one_that_opens(clone, host, url):
    clone.note("running", "firegex")
    assert url in clone.run("status", "--host", host).stdout


# --- standalone ---------------------------------------------------------------


def importing(clone, code: str) -> subprocess.CompletedProcess:
    """Its functions, without its `main`: the parts that would need root and a rootfs."""
    script = f"import sys; sys.argv = ['run.py', 'status']; sys.path.insert(0, {str(clone.path)!r})\n"
    return subprocess.run([sys.executable, "-c", f"{script}import run\n{code}"],
                          capture_output=True, text=True, timeout=60)


@pytest.mark.skipif(not os.path.isdir("/proc/self"), reason="needs /proc")
def test_a_number_given_to_somebody_else_is_not_firegex(clone):
    """After a reboot the PID file names whichever process has the number now, and
    stopping firegex killed it."""
    clone.note(".firegex-standalone.pid", str(os.getpid()))
    assert importing(clone, "print(run.standalone_pid())").stdout.strip() == "None"


def test_a_rootfs_that_never_finished_downloading_is_not_a_rootfs(clone):
    """The directory existing was taken for the rootfs being ready, so a download that
    failed once made every later start fail."""
    (clone.path / "firegexfs").mkdir()
    done = importing(clone, """
import os
run.remove_rootfs = lambda: os.rmdir(run.g.rootfs_path)
def download(archive):
    raise OSError("no network")
run.download_rootfs = download
run.setup_rootfs()
""")
    assert done.returncode == 1 and "no network" in done.stdout, done.stdout + done.stderr
    assert not (clone.path / "firegexfs").exists()
    assert not list(clone.path.glob(".firegexfs-*")), "the partial download was left behind"


@pytest.mark.skipif(not os.path.isdir("/proc/self"), reason="needs /proc")
def test_a_rootfs_with_something_of_the_hosts_in_it_is_not_removed(clone):
    (clone.path / "firegexfs").mkdir()
    done = importing(clone, """
ran = []
def privileged(commands, description):
    ran.extend(commands)
    return commands[0][0] != "umount"
run.privileged = privileged
run.rootfs_mounts = lambda: ["/x/firegexfs/dev"]
try:
    run.remove_rootfs()
finally:
    print(ran)
""")
    assert done.returncode == 1
    assert "'rm'" not in done.stdout, done.stdout
