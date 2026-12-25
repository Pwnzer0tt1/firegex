#!/usr/bin/env python3

from __future__ import annotations
import argparse
import getpass
import hashlib
import json
import multiprocessing
import os
import platform
import re
import secrets
import shlex
import socket
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request

pref = "\033["
reset = f"{pref}0m"

IMAGE = "ghcr.io/pwnzer0tt1/firegex"
RELEASES = "https://github.com/Pwnzer0tt1/firegex/releases"
VOLUME = "firegex_firegex_data"
DB_IN_INSTANCE = "/execute/db/firegex.db"

#: The host's sysctls firegex sets, and the name each is mounted under in /sys_host.
HOST_SYSCTLS = {
    f"/proc/sys/{name.replace('.', '/')}": f"/sys_host/{name}"
    for name in ("net.ipv4.conf.all.route_localnet", "net.ipv4.ip_forward",
                 "net.ipv4.conf.all.forwarding", "net.ipv6.conf.all.forwarding")
}

class g:
    composefile = ".firegex-compose.yml"
    configfile = ".firegex-conf.json"
    build = False
    standalone_mode = False
    rootfs_path = "./firegexfs"
    pid_file = "./.firegex-standalone.pid"
    log_file = "./.firegex-standalone.log"
    docker_sudo = False
os.chdir(os.path.dirname(os.path.realpath(__file__)))

if os.path.isfile("./Dockerfile"):
    with open("./Dockerfile", "rt") as dockerfile:
        if "cf1795af-3284-4183-a888-81ad3590ad84" in dockerfile.read():
            g.build = True

#Terminal colors

class colors:
    black = "30m"
    red = "31m"
    green = "32m"
    yellow = "33m"
    blue = "34m"
    magenta = "35m"
    cyan = "36m"
    white = "37m"

def puts(text, *args, color=colors.white, is_bold=False, **kwargs):
    print(f'{pref}{1 if is_bold else 0};{color}' + text + reset, *args, **kwargs)

def sep(): puts("-----------------------------------", is_bold=True)

def fail(text):
    puts(text, color=colors.red)
    sys.exit(1)

def hash_psw(psw: str):
    salt = secrets.token_hex(32)
    return hashlib.pbkdf2_hmac("sha256", psw.encode(), salt.encode(), 500_000).hex()+"-"+salt

# --- the settings, and the command line ---------------------------------------

#: What .firegex-conf.json holds, until somebody says otherwise. An option given once is
#: what later runs start from.
DEFAULTS = {
    "port": 4444,
    # any allow to bind service also on ipv6 (see the main of backend to understand why)
    "host": "any",
    "socket_dir": None,
    # Below one is one thread per core.
    "threads": 0,
    "allowed_ips": None,
    "proxy_ip_header": None,
    "unsafe_disable_auth": False,
    # Anything the engine or the backend reads straight out of the environment and run.py
    # has no opinion about: the filter deadline, the stream size cap. Kept here because
    # run.py **rewrites** the compose file on every start, so a variable hand-edited into
    # it is gone by the next one — which is what the documentation telling an operator to
    # set an engine variable "in the container's environment" silently ran into.
    "env": {},
}

#: What run.py sets for itself. An override here would either be silently overwritten or
#: silently win depending on which list is read first, so it is refused by name — the
#: option that owns the setting is the one to use.
MANAGED_ENV = {
    "PORT", "HOST", "NTHREADS", "PSW_HASH_SET", "SOCKET_DIR", "FIREGEX_VERSION",
    "ALLOWED_IPS", "PROXY_IP_HEADER", "UNSAFE_DISABLE_AUTH", "FIREGEX_FRESH_BOOT",
}


def merge_env(stored, given):
    """Fold KEY=VALUE arguments into what is already stored.

    KEY=VALUE sets one and KEY= removes it; everything else is kept, because these are
    settings an operator writes once and does not retype, and a bare "run.py start"
    inherits the rest of its flags the same way.
    """
    out = dict(stored)
    for item in given:
        key, separator, value = item.partition("=")
        key = key.strip()
        if not separator:
            fail(f"Error: --env takes KEY=VALUE, not {item!r}")
        if not key:
            fail("Error: --env needs a variable name before the '='")
        if key in MANAGED_ENV:
            fail(f"Error: {key} is set by run.py itself — use its own option instead")
        if value == "":
            out.pop(key, None)
        else:
            out[key] = value
    return out


def port_number(value) -> int:
    port = int(value)
    if not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError(f"{port} is not a port: it has to be between 1 and 65535")
    return port


def load_config():
    """The stored settings, with the default for whatever is missing or unusable."""
    config = {}
    if os.path.isfile(g.configfile):
        try:
            with open(g.configfile) as f:
                config = json.load(f)
        except (ValueError, OSError) as e:
            puts(f"Warning: Failed to load config file {g.configfile}: {e}", color=colors.yellow)
            puts("Using default configuration", color=colors.yellow)
    # A null is a value for the settings that are optional, and nothing for the others.
    config = {**DEFAULTS, **{key: value for key, value in config.items() if value is not None}}
    if not isinstance(config["env"], dict):
        config["env"] = {}
    try:
        config["port"] = port_number(config["port"])
    except (argparse.ArgumentTypeError, TypeError, ValueError):
        puts(f"Warning: {config['port']!r} in {g.configfile} is not a port, "
             f"using {DEFAULTS['port']}", color=colors.yellow)
        config["port"] = DEFAULTS["port"]
    return config


def save_config(config):
    try:
        with open(g.configfile, 'w') as f:
            json.dump(config, f, indent=2)
    except OSError as e:
        fail(f"Failed to save the configuration to {g.configfile}: {e}")


def gen_args(argv: list[str]):
    config = load_config()

    def add_place(parser):
        """Where the interface is."""
        parser.add_argument('--port', "-p", type=port_number, help=f'Port where open the web service of the firewall (stored: {config["port"]})')
        parser.add_argument('--host', help=f'Host IP address to bind the service to (stored: {config["host"]})')
        parser.add_argument('--socket-dir', help=f'Listen on socket_dir/firegex.sock instead of TCP (stored: {config["socket_dir"]})')

    def add_settings(parser):
        """Every option that is stored. None of them has a default: what is not given is
        what the configuration already says."""
        add_place(parser)
        parser.add_argument('--threads', "-t", type=int, help=f'Number of threads started for each service/utility, 0 for one per core (stored: {config["threads"]})')
        parser.add_argument('--env', '-e', action='append', metavar='KEY=VALUE', default=[], help='Extra environment variable for the firegex container, as KEY=VALUE (repeatable; KEY= removes one). For what the engine reads straight out of its environment, such as FGEX_PROXY_FILTER_TIMEOUT_MS. Stored, so later runs keep it.')
        parser.add_argument('--allowed-ips', help=f'Comma-separated list of CIDR addresses allowed to contact firegex (stored: {config["allowed_ips"]})')
        parser.add_argument('--proxy-ip-header', help=f'Header name to read the client IP from (stored: {config["proxy_ip_header"]})')
        parser.add_argument('--unsafe-disable-auth', action=argparse.BooleanOptionalAction, help='UNSAFE: disable Firegex password/JWT authentication, making every request that reaches firegex a full administrator (for a trusted reverse proxy only)')

    parser = argparse.ArgumentParser(description="Firegex Manager")
    parser.add_argument('--clear', action="store_true", help='Delete docker volume associated to firegex resetting all the settings')
    parser.add_argument('--standalone', action="store_true", help='Force standalone mode')
    commands = parser.add_subparsers(dest="command", help="Command to execute [Default start if not running]")

    def command(name, help):
        added = commands.add_parser(name, help=help)
        # Suppressed: with a default of its own, a command undid the same flag given
        # before it, and "run.py --standalone stop" was not standalone.
        added.add_argument('--standalone', action="store_true", default=argparse.SUPPRESS, help='Force standalone mode')
        return added

    compose = commands.add_parser('compose', help='Run docker compose command')
    compose.add_argument('compose_args', nargs=argparse.REMAINDER, help='Arguments to pass to docker compose')

    start = command('start', 'Start the firewall')
    add_settings(start)
    start.add_argument('--startup-psw','-P', help='Insert password in the startup screen of firegex')
    start.add_argument('--psw-on-web', action="store_true", help='Setup firegex password on the web interface')
    start.add_argument('--logs', action="store_true", help='Show firegex logs')
    start.add_argument('--version', '-v', default="latest", help='Version of firegex to use, when it is not built from source')
    start.add_argument('--prebuilt', action="store_true", help='Use prebuilt docker image')

    stop = command('stop', 'Stop the firewall')
    stop.add_argument('--clear', action="store_true", default=argparse.SUPPRESS, help='Delete docker volume associated to firegex resetting all the settings')

    restart = command('restart', 'Restart the firewall')
    add_settings(restart)
    restart.add_argument('--logs', action="store_true", help='Show firegex logs')

    status = command('status', 'Show firewall status')
    add_place(status)

    configure = command('config', 'Manage configuration settings')
    add_settings(configure)
    configure.add_argument('--password', nargs='?', const='', help='Change the password of the firewall (omit the value to be prompted for it interactively)')
    configure.add_argument('--keep-auth-disabled', action="store_true", help='With --password: store the new password without turning authentication back on (for an instance kept open behind a trusted reverse proxy)')
    configure.add_argument('--show', action="store_true", help='Show current configuration')

    args = parser.parse_args(argv)
    if args.command is None and not args.clear:
        return gen_args(["start", *argv])
    if args.clear and args.command not in (None, "start", "stop"):
        parser.error("--clear goes with 'start', with 'stop' or by itself")
    # What not every command has an option for.
    for name, absent in (("startup_psw", None), ("psw_on_web", False), ("logs", False),
                         ("version", "latest"), ("prebuilt", False)):
        setattr(args, name, getattr(args, name, absent))
    if args.prebuilt:
        g.build = False

    args.given = {name: value for name in DEFAULTS
                  if (value := getattr(args, name, None)) not in (None, [])}
    settings = {**config, **args.given,
                "env": merge_env(config["env"], args.given.get("env", ()))}
    if args.command in ("start", "restart", "config") and settings != config:
        save_config(settings)
    # On every command, not only the ones that can change them: the compose file is
    # written from here, and a "compose up" that dropped the allowlist or the environment
    # would be one that quietly unset them.
    for name in DEFAULTS:
        setattr(args, name, settings[name])
    return args

args = gen_args(sys.argv[1:])

# --- what both ways of running it share ----------------------------------------

def get_git_version() -> str | None:
    """The newest tag of a clone of the main branch, read without needing git."""
    def parse_version(tag):
        return tuple(int(part) for part in re.findall(r"\d+", tag))

    tags = set()
    try:
        with open(".git/HEAD") as f:
            if f.read().strip() != "ref: refs/heads/main":
                return None
        for root, _, files in os.walk(".git/refs/tags"):
            tags.update(os.path.relpath(os.path.join(root, name), ".git/refs/tags") for name in files)
        with open(".git/packed-refs") as f:
            tags.update(line.strip().split(" refs/tags/")[1] for line in f if " refs/tags/" in line)
    except OSError:
        pass  # not a clone, or one with nothing packed
    return max((tag for tag in tags if parse_version(tag)), key=parse_version, default=None)

def is_linux():
    return "linux" in sys.platform and 'microsoft-standard' not in platform.uname().release

def is_root():
    return os.geteuid() == 0

def sudo() -> list[str]:
    return [] if is_root() else ["sudo"]

def succeeds(*cmd: str) -> bool:
    try:
        return subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0
    except OSError:
        return False

def get_web_interface_url():
    if args.socket_dir:
        return os.path.join(args.socket_dir, "firegex.sock")
    host = "localhost" if args.host in ("any", "0.0.0.0", "::") else args.host
    return f"http://{f'[{host}]' if ':' in host else host}:{args.port}"

def instance_env(password: str | None) -> dict:
    """The environment firegex is started with, in a container or in a chroot."""
    env = {
        "PORT": args.port,
        "NTHREADS": args.threads if args.threads > 0 else multiprocessing.cpu_count(),
    }
    # Elsewhere the container is behind docker's own port forwarding, which is where the
    # host is applied, and there is no directory of the host to share a socket through.
    if is_linux():
        env["HOST"] = args.host
        if args.socket_dir:
            env["SOCKET_DIR"] = "/run/firegex"
    if password:
        env["PSW_HASH_SET"] = hash_psw(password)
    if version := get_git_version():
        env["FIREGEX_VERSION"] = version
    if args.allowed_ips:
        env["ALLOWED_IPS"] = args.allowed_ips
    if args.proxy_ip_header:
        env["PROXY_IP_HEADER"] = args.proxy_ip_header
    if args.unsafe_disable_auth:
        env["UNSAFE_DISABLE_AUTH"] = "1"
    # Whatever the operator asked to be here and run.py has no opinion about.
    return {**env, **args.env}

def firegex_db_exists():
    """Whether a database (and therefore a possibly already set password) is around."""
    if g.standalone_mode:
        return os.path.isfile(g.rootfs_path + DB_IN_INSTANCE)
    return VOLUME in docker_output("volume", "ls", "-q")

def ask_password(what: str) -> str:
    """Prompted for, masked, so that it never lands in shell history or in ps."""
    while True:
        puts(f"Insert {what} for firegex: ", end="", color=colors.yellow, is_bold=True, flush=True)
        password = getpass.getpass("")
        if len(password) < 8:
            puts("The password has to be at least 8 char long", color=colors.red, is_bold=True, flush=True)
            continue
        puts("Confirm the password: ", end="", color=colors.yellow, is_bold=True, flush=True)
        if getpass.getpass("") == password:
            return password
        puts("Passwords don't match!", color=colors.red, is_bold=True, flush=True)

def get_password():
    """The password to start with, or None for an instance that has, or will be given, its own."""
    if args.psw_on_web or firegex_db_exists():
        return None
    # Authentication is delegated to the reverse proxy in this mode, so don't block
    # startup on an interactive prompt for a password nothing will check. An explicit
    # --startup-psw is still honored: without a password in the database, turning
    # authentication back on would leave the instance in the "set the initial password"
    # state, where anyone able to reach it can claim it.
    if args.startup_psw or args.unsafe_disable_auth:
        return args.startup_psw
    return ask_password("a password")

def warn_if_auth_disabled():
    if not args.unsafe_disable_auth:
        return
    sep()
    puts("--- AUTHENTICATION DISABLED ---", color=colors.yellow, is_bold=True)
    puts("Firegex will treat every request that reaches it as a full administrator.", color=colors.red)
    puts("Only expose it behind a reverse proxy that performs the access control itself.", color=colors.red)
    puts(f"This setting is stored in {g.configfile} and stays active on the next start:", color=colors.red)
    puts("pass --no-unsafe-disable-auth to turn the built-in authentication back on.", color=colors.red)
    if not firegex_db_exists() and not args.startup_psw:
        puts("No password is set: if you re-enable authentication later, firegex will start in", color=colors.yellow)
        puts("its initial-setup state, where anyone able to reach it can choose the password.", color=colors.yellow)
        puts("Set one now with '-P <password>', or later with 'python3 run.py config --password'.", color=colors.yellow)
    sep()

# --- docker --------------------------------------------------------------------

def docker(*cmd: str) -> list[str]:
    return [*(["sudo"] if g.docker_sudo else []), "docker", *cmd]

def docker_output(*cmd: str) -> list[str]:
    """What a docker command answered, a line each: nothing when it failed."""
    try:
        return subprocess.run(docker(*cmd), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                              text=True).stdout.splitlines()
    except OSError:
        return []

def docker_running():
    return "firegex" in docker_output("ps", "--format", "{{.Names}}")

def compose(*cmd: str) -> int:
    program = docker("compose") if succeeds(*docker("compose", "version")) \
        else [*docker()[:-1], "docker-compose"]
    puts(f"Running 'docker compose {shlex.join(cmd)}'\n", color=colors.green)
    return subprocess.run([*program, "-p", "firegex", "-f", g.composefile, *cmd]).returncode

def write_compose(password: str | None = None):
    """The compose file for the configuration as it is now.

    Written as JSON, which is what YAML is a superset of: every value reads back as it was
    written, whatever an operator put in one. The $ of an environment value is doubled,
    because compose interpolates variables in its own file — a value naming $HOME would
    have arrived as a path.
    """
    service = {
        "restart": "unless-stopped",
        "container_name": "firegex",
        **({"build": "."} if g.build else {"image": f"{IMAGE}:{args.version}"}),
        "environment": [f"{key}={value}".replace("$", "$$")
                        for key, value in instance_env(password).items()],
        "volumes": ["firegex_data:/execute/db"],
        "cap_add": ["NET_ADMIN"],
    }
    if is_linux(): #Check if not is a wsl also
        service["network_mode"] = "host"
        binds = {**HOST_SYSCTLS, **({args.socket_dir: "/run/firegex"} if args.socket_dir else {})}
        service["volumes"] += [{"type": "bind", "source": source, "target": target}
                               for source, target in binds.items()]
        # NET_RAW is what the proxy engine opens its capture socket with, to write a TLS
        # service's decrypted traffic to firegex0. Named rather than relied on: it is in
        # Docker's default set today, and a default is not a promise.
        service["cap_add"] += ["NET_RAW", "SYS_NICE"]
    else:
        address = f"[{args.host}]" if ":" in args.host else args.host
        service["ports"] = [f"{'' if args.host == 'any' else address + ':'}{args.port}:{args.port}"]
    with open(g.composefile, "wt") as f:
        json.dump({"services": {"firewall": service}, "volumes": {"firegex_data": None}}, f, indent=2)

def keep_running_image():
    """Go on with the image the container was started from.

    The options that chose it belong to start, and a restart had none of them: an instance
    started with --version came back on the latest one, and a prebuilt one in a clone was
    built from source.
    """
    for running in docker_output("inspect", "-f", "{{.Config.Image}}", "firegex"):
        name, _, tag = running.rpartition(":")
        if name == IMAGE:
            g.build, args.version = False, tag

def nfqueue_exists():
    NETLINK_NETFILTER = 12
    SOL_NETLINK = 270
    NETLINK_EXT_ACK = 11
    try:
        with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_NETFILTER) as nfsock:
            nfsock.settimeout(1.0)
            nfsock.setsockopt(SOL_NETLINK, NETLINK_EXT_ACK, 1)
            for rev in [3,2,1,0]:
                timestamp = int(time.time()).to_bytes(4, byteorder='big')
                rev = rev.to_bytes(4, byteorder='big')
                #Prepared payload to check if the nfqueue module is loaded (from iptables code "nft_compatible_revision")
                payload = b"\x30\x00\x00\x00\x00\x0b\x05\x00"+timestamp+b"\x00\x00\x00\x00\x02\x00\x00\x00\x0c\x00\x01\x00\x4e\x46\x51\x55\x45\x55\x45\x00\x08\x00\x02\x00"+rev+b"\x08\x00\x03\x00\x00\x00\x00\x01"
                nfsock.send(payload)
                data = nfsock.recv(1024)
                is_error = data[4] == 2
                if not is_error:
                    return True # The module exists and we have permission to use it
                error_code = int.from_bytes(data[16:16+4], signed=True, byteorder='little')
                if error_code == -1:
                    return True # EPERM (the user is not root, but the module exists)
                if error_code == -2:
                    pass # ENOENT (the module does not exist)
                else:
                    puts("Error while trying to check if the nfqueue module is loaded, this check will be skipped!", color=colors.yellow)
                    return True
    except OSError:
        pass
    return False

def warn_if_host_is_unfit():
    if is_linux() and nfqueue_exists():
        return
    sep()
    puts("--- WARNING ---", color=colors.yellow)
    if is_linux():
        puts("The nfqueue kernel module seems not loaded, some features of firegex may not work.", color=colors.red)
    else:
        puts("You are not in a linux machine, the firewall will not work in this machine.", color=colors.red)
    sep()

def docker_start() -> int:
    if docker_running():
        puts("Firegex is already running! use --help to see options useful to manage firegex execution", color=colors.yellow)
        return 0
    warn_if_host_is_unfit()
    puts("Firegex", color=colors.yellow, end="")
    puts(" will start at ", end="")
    puts(get_web_interface_url(), color=colors.cyan)
    warn_if_auth_disabled()
    if g.build and args.version != "latest":
        puts("The image is built from the Dockerfile, so --version is ignored: add --prebuilt to use it", color=colors.yellow)
    write_compose(get_password())
    try:
        if not g.build:
            puts(f"Downloading docker image from github packages 'docker pull {IMAGE}:{args.version}'", color=colors.green)
            subprocess.run(docker("pull", f"{IMAGE}:{args.version}"))
        return compose("up", "-d", "--build")
    finally:
        # Without the password, which only the first boot has a use for.
        write_compose()

def docker_restart() -> int:
    if not docker_running():
        fail("Firegex is not running!")
    warn_if_host_is_unfit()
    warn_if_auth_disabled()
    keep_running_image()
    write_compose()
    # A plain restart preserves the old container environment, so changes to
    # access-control options would not take effect.
    return compose("up", "-d", "--force-recreate")

def docker_stop() -> int:
    if not docker_running():
        puts("Firegex is not running!", color=colors.red, is_bold=True)
        return 0
    write_compose()
    return compose("down")

def docker_status() -> int:
    if docker_running():
        puts("Firegex is running in Docker mode", color=colors.green)
        puts(f"Web interface: {get_web_interface_url()}", color=colors.cyan)
    else:
        puts("Firegex is not running", color=colors.red)
    return 0

def docker_compose() -> int:
    keep_running_image()
    write_compose()
    return compose(*args.compose_args)

def docker_clear():
    if docker_running():
        fail("Firegex is running: use 'run.py stop --clear'")
    if not firegex_db_exists():
        puts("Firegex volume not found!", color=colors.red)
    elif not succeeds(*docker("volume", "rm", VOLUME)):
        fail(f"Failed to delete the docker volume {VOLUME}: is a container still using it?")

# --- standalone ----------------------------------------------------------------

def should_use_standalone():
    """Asked for, already running that way, or with no Docker able to run it."""
    if args.standalone or standalone_pid():
        return True
    if not succeeds("docker", "--version"):
        return True
    if not succeeds("docker", "ps"):
        if not succeeds("sudo", "docker", "ps"):
            return True
        g.docker_sudo = True
    if not succeeds(*docker("compose", "version")) and not succeeds("docker-compose", "--version"):
        return True
    return any("rootless" in line for line in docker_output("info", "-f", "{{.SecurityOptions}}"))

def privileged(commands: list[list[str]], description: str) -> bool:
    """Run these as root, in one go and up to the first that fails."""
    script = "\n".join(shlex.join(command) for command in commands)
    result = subprocess.run([*sudo(), "sh", "-ec", script], capture_output=True, text=True)
    if result.returncode != 0:
        puts(f"Failed to {description}: {result.stderr.strip()}", color=colors.red)
    return result.returncode == 0

def standalone_pid() -> int | None:
    """The process of the standalone firegex, if one is running.

    Recognised by its command line and not by its number alone: after a reboot the file
    names whatever has been given that number since, and stopping it would be killing a
    stranger. Read from /proc rather than asked with a signal, which somebody who started
    firegex through sudo is not allowed to send — so theirs was never seen running.
    """
    try:
        with open(g.pid_file) as f:
            pid = int(f.read())
        with open(f"/proc/{pid}/cmdline", "rb") as f:
            return pid if b"/execute/app.py" in f.read() else None
    except (OSError, ValueError):
        return None

def rootfs_mounts() -> list[str]:
    """Everything mounted inside the rootfs, innermost first."""
    root = os.path.realpath(g.rootfs_path) + "/"
    with open("/proc/self/mounts") as f:
        points = [re.sub(r"\\([0-7]{3})", lambda code: chr(int(code[1], 8)), line.split(" ")[1])
                  for line in f]
    return [point for point in reversed(points) if point.startswith(root)]

def unmount_rootfs():
    """Take the host's directories out of the rootfs, whichever they are.

    Read from the kernel rather than from a list of what this run would have mounted: a
    socket directory mounted under an older configuration was not on that list, stayed, and
    was still there when the rootfs was removed.
    """
    mounts = rootfs_mounts()
    if mounts and not privileged([["umount", "-l", point] for point in mounts], "clean up the mounts"):
        fail("Something of the host's is still mounted inside the rootfs, so it is left alone")

def remove_rootfs():
    unmount_rootfs()
    # Whatever happens above, never across a mount: /dev is one of them.
    if not privileged([["rm", "-rf", "--one-file-system", g.rootfs_path]], "remove the rootfs"):
        sys.exit(1)

def get_architecture():
    arch = platform.machine().lower()
    if arch in ('x86_64', 'amd64'):
        return 'amd64'
    if arch in ('aarch64', 'arm64'):
        return 'arm64'
    fail(f"Unsupported architecture: {arch}")

def download_rootfs(archive: str):
    """Download the archive of the asked version, or of the latest one, showing how far it is."""
    tag = args.version
    if tag == "latest":
        url = "https://api.github.com/repos/Pwnzer0tt1/firegex/releases/latest"
        with urllib.request.urlopen(url, timeout=30) as response:
            tag = json.load(response)["tag_name"]

    def progress(blocks, block_size, total):
        done = f"{min(100, blocks * block_size * 100 // total)}%" if total > 0 else f"{blocks * block_size} bytes"
        print(f"\rDownloading... {done}", end="", flush=True)

    name = f"firegex-rootfs-{get_architecture()}.tar.gz"
    puts(f"Downloading {name} {tag} from GitHub releases...", color=colors.green)
    try:
        urllib.request.urlretrieve(f"{RELEASES}/download/{tag}/{name}", archive, reporthook=progress)
    finally:
        print()

def setup_rootfs():
    """Have a whole rootfs in place, with nothing mounted in it.

    Downloaded and extracted beside it and moved there once complete. It used to be built
    in place, and a download that failed left a directory every later start took for ready.
    """
    if os.path.isfile(os.path.join(g.rootfs_path, "execute/app.py")):
        if args.version != "latest":
            puts("The rootfs is already there, so --version is ignored: 'stop --clear' removes it, with its data", color=colors.yellow)
        unmount_rootfs()
        return
    if os.path.exists(g.rootfs_path):
        remove_rootfs()
    with tempfile.TemporaryDirectory(dir=".", prefix=".firegexfs-", ignore_cleanup_errors=True) as work:
        archive, extracted = os.path.join(work, "rootfs.tar.gz"), os.path.join(work, "rootfs")
        try:
            download_rootfs(archive)
            puts("Extracting rootfs...", color=colors.green)
            with tarfile.open(archive, 'r:gz') as tar:
                # Extract all files with tar filter (allows safe symbolic links)
                tar.extractall(path=extracted, filter='tar')
            for name in ("dev", "proc", "sys_host"):
                os.makedirs(os.path.join(extracted, name), exist_ok=True)
            os.rename(extracted, g.rootfs_path)
        except (OSError, tarfile.TarError, KeyError, ValueError) as e:
            fail(f"Failed to set up the rootfs: {e}")

def mount_rootfs():
    """Give the rootfs what firegex needs of the host."""
    commands = []
    for source, target in {"/dev": "/dev", "/proc": "/proc", **HOST_SYSCTLS}.items():
        inside = g.rootfs_path + target
        if source in HOST_SYSCTLS:
            commands.append(["touch", inside])
        commands.append(["mount", "--bind", source, inside])
    if args.socket_dir:
        inside = f"{g.rootfs_path}/run/firegex"
        for directory in (args.socket_dir, inside):
            commands += [["mkdir", "-p", directory], ["chmod", "755", directory]]
        commands.append(["mount", "--bind", args.socket_dir, inside])
    if not privileged(commands, "set up the bind mounts"):
        unmount_rootfs()
        sys.exit(1)

def standalone_start() -> int:
    if pid := standalone_pid():
        puts(f"Firegex is already running in standalone mode! (PID: {pid})", color=colors.yellow)
        puts(f"Web interface available at: {get_web_interface_url()}", color=colors.cyan)
        return 0
    warn_if_auth_disabled()
    # Every standalone start is a boot whose environment was just written from the
    # configuration, which is what the backend needs to know to let it decide
    # authentication over what "run.py config" last stored (see seed_auth_mode).
    env = {**instance_env(get_password()), "FIREGEX_FRESH_BOOT": "1"}
    setup_rootfs()
    mount_rootfs()

    puts("Starting Firegex in standalone mode...", color=colors.green)
    daemon = shlex.join([
        "setsid", "env", *(f"{key}={value}" for key, value in env.items()),
        "chroot", "--userspec=root:root", g.rootfs_path, "/bin/python3", "/execute/app.py", "DOCKER",
    ])
    # Put in the background by the privileged shell and not by this script: the number it
    # answers with is firegex's own rather than that of a sudo in front of it, and sudo is
    # still on the terminal it may have to ask for a password on.
    log = shlex.quote(g.log_file)
    script = (f"trap '' HUP; umask 077; : > {log}; umask 022; "
              f"{daemon} < /dev/null >> {log} 2>&1 & echo $!")
    started = subprocess.run([*sudo(), "sh", "-c", script], stdout=subprocess.PIPE, text=True)
    if started.returncode == 0:
        with open(g.pid_file, "w") as f:
            f.write(started.stdout.strip())
        time.sleep(2)
    if not (pid := standalone_pid()):
        unmount_rootfs()
        fail(f"Firegex failed to start: see {g.log_file}")
    puts(f"Firegex started successfully (PID: {pid})", color=colors.green)
    puts(f"Web interface should be available at: {get_web_interface_url()}", color=colors.cyan)
    return 0

def standalone_stop() -> int:
    if pid := standalone_pid():
        puts(f"Stopping Firegex process (PID: {pid})...", color=colors.yellow)
        privileged([["kill", str(pid)]], "stop it")
        deadline = time.monotonic() + 10
        while standalone_pid() and time.monotonic() < deadline:
            time.sleep(0.5)
        if standalone_pid():
            puts("Process didn't stop gracefully, forcing termination...", color=colors.yellow)
            # With the engines it started, which would go on without it.
            privileged([["sh", "-c", f"pkill -KILL -P {pid}; kill -KILL {pid}"]], "kill it")
            time.sleep(1)
        if standalone_pid():
            fail("Failed to stop Firegex process")
        puts("Standalone mode stopped", color=colors.green)
    else:
        puts("Firegex is not running!", color=colors.yellow)
    unmount_rootfs()
    if os.path.exists(g.pid_file):
        os.remove(g.pid_file)
    return 0

def standalone_restart() -> int:
    standalone_stop()
    return standalone_start()

def standalone_status() -> int:
    puts("Standalone mode status:", color=colors.cyan, is_bold=True)
    if pid := standalone_pid():
        puts(f"Status: Running (PID: {pid})", color=colors.green)
        puts(f"Web interface: {get_web_interface_url()}", color=colors.cyan)
    else:
        puts("Status: Not running", color=colors.red)
        if os.path.exists(g.rootfs_path):
            puts(f"Rootfs: Available ({g.rootfs_path})", color=colors.white)
        else:
            puts("Rootfs: Not available", color=colors.yellow)
    return 0

def standalone_clear():
    if standalone_pid():
        fail("Firegex is running: use 'run.py stop --clear'")
    if not os.path.exists(g.rootfs_path):
        puts("Standalone rootfs not found", color=colors.yellow)
        return
    remove_rootfs()
    puts("Standalone rootfs cleared", color=colors.green)

# --- the running instance's own settings ---------------------------------------

#: Written into the running instance's own database. It reads them per request, so a
#: change lands on the next one instead of on the next restart. UPDATE first and INSERT
#: only if it changed nothing: the other order relies on catching an integrity error, which
#: leaves the caller unable to tell a key that was already there from a database that was
#: not writable.
_KV_WRITE = (
    "import sqlite3, sys\n"
    "conn = sqlite3.connect(sys.argv[1])\n"
    "for key, value in zip(sys.argv[2::2], sys.argv[3::2]):\n"
    "    if conn.execute('UPDATE keys_values SET value = ? WHERE key = ?', (value, key)).rowcount == 0:\n"
    "        conn.execute('INSERT INTO keys_values (key, value) VALUES (?, ?)', (key, value))\n"
    "conn.commit()\n"
    "conn.close()\n"
)

#: The same, the other way round. Empty for a key that is not there.
_KV_READ = (
    "import sqlite3, sys\n"
    "conn = sqlite3.connect(sys.argv[1])\n"
    "row = conn.execute('SELECT value FROM keys_values WHERE key = ?', (sys.argv[2],)).fetchone()\n"
    "print(row[0] if row else '')\n"
)


def in_instance(code: str, *argv: str) -> str | None:
    """Run Python against the instance's database, from inside the instance.

    Two ways in, because there are two ways firegex runs; one function, because a setting
    that applies under Docker and quietly does nothing standalone is a setting nobody can
    rely on. Returns what it printed, or None when there is no instance to ask.
    """
    if g.standalone_mode:
        if not firegex_db_exists():
            return None
        python = [*sudo(), "chroot", g.rootfs_path, "/bin/python3"]
    else:
        python = docker("exec", "firegex", "python3")
    try:
        # The hash of a password travels as a plain argv item rather than interpolated
        # into source, so it never needs shell or Python-string escaping.
        return subprocess.run([*python, "-c", code, DB_IN_INSTANCE, *argv], check=True,
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True).stdout.strip()
    except (subprocess.CalledProcessError, OSError):
        return None


def put_runtime_settings(pairs: dict) -> bool:
    """Write settings straight into the instance's database. False when there is none."""
    return in_instance(_KV_WRITE, *(item for pair in pairs.items() for item in pair)) is not None


def get_runtime_setting(key: str):
    """What the instance currently holds for a key, or None if it cannot be asked."""
    return in_instance(_KV_READ, key) or None


def show_config():
    puts("Current configuration:", color=colors.cyan, is_bold=True)
    puts(f"Port: {args.port}")
    puts(f"Host: {args.host}")
    puts(f"Socket dir: {args.socket_dir}")
    puts(f"Threads: {args.threads if args.threads > 0 else 'one per core'}")
    puts(f"Allowed IPs: {args.allowed_ips or 'any'}")
    puts(f"Proxy IP header: {args.proxy_ip_header}")
    puts(f"Authentication disabled: {args.unsafe_disable_auth}")
    # What the next start will do, and what the running one is actually doing: they
    # part company the moment authentication is turned off from the interface, which
    # lasts only as long as the process.
    live = get_runtime_setting("auth_disabled")
    if live is not None and (live == "1") != args.unsafe_disable_auth:
        puts(f"  (the running instance has it {'disabled' if live == '1' else 'enabled'} "
             f"right now — that lasts until it restarts)", color=colors.yellow)
    puts(f"Extra environment: {', '.join(f'{k}={v}' for k, v in sorted(args.env.items())) or 'none'}")
    puts(f"Config file: {g.configfile}")


def configure_auth():
    """Turn authentication off or back on, on the running instance and for the next start."""
    if args.unsafe_disable_auth:
        puts("Authentication disabled: every request reaching firegex becomes a full administrator", color=colors.red, is_bold=True)
    else:
        puts("Authentication enabled", color=colors.green)
    # Every half, or they disagree: the database is what the running process reads,
    # the config file is what the next "run.py start" comes up with, and the host key
    # is what a container Docker starts again by itself comes up with — its own
    # environment being the one it was created with, older than this.
    value = "1" if args.unsafe_disable_auth else "0"
    if put_runtime_settings({"auth_disabled": value, "auth_disabled_host": value}):
        puts("Applied to the running instance immediately, and kept for the next start.", color=colors.green)
    else:
        puts("Firegex is not running: the change is kept for the next start.", color=colors.yellow)
    # Only when nothing on this same command line is about to set one: warning here about
    # a password that is two lines away from existing would be a warning about nothing.
    if not args.unsafe_disable_auth and args.password is None \
            and get_runtime_setting("password") is None:
        # Otherwise the interface answers with the "choose a password" screen and the
        # operator has no idea which of the two things they did caused it.
        puts("There is no password set, so firegex will ask for one to be chosen.", color=colors.yellow)
        puts("Set it here instead with 'python3 run.py config --password'.", color=colors.yellow)


def configure_password():
    password = args.password or ask_password("a new password")
    if len(password) < 8:
        fail("Error: The password has to be at least 8 char long")
    if not put_runtime_settings({"password": hash_psw(password)}):
        fail("Error: Firegex is not running and no standalone data found.")
    puts("Password changed successfully! It will take effect immediately.", color=colors.green)

    # Setting a password is asking for one to be asked for. A password that is stored
    # and not in force is worse than no password, because it reads as one — so when
    # authentication is off, this turns it back on rather than reporting success and
    # leaving every caller an administrator. Both halves, or the two would disagree
    # until the next restart: the database is what the running process reads, the
    # config file is what the next one comes up with.
    #
    # Not when the same command line also said otherwise. --unsafe-disable-auth
    # passed here is an explicit instruction and wins; --keep-auth-disabled is for
    # the one case where storing a password without putting it in force is the point
    # — an instance held open behind a proxy that authenticates, with a password kept
    # ready for the day it is not.
    if get_runtime_setting("auth_disabled") != "1":
        return
    if args.keep_auth_disabled or "unsafe_disable_auth" in args.given:
        puts("Authentication stays disabled, so nothing asks for it yet.", color=colors.yellow)
        puts("Put it in force with 'python3 run.py config --no-unsafe-disable-auth'.", color=colors.yellow)
        return
    save_config({**load_config(), "unsafe_disable_auth": False})
    put_runtime_settings({"auth_disabled": "0", "auth_disabled_host": "0"})
    puts("Authentication was disabled on this instance: turned back on, so the new "
         "password is asked for.", color=colors.green, is_bold=True)
    puts("Pass --keep-auth-disabled to store a password without putting it in force.",
         color=colors.yellow)


def configure() -> int:
    """Handle config command"""
    if args.show:
        show_config()
        return 0
    if not args.given and args.password is None:
        puts("No configuration changes specified. Use --show to view current configuration.", color=colors.yellow)
        return 0
    # Stored already, as with any command that takes these: what is left is to say so, and
    # to reach the running instance with the two that can.
    for name in ("port", "host", "socket_dir", "threads", "allowed_ips", "proxy_ip_header"):
        if name in args.given:
            puts(f"{name.replace('_', ' ').capitalize()} set to: {args.given[name]}", color=colors.green)
    for item in args.given.get("env", ()):
        key = item.split("=", 1)[0].strip()
        puts(f"{key} set to: {args.env[key]}" if key in args.env else f"{key} removed", color=colors.green)
    if set(args.given) - {"unsafe_disable_auth"}:
        puts("It applies on the next start or restart.", color=colors.yellow)
    if "unsafe_disable_auth" in args.given:
        configure_auth()
    if args.password is not None:
        configure_password()
    puts(f"Configuration saved to {g.configfile}", color=colors.green)
    return 0


def main() -> int:
    g.standalone_mode = should_use_standalone()
    if g.standalone_mode:
        if not is_linux():
            puts("Standalone mode only works on Linux!", color=colors.red)
            fail("Please install Docker and Docker Compose.")
        if args.command != "config":
            puts("Using standalone mode" if args.standalone or standalone_pid() else
                 "Docker not available or in rootless mode, using standalone mode", color=colors.cyan)
        if not is_root():
            puts("Standalone mode requires root privileges. 'sudo' will be used.", color=colors.yellow)

    if args.command == "config":
        return configure()
    clear = standalone_clear if g.standalone_mode else docker_clear
    if args.clear and args.command != "stop":
        clear()
    code = 0
    if args.command:
        run = {
            "start": (docker_start, standalone_start),
            "stop": (docker_stop, standalone_stop),
            "restart": (docker_restart, standalone_restart),
            "status": (docker_status, standalone_status),
            "compose": (docker_compose, None),
        }[args.command][g.standalone_mode]
        if run is None:
            fail("Command not supported in standalone mode")
        code = run()
    if args.clear and args.command == "stop":
        clear()
    if args.logs and code == 0:
        return subprocess.run([*sudo(), "tail", "-f", g.log_file]).returncode \
            if g.standalone_mode else compose("logs", "-f")
    return code


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print()
