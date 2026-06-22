"""Sandbox backends for shell command execution.

To add a new backend, implement a function with the signature:
    _wrap_<name>(command: str, workspace: str, cwd: str) -> str
and register it in _BACKENDS below.
"""

import shlex
from pathlib import Path

from nanobot.config.paths import get_media_dir


def _bwrap(command: str, workspace: str, cwd: str) -> str:
    """Wrap command in a bubblewrap sandbox (requires bwrap in container).

    Only the workspace is bind-mounted read-write; its parent dir (which holds
    config.json) is hidden behind a fresh tmpfs.  The media directory is
    bind-mounted read-only so exec commands can read uploaded attachments.
    """
    ws = Path(workspace).resolve()
    media = get_media_dir().resolve()

    try:
        sandbox_cwd = str(ws / Path(cwd).resolve().relative_to(ws))
    except ValueError:
        sandbox_cwd = str(ws)

    required = ["/usr"]
    optional = [
        "/bin",
        "/lib",
        "/lib64",
        "/etc/alternatives",
        "/etc/ssl/certs",
        "/etc/resolv.conf",
        "/etc/ld.so.cache",
    ]

    args = ["bwrap", "--new-session", "--die-with-parent", "--setenv", "HOME", str(ws)]
    for p in required:
        args += ["--ro-bind", p, p]
    for p in optional:
        args += ["--ro-bind-try", p, p]
    args += [
        "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
        "--tmpfs", str(ws.parent),        # mask config dir
        "--dir", str(ws),                 # recreate workspace mount point
        "--bind", str(ws), str(ws),
        "--ro-bind-try", str(media), str(media),  # read-only access to media
        "--chdir", sandbox_cwd,
        "--", "sh", "-c", command,
    ]
    return shlex.join(args)


def _seatbelt_profile_string(value: str) -> str:
    """Quote a value for use as a Seatbelt profile string literal."""
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _seatbelt_ancestor_metadata_rules(*paths: Path) -> list[str]:
    """Allow metadata reads for ancestors needed to traverse allowed paths."""
    ancestors: set[str] = set()
    for path in paths:
        current = path.parent
        while current != current.parent:
            ancestors.add(str(current))
            current = current.parent
    ancestors.discard("/")
    return [
        f"(allow file-read-metadata (literal {_seatbelt_profile_string(path)}))"
        for path in sorted(ancestors)
    ]


def _seatbelt(command: str, workspace: str, cwd: str) -> str:
    """Wrap command in a macOS Seatbelt sandbox via sandbox-exec.

    Seatbelt restricts access by policy; unlike bubblewrap, it does not create
    a new filesystem namespace.  The workspace is writable, uploaded media is
    readable, and a workspace-local tmp directory is used instead of host /tmp.
    """
    ws = Path(workspace).resolve()
    media = get_media_dir().resolve()
    tmpdir = ws

    try:
        sandbox_cwd = str(ws / Path(cwd).resolve().relative_to(ws))
    except ValueError:
        sandbox_cwd = str(ws)

    ws_lit = _seatbelt_profile_string(str(ws))
    media_lit = _seatbelt_profile_string(str(media))
    profile = "\n".join([
        "(version 1)",
        "(deny default)",
        "(allow process-exec)",
        "(allow process-fork)",
        "(allow process-info* (target same-sandbox))",
        "(allow signal (target same-sandbox))",
        "(allow mach-priv-task-port (target same-sandbox))",
        "(allow user-preference-read)",
        "(allow sysctl-read)",
        "(allow sysctl-write (sysctl-name \"kern.tcsm_enable\"))",
        "(allow distributed-notification-post)",
        "(allow network*)",
        "(allow mach-lookup",
        '  (global-name "com.apple.SecurityServer")',
        '  (global-name "com.apple.audio.systemsoundserver")',
        '  (global-name "com.apple.bsd.dirhelper")',
        '  (global-name "com.apple.coreservices.launchservicesd")',
        '  (global-name "com.apple.distributed_notifications@Uv3")',
        '  (global-name "com.apple.FontObjectsServer")',
        '  (global-name "com.apple.fonts")',
        '  (global-name "com.apple.logd")',
        '  (global-name "com.apple.lsd.mapdb")',
        '  (global-name "com.apple.PowerManagement.control")',
        '  (global-name "com.apple.securityd.xpc")',
        '  (global-name "com.apple.system.logger")',
        '  (global-name "com.apple.system.notification_center")',
        '  (global-name "com.apple.system.opendirectoryd.libinfo")',
        '  (global-name "com.apple.system.opendirectoryd.membership")',
        ")",
        "(allow ipc-posix-shm)",
        "(allow ipc-posix-sem)",
        "(allow iokit-get-properties)",
        "(allow iokit-open",
        '  (iokit-registry-entry-class "IOSurfaceRootUserClient")',
        '  (iokit-registry-entry-class "RootDomainUserClient")',
        '  (iokit-user-client-class "IOSurfaceSendRight")',
        ")",
        '(allow system-socket (require-all (socket-domain AF_SYSTEM) (socket-protocol 2)))',
        '(allow file-ioctl (literal "/dev/null"))',
        '(allow file-ioctl (literal "/dev/zero"))',
        '(allow file-ioctl (literal "/dev/random"))',
        '(allow file-ioctl (literal "/dev/urandom"))',
        '(allow file-ioctl (literal "/dev/dtracehelper"))',
        '(allow file-ioctl (literal "/dev/tty"))',
        '(allow file-read* (literal "/"))',
        '(allow file-read* (subpath "/bin"))',
        '(allow file-read* (subpath "/sbin"))',
        '(allow file-read* (subpath "/usr"))',
        '(allow file-read* (subpath "/System"))',
        '(allow file-read* (subpath "/Library"))',
        '(allow file-read* (subpath "/private/etc"))',
        '(allow file-read* (subpath "/private/var/select"))',
        '(allow file-read* (subpath "/dev"))',
        *_seatbelt_ancestor_metadata_rules(ws, media),
        f"(allow file-read* (subpath {ws_lit}))",
        f"(allow file-write* (subpath {ws_lit}))",
        f"(allow file-read* (subpath {media_lit}))",
    ])

    inner = " ".join([
        "export",
        f"HOME={shlex.quote(str(ws))}",
        f"TMPDIR={shlex.quote(str(tmpdir))};",
        f"cd {shlex.quote(sandbox_cwd)};",
        "exec sh -c",
        shlex.quote(command),
    ])
    args = ["/usr/bin/sandbox-exec", "-p", profile, "sh", "-c", inner]
    return shlex.join(args)


_BACKENDS = {"bwrap": _bwrap, "seatbelt": _seatbelt}


def wrap_command(sandbox: str, command: str, workspace: str, cwd: str) -> str:
    """Wrap *command* using the named sandbox backend."""
    if backend := _BACKENDS.get(sandbox):
        return backend(command, workspace, cwd)
    raise ValueError(f"Unknown sandbox backend {sandbox!r}. Available: {list(_BACKENDS)}")
