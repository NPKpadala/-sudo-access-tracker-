"""Which sudo grants actually hand out root.

The list below is the practical core of what makes a "restricted" sudo rule
equivalent to full root.  Nearly every one of these binaries can be talked into
spawning a shell, writing an arbitrary file, or loading arbitrary code -- so
``alice ALL=(root) NOPASSWD: /usr/bin/find`` is not a narrow grant, it is root
with extra steps.  The categories mirror the public GTFOBins research.
"""

import os
import re

# basename -> (category, why it is equivalent to root)
ESCALATION_BINARIES = {}


def _register(category, why, names):
    for name in names:
        ESCALATION_BINARIES[name] = (category, why)


_register("shell", "spawns an interactive root shell directly", [
    "sh", "bash", "dash", "zsh", "ksh", "csh", "tcsh", "fish", "busybox",
    "su", "login", "screen", "tmux", "script",
])
_register("interpreter", "runs arbitrary attacker-supplied code as root", [
    "python", "python2", "python3", "perl", "ruby", "php", "node", "lua",
    "tclsh", "expect", "gdb", "awk", "gawk", "mawk", "nawk", "sed", "ed",
    "jjs", "irb", "pry", "R", "Rscript", "julia",
    # Database clients: psql's \\! and mysql's \\! both shell out.
    "psql", "mysql", "mongo", "mongosh", "sqlplus",
])
_register("editor", "shells out from within the editor (:!sh and friends)", [
    "vi", "vim", "nvim", "view", "vimdiff", "emacs", "nano", "pico", "ex",
    "joe", "ne", "sudoedit", "visudo", "crontab",
])
_register("pager", "escapes to a shell with !command", [
    "less", "more", "most", "man", "pinfo", "git", "watch",
])
_register("file-write", "writes or replaces any file on the system as root", [
    "tee", "dd", "cp", "mv", "install", "tar", "cpio", "rsync", "zip",
    "unzip", "7z", "gzip", "bsdtar", "shred", "truncate", "sqlite3",
])
_register("file-read", "reads any file on the system, including /etc/shadow", [
    "cat", "head", "tail", "od", "xxd", "hexdump", "strings", "base64",
    "cut", "paste", "nl", "grep", "egrep", "zgrep",
])
_register("permission", "grants itself root by changing ownership or mode", [
    "chmod", "chown", "chgrp", "setfacl", "chattr", "passwd", "usermod",
    "useradd", "groupadd", "gpasswd", "chpasswd", "adduser", "newusers",
])
_register("exec-wrapper", "runs any command you name as root", [
    "env", "nice", "ionice", "nohup", "timeout", "xargs", "find", "flock",
    "setarch", "stdbuf", "taskset", "unshare", "chroot", "runuser", "capsh",
    "systemd-run", "at", "batch", "make", "cmake", "ninja",
])
_register("service-manager", "runs arbitrary units or scripts as root", [
    "systemctl", "service", "initctl", "rc-service", "supervisorctl",
    "journalctl",
])
_register("container", "mounts the host filesystem into a root container", [
    "docker", "podman", "nerdctl", "ctr", "kubectl", "crictl", "lxc",
    "machinectl", "virsh",
])
_register("package-manager", "executes maintainer scripts as root", [
    "apt", "apt-get", "aptitude", "dpkg", "yum", "dnf", "rpm", "zypper",
    "pip", "pip3", "gem", "npm", "yarn", "cpan", "snap", "flatpak",
    "easy_install", "ansible", "ansible-playbook", "puppet", "chef-client",
    "salt", "salt-call",
])
_register("kernel", "loads code into the kernel", [
    "insmod", "modprobe", "rmmod", "kexec", "mount", "umount", "losetup",
    "sysctl", "iptables", "nft", "ip",
])
_register("network", "reads and writes arbitrary files over the network", [
    "nc", "ncat", "netcat", "socat", "ssh", "scp", "sftp", "ftp", "curl",
    "wget", "rsh", "telnet", "tcpdump", "nmap", "smbclient",
])

# Categories where the *logged command line does not tell you what happened*.
# `sudo su -` is one auth-log entry covering an entire root session; `sudo vim`
# logs the filename but neither the edit nor the `:!bash` that escaped to a
# shell. These are the grants that need session recording (log_output) to be
# auditable at all -- every other category is at least honestly described by
# its own command line.
OPAQUE_CATEGORIES = frozenset((
    "all", "shell", "interpreter", "editor", "pager", "exec-wrapper",
    "container", "service-manager", "package-manager", "wildcard-binary",
))

def is_opaque(command):
    """True when the logged command name does not reveal what was done."""
    category, _why = classify_command(command)
    return category in OPAQUE_CATEGORIES


# Sub-commands that make an otherwise-safe binary dangerous.
RISKY_SUBCOMMANDS = {
    "systemctl": ("edit", "link", "set-property", "cat"),
    "docker": ("run", "exec", "cp", "build"),
    "kubectl": ("exec", "run", "cp", "port-forward"),
    "git": ("config", "-c", "difftool", "help"),
    "apt-get": ("update", "install", "-o"),
    "tar": ("--to-command", "-I", "--use-compress-program", "--checkpoint"),
    "find": ("-exec", "-execdir", "-fprintf"),
    "rsync": ("-e", "--rsh"),
    "zip": ("-T", "-TT", "--unzip-command"),
}

_QUOTED = re.compile(r'^["\'](.*)["\']$')


def command_basename(command):
    """Best-effort binary name for a sudoers command entry."""
    text = (command or "").strip()
    if not text:
        return ""
    match = _QUOTED.match(text)
    if match:
        text = match.group(1)
    first = text.split()[0] if text.split() else text
    return os.path.basename(first)


def classify_command(command):
    """Return ``(category, why)`` when a command grants effective root."""
    if command == "ALL":
        return "all", "unrestricted: every command on the host"
    base = command_basename(command)
    if not base:
        return None, None
    # A wildcard in the binary itself, e.g. /usr/bin/* or /opt/app/*/run.sh
    if "*" in base or "?" in base:
        return "wildcard-binary", ("the wildcard matches binaries that do not "
                                   "exist yet, including ones an attacker adds")
    hit = ESCALATION_BINARIES.get(base)
    if hit:
        return hit
    return None, None


def argument_risks(command):
    """Flag risky *argument* patterns in an otherwise-narrow command."""
    problems = []
    text = (command or "").strip()
    if text == "ALL":
        return problems
    parts = text.split()
    if not parts:
        return problems
    binary = parts[0]
    args = parts[1:]
    base = os.path.basename(binary)

    if not binary.startswith("/") and binary != "ALL":
        problems.append((
            "relative path",
            "the command is not an absolute path, so it resolves through the "
            "invoking user's PATH and can be replaced with any binary"))

    if args and args[-1] == "*":
        problems.append((
            "trailing wildcard",
            "a trailing '*' lets the caller append any arguments, including "
            "ones that make the binary read, write or execute anything"))
    elif any("*" in a or "?" in a for a in args):
        problems.append((
            "wildcard argument",
            "wildcards in arguments frequently match more than intended; "
            "sudo matches them with fnmatch, not shell globbing"))

    if not args and base in ("systemctl", "docker", "kubectl", "git", "tar",
                             "find", "rsync", "apt-get", "yum", "dnf"):
        problems.append((
            "no argument restriction",
            "the binary is allowed with any sub-command, which includes its "
            "shell-escaping ones"))

    for arg in args:
        for risky in RISKY_SUBCOMMANDS.get(base, ()):
            if arg == risky:
                problems.append((
                    "risky sub-command",
                    "'%s %s' can be used to execute arbitrary code as root"
                    % (base, risky)))

    if ".." in text:
        problems.append((
            "path traversal",
            "'..' in a permitted path lets the caller step outside the "
            "directory the rule intended to scope"))

    return problems
