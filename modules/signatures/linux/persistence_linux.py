# Linux persistence, from the kernel's side of DRAKVUF's trace: the files a
# process created or opened to change (syscall + filetracer), and the
# commands it ran (procmon). Paths are matched as the process named them,
# made absolute against its working directory.

import re

from lib.cuckoo.common.abstracts import Signature  # noqa: F401  (CAPE's loader convention)
from modules.signatures.drakvuf_utils import (
    HOME, KernelSignature, PathSignature, FdTable, Programs, CHMOD_SERVICES, FS_IOC_SETFLAGS, O_CREAT, OPEN_SERVICES,
    any_match, arg, compile_all, exec_info, label, name, ok, open_flags, path_of, to_int, u32,
)

# The programs a trojanized system binary is usually one of: the SSH
# daemon and client (Ebury, the XZ-era backdoors, Kobalos), login and
# privilege tools that see passwords, and the tools a rootkit replaces to
# hide (t0rn, Adore's userland, every "ps/ls/netstat" kit).
SENSITIVE_BINARIES = (
    "sshd", "ssh", "scp", "sftp", "sftp-server", "ssh-agent", "ssh-keygen", "ssh-add", "login", "su",
    "sudo", "sudoedit", "passwd", "chsh", "chfn", "newgrp", "gpasswd", "pkexec", "polkit-agent-helper-1",
    "unix_chkpwd", "ps", "ls", "dir", "find", "top", "htop", "pstree", "pgrep", "pkill", "kill", "killall",
    "netstat", "ss", "lsof", "ip", "ifconfig", "route", "w", "who", "last", "lastlog", "uptime", "du", "df",
    "dmesg", "journalctl", "systemctl", "crontab", "cron", "crond", "atd", "rsyslogd", "syslog-ng",
    "auditd", "auditctl", "chattr", "lsattr", "stat", "md5sum", "sha256sum", "strings", "file", "ldd",
    "bash", "sh", "dash", "zsh", "busybox", "init", "systemd", "agetty", "getty", "dbus-daemon",
    "curl", "wget", "tar", "gzip", "python", "python3", "perl", "iptables", "nft", "tcpdump",
)
_BIN_DIRS = r"^/(?:usr/(?:local/)?)?s?bin/"


class _Persistence(PathSignature):
    name = None     # a base: never loaded (RunSignatures._should_load_signature)
    categories = ["persistence"]
    severity = 2
    held_for_manager = True


class PersistenceCron(_Persistence):
    name = "linux_persistence_cron"
    description = "Installs a cron job"
    ttps = ["T1053", "T1053.003"]
    paths = (r"^/etc/crontab$", r"^/etc/cron\.(?:d|hourly|daily|weekly|monthly|yearly)/",
             r"^/var/spool/cron/(?!atjobs|atspool)", r"^/etc/anacrontab$", r"^/var/spool/anacron/",
             r"^/etc/cron\.(?:allow|deny)$")
    commands = (r"(?:^|[/\s])crontab\s+(?!-l\b)(?:-u\s+\S+\s+)?(?:-|\S+)\s*$", r"(?:^|[/\s])crontab\s+-e\b",
                r"\|\s*crontab\s+-\s*$")


class PersistenceAt(_Persistence):
    name = "linux_persistence_at"
    description = "Schedules a command with at or batch"
    ttps = ["T1053", "T1053.002"]
    paths = (r"^/var/spool/cron/at(?:jobs|spool)/", r"^/var/spool/at/", r"^/etc/at\.(?:allow|deny)$")
    commands = (r"(?:^|[/\s])(?:at|batch)\s+(?:-f\s+\S+\s+)?(?:now|midnight|noon|teatime|tomorrow|\d)",
                r"\|\s*(?:at|batch)\b")


class PersistenceSystemd(_Persistence):
    name = "linux_persistence_systemd"
    description = "Creates or changes a systemd unit, timer or drop-in, or enables one"
    ttps = ["T1543", "T1543.002", "T1053", "T1053.006"]
    paths = (r"^/(?:etc|usr/lib|lib|run|usr/local/lib)/systemd/(?:system|user)(?:\.control)?/",
             r"^/(?:etc|usr/lib|lib)/systemd/(?:system|user)-preset/",
             HOME + r"/\.config/systemd/user/", HOME + r"/\.local/share/systemd/user/",
             r"^/etc/systemd/(?:system|user)\.conf(?:\.d/|$)")
    commands = (r"systemctl\s+(?:--\S+\s+)*(?:enable|link|reenable|preset|add-wants|add-requires|set-property)\b",
                r"systemd-run\s+.*(?:--on-calendar|--on-boot|--on-unit-active|--on-active|--unit)",
                r"update-rc\.d\s+\S+\s+(?:defaults|enable)", r"chkconfig\s+(?:--add|\S+\s+on)")


class PersistenceSystemdGenerator(_Persistence):
    name = "linux_persistence_systemd_generator"
    description = "Installs a systemd generator, which runs as root early in every boot"
    severity = 3
    ttps = ["T1543", "T1543.002"]
    paths = (r"^/(?:etc|usr/lib|lib|run|usr/local/lib)/systemd/(?:system|user)-generators/",
             r"^/(?:etc|usr/lib|lib)/systemd/(?:system|user)-environment-generators/",
             r"^/usr/lib/environment\.d/")


class PersistenceInitScripts(_Persistence):
    name = "linux_persistence_init_scripts"
    description = "Creates or changes a SysV init, rc.local or upstart script"
    ttps = ["T1037", "T1037.004"]
    paths = (r"^/etc/init\.d/", r"^/etc/rc\.local$", r"^/etc/rc\.d/", r"^/etc/rc[0-6S]\.d/",
             r"^/etc/init/[^/]+\.conf$", r"^/etc/inittab$", r"^/etc/rc\.common$")


class PersistenceShellProfile(_Persistence):
    name = "linux_persistence_shell_profile"
    description = "Changes a shell start-up file, run at every login or interactive shell"
    ttps = ["T1546", "T1546.004"]
    paths = (HOME + r"/\.(?:bashrc|bash_profile|bash_login|bash_logout|profile|zshrc|zprofile|zshenv|zlogin|"
                    r"zlogout|cshrc|tcshrc|kshrc|mkshrc|inputrc)$",
             r"^/etc/(?:profile|bash\.bashrc|bashrc|zshrc|zprofile|zshenv|zlogin|zlogout|csh\.cshrc|csh\.login|"
             r"bash\.bash_logout|zsh/[^/]+|mksh/[^/]+)$",
             r"^/etc/profile\.d/", HOME + r"/\.config/fish/", r"^/etc/fish/", r"^/etc/bash_completion\.d/",
             r"^/usr/share/bash-completion/completions/")


class PersistenceEnvironment(_Persistence):
    name = "linux_persistence_environment"
    description = "Changes the environment every session starts with (where LD_PRELOAD can be set for all)"
    severity = 3
    ttps = ["T1546", "T1574", "T1574.006"]
    paths = (r"^/etc/environment$", r"^/etc/environment\.d/", r"^/etc/security/pam_env\.conf$",
             HOME + r"/\.pam_environment$", HOME + r"/\.config/environment\.d/")


class PersistenceXdgAutostart(_Persistence):
    name = "linux_persistence_xdg_autostart"
    description = "Installs a desktop autostart entry or session script"
    ttps = ["T1547", "T1547.013"]
    paths = (HOME + r"/\.config/autostart/", r"^/etc/xdg/autostart/", HOME + r"/\.local/share/applications/[^/]+\.desktop$",
             r"^/usr/(?:local/)?share/applications/[^/]+\.desktop$",
             HOME + r"/\.(?:xinitrc|xsession|xsessionrc|xprofile|xserverrc|Xsession)$",
             r"^/etc/X11/(?:xinit/xinitrc|Xsession\.d/|xinit/xinitrc\.d/)",
             HOME + r"/\.local/share/gnome-shell/extensions/", HOME + r"/\.config/lxsession/",
             HOME + r"/\.config/plasma-workspace/(?:env|shutdown)/", HOME + r"/\.kde4?/Autostart/")


class PersistenceAuthorizedKeys(_Persistence):
    name = "linux_persistence_authorized_keys"
    description = "Adds an SSH authorized key, a login that bypasses the password"
    severity = 3
    ttps = ["T1098", "T1098.004"]
    paths = (HOME + r"/\.ssh/authorized_keys2?$", r"^/var/lib/[^/]+/\.ssh/authorized_keys2?$",
             r"^/etc/ssh/authorized_keys", r"^/etc/dropbear/authorized_keys$")


class SshdConfigModification(_Persistence):
    name = "linux_sshd_config_modification"
    description = "Changes the SSH server's or client's configuration, or a script SSH runs at login"
    severity = 3
    ttps = ["T1098", "T1098.004", "T1556"]
    paths = (r"^/etc/ssh/sshd_config(?:\.d/.*)?$", r"^/etc/ssh/ssh_config(?:\.d/.*)?$", r"^/etc/ssh/sshrc$",
             HOME + r"/\.ssh/(?:rc|config|environment)$", r"^/etc/ssh/ssh_host_[^/]+$",
             r"^/etc/default/(?:ssh|sshd|dropbear)$", r"^/etc/dropbear/")
    commands = (r"sed\s+.*(?<!\S)(?>\S*?-i)\S*\s+.*(?:PermitRootLogin|PasswordAuthentication|AuthorizedKeys|PubkeyAuthentication)",)


class SystemBinaryModification(_Persistence):
    """Not a package manager (PathSignature): a sample's own process that
    writes, renames over or truncates a program."""

    name = "linux_system_binary_modification"
    description = "Replaces or changes a system program (trojanized sshd or core utility)"
    severity = 3
    categories = ["persistence", "stealth"]
    ttps = ["T1554", "T1036"]
    paths = (_BIN_DIRS + r"[^/]+$", r"^/(?:usr/)?lib(?:exec)?/(?:openssh|ssh)/", r"^/usr/libexec/[^/]+$",
             r"^/(?:usr/)?lib/systemd/systemd[^/]*$", r"^/sbin/init$")
    kinds = ("write", "delete")

    def on_complete(self):
        if not self.hits():
            return False
        names = {entry.get("file", "").rsplit("/", 1)[-1] for entry in self.entries()}
        sensitive = sorted(names.intersection(SENSITIVE_BINARIES))
        if sensitive:
            self.data.append({"sensitive_binaries": ", ".join(sensitive)})
        else:
            self.severity = 2
        return True


class SystemLibraryModification(_Persistence):
    name = "linux_system_library_modification"
    description = ("Replaces or adds a shared library in a system library directory (libkeyutils of Ebury, "
                   "a backdoored libc, libpam, liblzma or libprocps)")
    severity = 3
    categories = ["persistence", "stealth"]
    ttps = ["T1554", "T1574"]
    paths = (r"^/(?:usr/)?lib(?:32|64|x32)?/(?:[a-z0-9_]+-linux-gnu[a-z]*/)?[^/]+\.so(?:\.[0-9.]+)?$",
             r"^/usr/local/lib(?:64)?/[^/]+\.so(?:\.[0-9.]+)?$")
    kinds = ("write",)


class PersistencePam(_Persistence):
    name = "linux_persistence_pam"
    description = "Changes PAM's configuration or a PAM module, which sees every password and login"
    severity = 3
    categories = ["persistence", "stealth", "credential_access"]
    ttps = ["T1556", "T1556.003"]
    paths = (r"^/etc/pam\.d/", r"^/etc/pam\.conf$",
             r"^/(?:usr/)?lib(?:32|64)?/(?:[a-z0-9_]+-linux-gnu/)?security/pam_[^/]+\.so$",
             r"^/etc/security/(?:access|group|limits|namespace|time|faillock|pwquality)\.conf$")


class PersistenceNss(_Persistence):
    name = "linux_persistence_nss"
    description = "Changes the name service switch or adds an NSS module, loaded by every process resolving users or hosts"
    severity = 3
    ttps = ["T1556", "T1574"]
    paths = (r"^/etc/nsswitch\.conf$", r"^/(?:usr/)?(?:local/)?lib(?:32|64)?/(?:[^/]+/)?libnss_[^/]+\.so(?:\.[0-9.]+)?$")


class LdSoConfModification(_Persistence):
    name = "linux_ld_so_conf_modification"
    description = "Changes the dynamic linker's library search path (ld.so.conf)"
    severity = 3
    categories = ["persistence", "stealth"]
    ttps = ["T1574", "T1574.006"]
    paths = (r"^/etc/ld\.so\.conf$", r"^/etc/ld\.so\.conf\.d/")


class PersistenceUdev(_Persistence):
    name = "linux_persistence_udev"
    description = "Installs a udev rule, which runs a program as root on device events"
    severity = 3
    ttps = ["T1546", "T1546.017"]
    paths = (r"^/(?:etc|lib|usr/lib|run)/udev/rules\.d/",)


class PersistenceMotd(_Persistence):
    name = "linux_persistence_motd"
    description = "Installs a message-of-the-day script, run as root at every SSH login"
    ttps = ["T1037"]
    paths = (r"^/etc/update-motd\.d/", r"^/usr/lib/update-notifier/")


class PersistencePackageManagerHook(_Persistence):
    name = "linux_persistence_package_manager_hook"
    description = "Installs a package manager hook or maintainer script, run as root on installs and updates"
    ttps = ["T1546", "T1546.016"]
    paths = (r"^/etc/apt/apt\.conf(?:\.d/.*)?$", r"^/etc/yum/pluginconf\.d/", r"^/usr/lib/yum-plugins/",
             r"^/etc/dnf/plugins/", r"/site-packages/dnf-plugins/",
             r"^/var/lib/dpkg/info/[^/]+\.(?:postinst|preinst|prerm|postrm|triggers|config)$",
             r"^/etc/rpm/", r"^/usr/lib/rpm/macros", r"^/etc/pacman\.d/hooks/", r"^/usr/share/libalpm/hooks/")


class PersistenceGitHook(_Persistence):
    name = "linux_persistence_git_hook"
    description = "Installs a git hook or sets a git command hook (core.hooksPath, core.pager, core.fsmonitor)"
    ttps = ["T1546"]
    paths = (r"/\.git/hooks/[^/]+$", HOME + r"/\.gitconfig$", r"^/etc/gitconfig$", HOME + r"/\.config/git/config$")
    commands = (r"git\s+config\s+.*(?:core\.hooksPath|core\.pager|core\.fsmonitor|core\.sshCommand|"
                r"credential\.helper|alias\.\S+\s+!)",)


class PersistencePythonStartup(_Persistence):
    name = "linux_persistence_python_startup"
    description = "Installs a Python start-up hook (.pth, sitecustomize, usercustomize), run by every Python process"
    ttps = ["T1546", "T1546.018"]
    paths = (r"/(?:site|dist)-packages/[^/]+\.pth$", r"/(?:site|dist)-packages/(?:sitecustomize|usercustomize)\.py$",
             r"/python[23][^/]*/(?:sitecustomize|usercustomize)\.py$")


class PersistenceNetworkHook(_Persistence):
    name = "linux_persistence_network_hook"
    description = "Installs a script run on network events (NetworkManager dispatcher, if-up.d, ppp, dhclient hooks)"
    ttps = ["T1546"]
    paths = (r"^/(?:etc|usr/lib)/NetworkManager/dispatcher\.d/", r"^/etc/network/if-(?:up|down|pre-up|post-down)\.d/",
             r"^/etc/ppp/ip-(?:up|down)(?:\.d/|$)", r"^/etc/dhcp/dhclient-(?:enter|exit)-hooks\.d/",
             r"^/etc/networkd-dispatcher/")


class PersistenceLogrotate(_Persistence):
    name = "linux_persistence_logrotate"
    description = "Changes logrotate's configuration, whose scripts run as root daily"
    ttps = ["T1546"]
    paths = (r"^/etc/logrotate\.conf$", r"^/etc/logrotate\.d/")


class PersistenceDbusService(_Persistence):
    name = "linux_persistence_dbus_service"
    description = "Installs a D-Bus service file or policy, which starts a program on activation"
    ttps = ["T1543", "T1546"]
    paths = (r"^/usr/(?:local/)?share/dbus-1/(?:system-)?services/", r"^/(?:etc|usr/share)/dbus-1/(?:system|session)\.d/",
             HOME + r"/\.local/share/dbus-1/services/")


class PolkitRuleModification(_Persistence):
    name = "linux_polkit_rule_modification"
    description = "Changes a polkit rule or action, which grants privileged operations"
    severity = 3
    categories = ["persistence", "privilege_escalation"]
    ttps = ["T1548"]
    paths = (r"^/etc/polkit-1/(?:rules\.d|localauthority)/", r"^/usr/share/polkit-1/(?:rules\.d|actions)/",
             r"^/var/lib/polkit-1/localauthority/")


class BootConfigurationModification(_Persistence):
    name = "linux_boot_configuration_modification"
    description = "Changes the boot loader, kernel images or initramfs, which run before the operating system"
    severity = 3
    ttps = ["T1542", "T1037"]
    paths = (r"^/boot/", r"^/etc/default/grub(?:\.d/.*)?$", r"^/etc/grub\.d/", r"^/etc/initramfs-tools/",
             r"^/usr/share/initramfs-tools/(?:scripts|hooks)/", r"^/usr/lib/dracut/modules\.d/",
             r"^/etc/dracut\.conf(?:\.d/.*)?$", r"^/etc/mkinitcpio\.conf$", r"^/efi/", r"^/etc/kernel/(?:postinst|preinst)\.d/")
    commands = (r"(?:update-initramfs|mkinitramfs|dracut|mkinitcpio)\s+(?:-[uck]|-f|--force|-P)",
                r"(?:update-grub|grub2?-mkconfig|grub2?-install|grubby\s+--update-kernel)\b", r"efibootmgr\s+.*-[cC]\b")


class UsermodeHelperHijack(_Persistence):
    """The kernel runs these as root itself: core_pattern's `|program` on a
    crash, modprobe for an unknown executable format, hotplug and
    uevent_helper on device events, a binfmt_misc interpreter for every
    file it matches."""

    name = "linux_usermode_helper_hijack"
    description = "Sets a program the kernel runs as root (core_pattern, modprobe path, hotplug helper, binfmt_misc)"
    severity = 3
    categories = ["persistence", "privilege_escalation"]
    ttps = ["T1546", "T1068"]
    paths = (r"^/proc/sys/kernel/(?:core_pattern|modprobe|hotplug)$", r"^/sys/kernel/uevent_helper$",
             r"^/proc/sys/fs/binfmt_misc/register$", r"^/(?:etc|usr/lib|run)/binfmt\.d/")
    commands = (r"sysctl\s+(?:-w\s+)?kernel\.(?:core_pattern|modprobe|hotplug)\s*=",)


class AccountManipulation(_Persistence):
    name = "linux_account_manipulation"
    description = "Creates or changes a user account, a password or sudo rights"
    severity = 3
    ttps = ["T1136", "T1136.001", "T1098"]
    paths = (r"^/etc/(?:passwd|shadow|group|gshadow|subuid|subgid|sudoers|doas\.conf)$", r"^/etc/sudoers\.d/",
             r"^/etc/(?:passwd|shadow|group|gshadow)[-+]$", r"^/etc/security/opasswd$")
    commands = (r"(?:^|[/\s])(?:useradd|adduser|usermod|userdel|groupadd|groupmod|gpasswd|chpasswd|chage|vipw|visudo)\b",
                r"(?:^|[/\s])passwd\s+(?!-S\b)\S+", r"(?:^|[/\s])passwd\s*$", r"openssl\s+passwd\b")


class WebShellDrop(_Persistence):
    name = "linux_web_shell_drop"
    description = "Writes a server-side script into a web server's document root (web shell)"
    severity = 3
    ttps = ["T1505", "T1505.003"]
    paths = (r"^(?:/var/www|/srv/(?:www|http)|/usr/share/nginx/html|/usr/local/apache2/htdocs|/var/lib/tomcat[^/]*/webapps|"
             r"/opt/[^/]+/webapps|/usr/share/apache2?|/var/lib/nginx|/home/[^/]+/public_html)/.*"
             r"\.(?:php[0-9]?|phtml|phar|inc|jspx?|aspx?|ashx|cgi|pl|py|war|sh)$",)


class PackageManagerSteered(KernelSignature):
    """A genuine package manager that worked from a file of the sample's: its
    .deb, a source or key it added, a configuration, the program itself
    (Programs.steered). What it wrote is the package's, so the persistence
    signatures leave it out and this one says it once, by the signature each
    file is one for. An installer script that brings its own package does the
    same, and a reader is told what was installed; an install from the
    guest's own sources is not reported."""

    name = "linux_package_manager_steered"
    description = "Has the system's package manager install what it supplied (its own package, source, configuration or program)"
    severity = 2
    categories = ["persistence", "stealth"]
    ttps = ["T1546", "T1546.016"]
    filter_apinames = set(Programs.APIS)
    FILES = 20      # named per kind; `count` is of all

    def __init__(self, *args, **kwargs):
        KernelSignature.__init__(self, *args, **kwargs)
        self.fds = FdTable()

    def on_call(self, call, process):
        self.fds.feed(call, process.get("process_id"))
        self.running(call, process)
        return None

    def on_complete(self):
        runs = {run: why for run, why in self.fds.programs.steered().items() if run.held}
        if not runs:
            return False
        for run, why in list(runs.items())[:self.FILES]:
            self.data.append({"command": run.commands[0], "because": why})
        files = {}
        for run in runs:
            for signature, paths in run.held.items():
                files.setdefault(signature, {}).update(paths)
        sensitive = False
        for signature, paths in sorted(files.items()):
            known = [p for p in paths if p.rsplit("/", 1)[-1] in SENSITIVE_BINARIES]
            sensitive = sensitive or signature == "linux_system_binary_modification" and bool(known)
            self.data.append({"as": signature, "files": (known + [p for p in paths if p not in known])[:self.FILES],
                              "count": len(paths)})
        if sensitive or any(why.startswith("it replaced") for why in runs.values()):
            self.severity = 3
        return True


class SetuidSetgid(KernelSignature):
    """A file that gets S_ISUID or S_ISGID, from chmod or from the call that
    makes it (open, creat, mknod), or a security.capability attribute; chmod
    +s and setcap on the command line. Which capabilities the attribute has
    is in the process's memory, not in the trace: of setcap its command line
    says it, and cp and its like carry on what a file had. What a package
    manager does is the package's (PathSignature)."""

    name = "linux_setuid_setgid"
    description = "Makes a program setuid or setgid, or gives it capabilities, to run with raised privileges"
    severity = 3
    categories = ["persistence", "privilege_escalation"]
    ttps = ["T1548", "T1548.001"]
    _XATTR = frozenset(("setxattr", "lsetxattr", "fsetxattr"))
    _NODES = frozenset(("mknod", "mknodat"))
    filter_apinames = set(CHMOD_SERVICES) | FdTable.APIS | _XATTR | _NODES | {"do_execveat_common"}
    # setcap giving what packages give: to ping, to a web server, to a keyring
    _ORDINARY_CAPS = re.compile(r"\S+(?:\s+-q)?\s+(?:cap_(?:net_raw|net_admin|net_bind_service|net_broadcast|ipc_lock|sys_nice|sys_time|"
                                r"sys_resource|wake_alarm|perfmon|syslog),?)+(?:=|\+|=\+)[eip]+(?:\s+/\S+)+\s*")
    _COMMANDS = compile_all((r"chmod\s+(?:-\S+\s+)*(?:[ugoa]*\+[rwxX]*s|[2467][0-7]{3})\s",
                             r"setcap\s+.*cap_(?:setuid|setgid|sys_admin|dac_override|sys_ptrace|sys_module)",
                             r"install\s+.*-m\s*[2467][0-7]{3}\s"))

    def __init__(self, *args, **kwargs):
        KernelSignature.__init__(self, *args, **kwargs)
        self.fds = FdTable()
        self.ordinary = set()   # pids whose last exec has a command line as _ORDINARY_CAPS

    def on_call(self, call, process):
        pid = process.get("process_id")
        self.fds.feed(call, pid)
        programs = self.running(call, process)
        info = exec_info(call)
        if info is not None:
            (self.ordinary.add if self._ORDINARY_CAPS.fullmatch(info["cmdline"]) else self.ordinary.discard)(pid)
            if any_match(self._COMMANDS, info["cmdline"]):
                self.hit({"command": info["cmdline"], "process": label(process)})
            return None
        service = name(call)
        if not ok(call):
            return None
        if service in self._XATTR:
            program = programs.name(pid)
            if arg(call, "name") != "security.capability" or program in ("cp", "mv", "install", "rsync") \
                    or program == "setcap" and pid in self.ordinary:
                return None
            given = {"attribute": "security.capability"}
        elif service in CHMOD_SERVICES or service in self._NODES or service in OPEN_SERVICES and (open_flags(call) or 0) & O_CREAT:
            mode = to_int(arg(call, "mode"))
            mode = call.get("open_mode") if mode is None else mode      # openat2's, in a struct
            # The kernel takes 16 bits of it. More, in a record that does not say where the call came from, is an
            # engine's from before 2026-11-13: the address the call returns to
            if mode is None or not mode & 0o6000 or mode >> 16 and not to_int(call.get("caller")):
                return None
            given = {"mode": oct(mode & 0o7777)}
        else:
            return None
        if service in ("fchmod", "fsetxattr"):
            target = (self.fds.get(pid, arg(call, "fd")) or {}).get("path") or arg(call, "FileName")
        else:
            target = path_of(call)
        manager = programs.manager(pid)
        if manager is not None:
            if target:
                manager.held.setdefault(self.name, {})[target] = True
            return None
        self.hit({"file": target, **given, "process": label(process)})
        return None


class ImmutableAttribute(KernelSignature):
    """FS_IOC_SETFLAGS on a file (chattr's ioctl: +i immutable, +a
    append-only) or chattr run. Miners lock their cron files and
    ld.so.preload this way, and bots their own binary."""

    name = "linux_immutable_attribute"
    description = "Sets file attributes (immutable or append-only) so the file cannot be removed or changed"
    severity = 2
    categories = ["persistence", "stealth"]
    ttps = ["T1222", "T1222.002"]
    filter_apinames = FdTable.APIS | {"ioctl", "do_execveat_common"}
    _COMMANDS = compile_all((r"chattr\s+(?:-\S+\s+)*[+=-]\S*[ia]",))
    _FSSETXATTR = 0x401C5820    # FS_IOC_FSSETXATTR: the same attributes, and a project's number

    def __init__(self, *args, **kwargs):
        KernelSignature.__init__(self, *args, **kwargs)
        self.fds = FdTable()

    def on_call(self, call, process):
        pid = process.get("process_id")
        self.fds.feed(call, pid)
        info = exec_info(call)
        if info is not None:
            if any_match(self._COMMANDS, info["cmdline"]):
                self.hit({"command": info["cmdline"], "process": label(process)})
            return None
        request = u32(arg(call, "request"))
        if name(call) != "ioctl" or not ok(call) or request not in FS_IOC_SETFLAGS and request != self._FSSETXATTR:
            return None
        entry = self.fds.get(pid, arg(call, "fd")) or {}
        self.hit({"file": entry.get("path") or arg(call, "FileName") or "fd " + str(arg(call, "fd")),
                  "process": label(process)})
        return None
