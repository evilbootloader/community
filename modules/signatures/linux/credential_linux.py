# Linux credential access and collection, from the kernel's side of
# DRAKVUF's trace: the credential stores a process opened to read (a
# failed open of one is an attempt, and counts), the sockets of agents it
# connected to, and the memory of other processes it read (a refused read of
# that is none).

import re

from sandboxd.postprocessing.process_tree import cloned_pid
from modules.signatures.drakvuf_utils import (
    HOME, FdTable, KernelSignature, PathSignature, PtraceCalls, arg, compile_all, any_match, contacted_names, domain_in, endpoint, exec_info, label,
    memory_of, name, ok, open_flags, path_of, plugin, ret, to_int, O_PATH,
)


class _CredentialRead(PathSignature):
    """A credential store read by a process that is not its owner (a
    browser its own profile, a shell its own history)."""

    name = None     # a base: never loaded (RunSignatures._should_load_signature)
    owners = frozenset()

    def wanted(self, path, kind, call, process):
        return self.fds.programs.name(process.get("process_id")) not in self.owners \
            and PathSignature.wanted(self, path, kind, call, process)

    kinds = ("read",)
    require_success = False
    severity = 3
    categories = ["credential_access", "infostealer"]
    confidence = 80


class ShadowAccess(_CredentialRead):
    name = "linux_shadow_access"
    description = "Reads the password hashes (/etc/shadow, gshadow, opasswd)"
    ttps = ["T1003", "T1003.008"]
    paths = (r"^/etc/(?:shadow|gshadow|shadow-|gshadow-|master\.passwd|security/opasswd)$", r"^/etc/tcb/[^/]+/shadow$")
    commands = (r"(?:^|[/\s])unshadow\b", r"(?:cat|cp|tar|base64|xxd|grep|awk|head)\s+.*/etc/g?shadow\b",
                r"(?:john|hashcat)\s+.*shadow")


class SshKeyAccess(_CredentialRead):
    name = "linux_ssh_key_access"
    description = "Reads SSH private keys"
    ttps = ["T1552", "T1552.004"]
    paths = (HOME + r"/\.ssh/(?!known_hosts|authorized_keys|config$)[^/]+$", r"^/etc/ssh/ssh_host_[^/]+_key$",
             r"^/var/lib/[^/]+/\.ssh/id_", r"/\.ssh/id_[^/]+$")
    commands = (r"(?:cat|cp|tar|scp|base64|find)\s+.*\.ssh/id_", r"find\s+.*-name\s+['\"]?id_(?:rsa|dsa|ecdsa|ed25519)")


class CloudCredentials(_CredentialRead):
    name = "linux_cloud_credentials"
    description = "Reads cloud, container, CI or package-registry credentials"
    ttps = ["T1552", "T1552.001"]
    paths = (HOME + r"/\.aws/(?:credentials|config)$", HOME + r"/\.azure/", HOME + r"/\.config/gcloud/",
             HOME + r"/\.oci/config$", HOME + r"/\.kube/config$", HOME + r"/\.docker/config\.json$",
             HOME + r"/\.terraform\.d/credentials\.tfrc\.json$", r"\.tfstate$", HOME + r"/\.vault-token$",
             HOME + r"/\.config/doctl/", HOME + r"/\.s3cfg$", HOME + r"/\.boto$", HOME + r"/\.passwd-s3fs$",
             r"^/etc/passwd-s3fs$", HOME + r"/\.git-credentials$", HOME + r"/\.config/gh/hosts\.yml$", HOME + r"/\.netrc$",
             HOME + r"/\.npmrc$", HOME + r"/\.pypirc$", HOME + r"/\.gem/credentials$", HOME + r"/\.m2/settings\.xml$",
             HOME + r"/\.cargo/credentials(?:\.toml)?$", r"/\.env(?:\.[a-z]+)?$", HOME + r"/\.config/rclone/rclone\.conf$",
             HOME + r"/\.config/hub$", HOME + r"/\.boto$", HOME + r"/\.ngrok2/", HOME + r"/\.config/ngrok/")
    commands = (r"(?:cat|cp|tar|find|grep)\s+.*(?:\.aws/credentials|\.kube/config|\.docker/config\.json|\.git-credentials)",
                r"aws\s+configure\s+(?:list|get|export-credentials)", r"gcloud\s+auth\s+print-access-token")


class CloudMetadataAccess(KernelSignature):
    """The instance metadata service hands out the machine's cloud
    credentials to whoever asks over HTTP. The guest has none; asking is
    the technique (TeamTNT, Kinsing, cloud stealers), and so is looking up
    its name, which nobody answers here."""

    name = "linux_cloud_metadata_access"
    description = "Queries a cloud instance metadata service (where instance credentials are served)"
    severity = 3
    categories = ["credential_access", "infostealer"]
    confidence = 80
    ttps = ["T1552", "T1552.005"]
    filter_apinames = {"connect", "sock_sendmsg", "do_execveat_common"}
    _IPS = frozenset(("169.254.169.254", "fd00:ec2::254", "100.100.100.200", "169.254.170.2", "169.254.169.123",
                      "168.63.129.16"))
    _NAMES = ("metadata.google.internal", "metadata.azure.com")
    _COMMANDS = compile_all((r"(?:169\.254\.169\.254|100\.100\.100\.200|metadata\.google\.internal|169\.254\.170\.2|"
                             r"metadata\.azure\.com)",))

    def on_call(self, call, process):
        info = exec_info(call)
        if info is not None:
            if any_match(self._COMMANDS, info["cmdline"]):
                self.hit({"command": info["cmdline"], "process": label(process)})
            return None
        ep = endpoint(call)
        # An IPv6 socket has an IPv4 address as ::ffff:169.254.169.254
        if ep and str(ep[1]).removeprefix("::ffff:") in self._IPS:
            self.hit({"endpoint": "{}:{}".format(ep[1], ep[2]), "process": label(process)})
        for host, how in contacted_names(call):
            if domain_in(host, self._NAMES):
                self.hit({"host": host, "how": how, "process": label(process)})
        return None


class ContainerSecretsAccess(_CredentialRead):
    name = "linux_container_secrets_access"
    description = "Reads Kubernetes service account tokens or cluster credentials"
    ttps = ["T1552", "T1552.007", "T1528"]
    paths = (r"^/(?:var/)?run/secrets/kubernetes\.io/serviceaccount/", r"^/etc/kubernetes/(?:admin|kubelet|controller-manager|scheduler)\.conf$",
             r"^/etc/kubernetes/pki/", r"^/var/lib/kubelet/(?:pki/|kubeconfig)", r"^/etc/rancher/k3s/k3s\.yaml$",
             r"^/var/lib/rancher/", r"^/run/secrets/")


class ContainerRuntimeSocket(KernelSignature):
    """Whoever can talk to the container runtime's API socket can start a
    privileged container with the host's disk mounted: root on the host."""

    name = "linux_container_runtime_socket"
    description = "Connects to a container runtime's API socket (Docker, containerd, CRI-O, Podman)"
    severity = 3
    categories = ["privilege_escalation", "execution"]
    ttps = ["T1610", "T1611"]
    filter_apinames = {"connect", "sock_sendmsg"}
    _PATHS = compile_all((r"/(?:var/)?run/docker\.sock$", r"/run/containerd/containerd\.sock$", r"/run/crio/crio\.sock$",
                          r"/run/podman/podman\.sock$", r"/run/user/\d+/(?:docker|podman/podman)\.sock$",
                          r"/run/k3s/containerd/containerd\.sock$", r"/var/run/cri-dockerd\.sock$"))

    def on_call(self, call, process):
        if plugin(call) == "unixsocketmon" and any_match(self._PATHS, str(call.get("remotepath") or "")):
            self.hit({"socket": call.get("remotepath"), "process": label(process)})
        return None


class BrowserCredentials(_CredentialRead):
    name = "linux_browser_credentials"
    description = "Reads web browsers' saved passwords, cookies or keys"
    ttps = ["T1555", "T1555.003", "T1539"]
    owners = frozenset(("firefox", "firefox-bin", "firefox-esr", "chrome", "google-chrome", "chromium", "chromium-browser",
                        "brave", "brave-browser", "msedge", "opera", "vivaldi-bin", "thunderbird", "thunderbird-bin"))
    paths = (HOME + r"/\.mozilla/firefox/[^/]+/(?:logins\.json|key[34]\.db|signons\.sqlite|cookies\.sqlite|cert9\.db|formhistory\.sqlite)$",
             HOME + r"/(?:snap/firefox/common/)?\.mozilla/firefox/[^/]+/(?:logins\.json|key4\.db|cookies\.sqlite)$",
             HOME + r"/\.config/(?:google-chrome(?:-beta|-unstable)?|chromium|BraveSoftware/Brave-Browser|microsoft-edge|"
                    r"opera|vivaldi|yandex-browser)/[^/]+/(?:Login Data|Cookies|Web Data|Network/Cookies|Local State)$",
             HOME + r"/\.config/(?:google-chrome|chromium|BraveSoftware/Brave-Browser|microsoft-edge)/Local State$",
             HOME + r"/\.thunderbird/[^/]+/(?:logins\.json|key4\.db)$")


class CryptoWallets(_CredentialRead):
    name = "linux_crypto_wallets"
    description = "Reads cryptocurrency wallet files or wallet browser extensions' storage"
    ttps = ["T1005", "T1555"]
    paths = (HOME + r"/\.(?:bitcoin|litecoin|dogecoin|dashcore|zcash|monero|bitmonero|electrum|electrum-ltc|electron-cash|"
                    r"ethereum/keystore|wasabiwallet|sparrow)/", HOME + r"/\.config/(?:Exodus|Electrum|atomic|Jaxx|Guarda|"
                    r"Ledger Live|@trezor|Bitwarden|Coinomi|Armory|bitpay|MyMonero)/",
             HOME + r"/\.local/share/(?:io\.parity\.ethereum|Monero|WalletWasabi)/", r"/wallet\.dat$", r"\.wallet$",
             r"/Local Extension Settings/(?:nkbihfbeogaeaoehlefnkodbefgpgknn|bfnaelmomeimhlpmgjnjophhpkkoljpa|"
             r"hnfanknocfeofbddgcijnmhnfnkdnaad|fhbohimaelbohpjbbldcngcnapndodjp|ibnejdfjmmkpcnlpebklmnkoeoihofec|"
             r"ejbalbakoplchlghecdalmeeeajnimhm|egjidjbpglichdcondbcbdnbeeppgdph|aholpfdialjgjfhomihkjbmgjidlcdno)/")


class PasswordStoreAccess(_CredentialRead):
    name = "linux_password_store_access"
    description = "Reads a password store or keyring (GNOME keyring, KWallet, pass, KeePass, GnuPG private keys)"
    ttps = ["T1555", "T1552", "T1552.004"]
    paths = (HOME + r"/\.local/share/keyrings/", HOME + r"/\.local/share/kwalletd/", HOME + r"/\.password-store/",
             r"\.kdbx?$", HOME + r"/\.config/keepassxc/", HOME + r"/\.gnupg/(?:private-keys-v1\.d/|secring\.gpg)",
             HOME + r"/\.config/1Password/", HOME + r"/\.config/Bitwarden/")


class AppCredentials(_CredentialRead):
    name = "linux_app_credentials"
    description = "Reads credentials saved by FTP, remote desktop, chat, mail or database clients"
    severity = 2
    ttps = ["T1555", "T1552", "T1552.001"]
    paths = (HOME + r"/\.config/filezilla/(?:recentservers|sitemanager|filezilla)\.xml$", HOME + r"/\.local/share/remmina/",
             HOME + r"/\.config/remmina/", HOME + r"/\.purple/accounts\.xml$", HOME + r"/\.config/discord/Local Storage/",
             HOME + r"/\.local/share/TelegramDesktop/tdata/", HOME + r"/\.config/Slack/(?:Cookies|storage/)",
             HOME + r"/\.config/Signal/(?:config\.json|sql/)", HOME + r"/\.pgpass$", HOME + r"/\.my\.cnf$",
             r"^/etc/mysql/debian\.cnf$", HOME + r"/\.config/hexchat/servlist\.conf$", HOME + r"/\.claws-mail/accountrc$",
             HOME + r"/\.config/(?:transmission|deluge)/", HOME + r"/\.vnc/passwd$",
             r"^/etc/openvpn/.*\.(?:conf|ovpn|key)$", r"^/etc/NetworkManager/system-connections/", r"^/etc/wpa_supplicant/")


class KerberosCredentials(_CredentialRead):
    name = "linux_kerberos_credentials"
    description = "Reads Kerberos tickets or keytabs, or SSSD's credential cache"
    ttps = ["T1558", "T1558.005", "T1003"]
    paths = (r"^/tmp/krb5cc_", r"^/etc/krb5\.keytab$", r"\.keytab$", r"^/var/lib/sss/(?:db|secrets)/",
             r"^/run/user/\d+/krb5cc", r"^/var/lib/samba/private/secrets\.tdb$")


class ShellHistoryAccess(_CredentialRead):
    """A history read by another program than the one that keeps it. A shell
    or an interpreter loads its own when a person is at it: one that was given
    a script, code or a file of start-up commands reads what those say."""

    name = "linux_shell_history_access"
    description = "Reads shell or client histories, where passwords typed on command lines end up"
    severity = 2
    ttps = ["T1552", "T1552.003"]
    paths = (r"/\.(?:bash|zsh|sh|ksh|ash|python|mysql|psql|sqlite|node_repl|rediscli|dbshell)_history$",
             r"/\.(?:zhistory|history)$", r"/\.local/share/fish/fish_history$")
    _INTERPRETERS = {
        "bash": (".bash_history", ".sh_history"), "sh": (".sh_history", ".bash_history", ".ash_history"), "ash": (".ash_history",),
        "busybox": (".ash_history",), "ksh": (".sh_history", ".ksh_history"), "mksh": (".sh_history",), "zsh": (".zsh_history", ".zhistory", ".history"),
        "csh": (".history",), "tcsh": (".history",), "fish": ("fish_history",), "python": (".python_history",),
        "python3": (".python_history",), "node": (".node_repl_history",)}
    _CLIENTS = {"mysql": ".mysql_history", "psql": ".psql_history", "sqlite3": ".sqlite_history", "redis-cli": ".rediscli_history"}
    # Options that leave the run a person's
    _INTERACTIVE = re.compile(r"-[ilqv]+|--(?:login|norc|noprofile|posix|interactive)")

    def __init__(self, *args, **kwargs):
        _CredentialRead.__init__(self, *args, **kwargs)
        self.given = set()      # pids that run something with words the options above are not

    def on_call(self, call, process):
        pid, info = process.get("process_id"), exec_info(call)
        if info is not None:
            self.given.discard(pid)
            if not all(self._INTERACTIVE.fullmatch(word) for word in info["cmdline"].split()[1:]):
                self.given.add(pid)
        elif name(call) == "kernel_clone":
            child = cloned_pid({"NewPid": to_int(arg(call, "ProcessId", "NewPid"))})
            self.given.discard(child)       # it may have been another's number
            if pid in self.given:
                self.given.add(child)
        return _CredentialRead.on_call(self, call, process)

    def wanted(self, path, kind, call, process):
        pid = process.get("process_id")
        program, history = self.fds.programs.name(pid), path.rsplit("/", 1)[-1]
        if history == self._CLIENTS.get(program) or history in self._INTERPRETERS.get(program, ()) and pid not in self.given:
            return False
        return _CredentialRead.wanted(self, path, kind, call, process)


class ProcessMemoryRead(KernelSignature):
    """Another process's memory read through /proc/<pid>/mem,
    process_vm_readv or PTRACE_PEEKDATA: how mimipenguin and its likes take
    passwords from gnome-keyring, sshd or a browser.

    Unlike a credential store's, a refused open of that file is not one
    (since 2026-12-27): the kernel refuses it to every process that may not
    trace the target, which is what a program walking /proc as an ordinary
    user gets for each process of another's, and a severity-3 "credential
    dumping" on it scored a job that read nothing as malicious (seen on a
    clone). The same for process_vm_readv that read nothing and for a ptrace
    read the kernel refused (PtraceCalls)."""

    name = "linux_process_memory_read"
    description = "Reads another process's memory (credential dumping)"
    severity = 3
    categories = ["credential_access", "infostealer"]
    confidence = 80
    ttps = ["T1003", "T1003.007"]
    filter_apinames = FdTable.APIS | {"process_vm_readv", "ptrace", "__x64_sys_ptrace", "__ia32_sys_ptrace",
                                      "__ia32_compat_sys_ptrace"}

    def __init__(self, *args, **kwargs):
        KernelSignature.__init__(self, *args, **kwargs)
        self._ptrace = PtraceCalls(("PTRACE_PEEKTEXT", "PTRACE_PEEKDATA"))

    def _peeked(self, calls):
        for request, target, process, own in calls:
            if target not in (None, process.get("process_id")):
                self.hit({"ptrace": request, "target": target, "process": label(process)}, own)

    def on_call(self, call, process):
        pid = process.get("process_id")
        service = name(call)
        if service in ("open", "openat", "openat2"):
            # A thread's memory file too (/proc/<pid>/task/<tid>/mem): the same
            # memory, which until the review of 2026-12-27 was read unseen
            path = path_of(call) or ""
            target = memory_of(path)
            # (not with O_PATH: such a descriptor reads nothing)
            if ok(call) and target is not None and target != pid and not (open_flags(call) or 0) & O_PATH:
                self.hit({"file": path, "process": label(process)})
        elif service == "process_vm_readv":
            target, read = to_int(arg(call, "pid")), ret(call)
            if ok(call) and (read is None or read > 0) and target not in (None, pid):
                self.hit({"process_vm_readv": target, "process": label(process)})
        else:
            self._peeked(self._ptrace.feed(call, process))
        return None

    def on_complete(self):
        self._peeked(self._ptrace.rest())
        return KernelSignature.on_complete(self)


class ProcessEnvironRead(PathSignature):
    """Other processes' environments, where API keys, tokens and
    SSH_AUTH_SOCK are."""

    name = "linux_process_environ_read"
    description = "Reads other processes' environment variables"
    severity = 2
    categories = ["credential_access"]
    ttps = ["T1552", "T1057"]
    kinds = ("read",)
    require_success = False
    paths = (r"^/proc/\d+/environ$",)

    def wanted(self, path, kind, call, process):
        # PID 1's environment is where systemd's tools read `container=`:
        # container discovery's.
        return PathSignature.wanted(self, path, kind, call, process) and \
            path.split("/")[2] not in (str(process.get("process_id")), "1")


class InputCapture(PathSignature):
    """Keyboard and mouse events read straight from the input devices
    (a keylogger outside any display server), or input injected through
    uinput."""

    name = "linux_input_capture"
    description = "Reads input devices directly (keylogging) or creates a virtual input device"
    severity = 3
    categories = ["keylogger", "infostealer"]
    confidence = 80
    ttps = ["T1056", "T1056.001"]
    kinds = ("read", "write")
    require_success = False
    paths = (r"^/dev/input/(?:event\d+|by-id/|by-path/|mice|mouse\d+)", r"^/dev/uinput$")
    commands = (r"(?:logkeys|evtest|xinput\s+(?:test|list)|showkey)\b",)


class DisplayServerAccess(KernelSignature):
    """A connection to the X server or the Wayland compositor -- how a
    program captures the screen or keystrokes in a session. Ordinary for a
    desktop application, odd for a command-line one."""

    name = "linux_display_server_access"
    description = "Connects to the X11 or Wayland display server (screen or input capture possible)"
    severity = 1
    categories = ["infostealer"]
    confidence = 30
    ttps = ["T1113", "T1056"]
    filter_apinames = {"connect"}
    _PATHS = compile_all((r"/tmp/\.X11-unix/X\d+$", r"/run/user/\d+/wayland-\d+$"))

    def on_call(self, call, process):
        if plugin(call) == "unixsocketmon" and any_match(self._PATHS, str(call.get("remotepath") or "")):
            self.hit({"socket": call.get("remotepath"), "process": label(process)})
        return None


class SshAgentHijack(KernelSignature):
    """An SSH agent's socket gives whoever connects every key it holds,
    for logins to every host they open."""

    name = "linux_ssh_agent_hijack"
    description = "Connects to an SSH or GPG agent's socket (agent hijacking)"
    severity = 2
    categories = ["credential_access", "lateral"]
    ttps = ["T1563", "T1563.001"]
    filter_apinames = {"connect", "do_execveat_common"}
    _PATHS = compile_all((r"^/tmp/ssh-[^/]+/agent\.\d+$", r"/run/user/\d+/(?:keyring/ssh|gnupg/S\.gpg-agent\.ssh|openssh_agent|gcr/ssh)$",))
    _COMMANDS = compile_all((r"SSH_AUTH_SOCK=/tmp/ssh-", r"find\s+/tmp\s+.*agent\.", r"ls\s+.*/tmp/ssh-"))

    def on_call(self, call, process):
        info = exec_info(call)
        if info is not None:
            if any_match(self._COMMANDS, info["cmdline"]):
                self.hit({"command": info["cmdline"], "process": label(process)})
            return None
        if plugin(call) == "unixsocketmon" and any_match(self._PATHS, str(call.get("remotepath") or "")):
            self.hit({"socket": call.get("remotepath"), "process": label(process)})
        return None


class AuthProcessTracing(KernelSignature):
    """A tracer attached to sshd, sudo, su, passwd or a keyring daemon sees
    every password they read."""

    name = "linux_auth_process_tracing"
    description = "Attaches a tracer to an authentication process (sshd, sudo, su, passwd, keyring) to capture passwords"
    severity = 3
    categories = ["credential_access", "infostealer"]
    confidence = 80
    ttps = ["T1056", "T1003", "T1003.007"]
    filter_apinames = {"ptrace", "__x64_sys_ptrace", "do_execveat_common"}
    _TARGETS = compile_all((r"(?:^|/)(?:sshd|sudo|su|passwd|login|gnome-keyring-daemon|ssh-agent|gdm[\w-]*|lightdm|"
                            r"polkit-agent-helper-1|unix_chkpwd|kwalletd\d*)$",))
    _COMMANDS = compile_all((r"(?:strace|ltrace|gdb)\s+.*-p\s+(?:(?:\$\(|`)\s*)?(?:pidof|pgrep)\s+(?:-\S+\s+)*(?:sshd|sudo|su|passwd)",
                             r"strace\s+.*-e\s+(?:trace=)?(?:read|write).*-p", r"(?:3snake|mimipenguin|sshspy)\b"))

    def on_call(self, call, process):
        info = exec_info(call)
        if info is not None:
            if any_match(self._COMMANDS, info["cmdline"]):
                self.hit({"command": info["cmdline"], "process": label(process)})
            return None
        if str(arg(call, "Type", "request") or "") in ("PTRACE_ATTACH", "PTRACE_SEIZE"):
            target = str(arg(call, "TargetProcessName") or "")
            if any_match(self._TARGETS, target):
                self.hit({"target": target, "process": label(process)})
        return None
