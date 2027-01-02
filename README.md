# fivenines agent

[![CodeQL](https://github.com/Five-Nines-io/fivenines_agent/actions/workflows/codeql.yml/badge.svg?branch=main)](https://github.com/Five-Nines-io/fivenines_agent/actions/workflows/codeql.yml?query=branch%3Amain)
[![Bandit](https://github.com/Five-Nines-io/fivenines_agent/actions/workflows/bandit.yml/badge.svg?branch=main)](https://github.com/Five-Nines-io/fivenines_agent/actions/workflows/bandit.yml?query=branch%3Amain)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/Five-Nines-io/fivenines_agent/badge)](https://scorecard.dev/viewer/?uri=github.com/Five-Nines-io/fivenines_agent)

This agent collects server metrics from the monitored host and sends it to the [fivenines](https://fivenines.io) API.

Runs on **Linux** (glibc + musl, 64-bit amd64 + arm64 only: the installers
refuse 32-bit ARM, i686 and every other architecture, and -- wherever `getconf`
is installed, as on Debian, Raspberry Pi OS and Alpine -- a 32-bit OS on 64-bit
hardware such as 32-bit Raspberry Pi OS on a Pi 4 or 5), **Windows** (Server
2019+, Windows 10/11), **Synology DSM 7** and **UNRAID**.

## Contents

- [Installation](#installation)
  - [Standard Installation (Linux)](#standard-installation-linux)
  - [User-Level Installation (No Sudo/Root Access)](#user-level-installation-no-sudoroot-access)
  - [Switching Between User-Level and System Installation](#switching-between-user-level-and-system-installation)
  - [Windows Installation](#windows-installation)
  - [Alpine Linux (OpenRC)](#alpine-linux-openrc)
  - [UNRAID](#unraid)
  - [Synology Installation (DSM 7+)](#synology-installation-dsm-7)
  - [Reporting to your own Fivenines server](#reporting-to-your-own-fivenines-server)
  - [Cloning VMs or building golden images](#cloning-vms-or-building-golden-images)
  - [Verifying a release artifact](#verifying-a-release-artifact)
    ([build provenance](#build-provenance))
- [Update](#update) ([automatic updates](#automatic-updates-linux-system-installation), [user-level](#automatic-updates-linux-user-level-installation)) / [Remove](#remove) / [Debug](#debug)
- [Permissions](#permissions)
- [Security evidence](#security-evidence) (see also [SECURITY.md](SECURITY.md))
- **Host and platform monitoring**
  - [Docker Monitoring](#docker-monitoring) (container states + image vulnerability scanning)
  - [Proxmox VE Monitoring](#proxmox-ve-monitoring)
  - [Proxmox Backup Server Monitoring](#proxmox-backup-server-monitoring)
  - [QEMU/KVM VM Monitoring](#qemukvm-vm-monitoring)
  - [systemd Unit Monitoring](#systemd-unit-monitoring)
  - [Log Monitoring](#log-monitoring)
    ([removing journal access](#removing-journal-access),
    [local unit allowlist](#locally-enforced-unit-allowlist))
  - [ZFS Pool Health](#zfs-pool-health)
  - [Ceph Cluster Monitoring](#ceph-cluster-monitoring)
  - [Ubuntu Pro Entitlement](#ubuntu-pro-entitlement)
- **Network and devices**
  - [Ping and TCP Checks From an Agent](#ping-and-tcp-checks-from-an-agent)
  - [Reading Other Servers' node_exporter](#reading-other-servers-node_exporter)
  - [SNMP Network Device Monitoring](#snmp-network-device-monitoring)
  - [MQTT Broker Monitoring](#mqtt-broker-monitoring)
  - [VPN Monitoring (WireGuard + OpenVPN + Tailscale)](#vpn-monitoring-wireguard--openvpn--tailscale)
- **Applications**
  - [AI Inference Serving (vLLM and SGLang)](#ai-inference-serving-vllm-and-sglang)
  - [Application Integrations](#application-integrations): [Apache](#apache),
    [Caddy](#caddy), [Nginx](#nginx), [HAProxy](#haproxy), [PHP-FPM](#php-fpm),
    [PostgreSQL](#postgresql), [MySQL / MariaDB](#mysql--mariadb),
    [MongoDB](#mongodb), [Redis / Valkey](#redis--valkey), [Memcached](#memcached),
    [RabbitMQ](#rabbitmq), [Prometheus / VictoriaMetrics](#prometheus--victoriametrics)
- [Contribute](#contribute) / [Contact](#contact)

## Installation

### Standard Installation (Linux)

Requires sudo/root access for initial setup. The agent runs as a dedicated `fivenines` user with limited permissions.

```bash
wget -T 3 -q -O fivenines_setup.sh https://releases.fivenines.io/latest/fivenines_setup.sh && sudo bash fivenines_setup.sh TOKEN
```

> **Note:** keep the `-O`, here and in every `wget` command below. Without it,
> GNU wget does not overwrite a `fivenines_setup.sh` left in the current
> directory by an earlier attempt: it saves the download as
> `fivenines_setup.sh.1`, exits 0, and the `&&` runs the old file as root.
>
> `-O` does not make a directory other users can write to, such as `/tmp`,
> safe. Another user can create a file, a named pipe or a symlink under that
> name before you paste, and wget then writes into it (or through it) instead
> of replacing it. The file stays theirs, so they can change what `sudo bash`
> runs. Some distributions enable kernel protections that refuse this, but
> not all hosts have them. On Alpine it is a step back: BusyBox wget without
> `-O` refuses a name that already exists, so a planted one used to stop the
> command, while with `-O` it is written into -- as root, the way Alpine runs
> the installer. Run the command from a directory only you can write to: your
> home directory, or a fresh one (`cd "$(mktemp -d)"` first).

One script covers every Linux init system: it detects **systemd**, **OpenRC**
(Alpine) and **UNRAID** and installs the matching service integration, and it
detects the architecture and glibc vs musl and downloads the matching binary.
On a host no release has a binary for (see the platforms listed at the top),
the install and update scripts stop with `Unsupported architecture` or
`Unsupported system` before they create, download or stop anything. See
[Alpine Linux (OpenRC)](#alpine-linux-openrc) and [UNRAID](#unraid) for the
platform-specific notes.

What the agent runs is root's: `/opt/fivenines`, the agent's home directory,
is `root:root 0755` and so is everything the installer unpacks in it, so the
`fivenines` account can read and run its binary but cannot change it, or
leave anything there for the next install or update to act on. The new agent
is unpacked into a fresh directory only root can reach, made root's there,
and only then moved into place. Earlier releases gave that directory to the
account; the next install or update takes it back (files the account created
in it stay, untouched), and the previous agent, which the account owned, is
deleted as that account, never by root. The system uninstaller removes
`/opt/fivenines` the same way.

`/opt/fivenines` may be a symbolic link to a directory on another volume
(a small root file system), provided only root can change where it leads:
the link, every directory above it, and every directory above the
directory it names must be `root`'s and writable by no one else (`find`
must be installed to check this), and that directory may not be `/`, the
directory holding the link or one above it, nor a shared one such as `/tmp`
(sticky or writable by everyone). The installer then makes that directory
and the link `root`'s too. Any other link is refused, and nothing is
changed; replace it with a bind mount (`mount --bind /data/fivenines
/opt/fivenines`, with its `/etc/fstab` line) or move the installation. On an
SELinux host the directory the link names needs the agent's file contexts:
`semanage fcontext -a -e /opt/fivenines /data/fivenines`, then
`restorecon -R /data/fivenines`. The uninstaller removes the agent's files
from that directory (its releases, the launcher, the release record, and
the files the `fivenines` account owns there) and the link, and leaves the
directory itself and anything else you keep in it; it does the same for an
`/opt/fivenines` that is a mount point. Only the config
directory, `/etc/fivenines_agent` (`fivenines:fivenines 0750`), is the
agent's to write. A file you place in the home directory for the agent, such
as a `~/.pgpass`, is written with `sudo`, then given to `fivenines` with mode
`0600`. On SELinux hosts the policy module is built and loaded from a fresh
private directory.

On systemd hosts the bundled unit is sandbox-hardened (agent version
**1.17.4+**): `UMask=0077` (state files the agent writes -- the per-host
token, capture, inventory, sudo-refusal and update/health state -- are owner-only, `0600`), `PrivateTmp=true`
and `ProtectHome=read-only`. Heavier directives (`NoNewPrivileges`, seccomp
filters, `ProtectSystem`) are deliberately absent: they would silently break
the sudo-based collectors (SMART, RAID, fail2ban, and WireGuard since
**1.17.6**) and the enrollment token swap. The unit grants the agent **no
capability**; the one collector that needs privileged kernel access reads it
through a single-command sudoers rule -- see
[Full Monitoring](#full-monitoring-recommended).

> **Note:** `PrivateTmp` gives the agent a private `/tmp`. A service monitored
> through a `/tmp` unix-socket path (upstream-tarball defaults like
> `/tmp/mysql.sock` or `/tmp/.s.PGSQL.5432`; distro packages use `/var/run`,
> so this is rare) will read as unreachable, and on kernels without mount
> namespaces (OpenVZ/Virtuozzo-class, some restricted LXC) the unit fails to
> start with status `226/NAMESPACE`. Both are fixed with a drop-in, which
> survives agent updates: `sudo systemctl edit fivenines-agent`, then add
> `[Service]` and `PrivateTmp=no`.

### User-Level Installation (No Sudo/Root Access)

For environments where you don't have sudo/root access (shared hosting, managed VPS, etc.):

```bash
wget -T 3 -q -O fivenines_setup_user.sh https://releases.fivenines.io/latest/fivenines_setup_user.sh && bash fivenines_setup_user.sh TOKEN
```

On shared hosting every account shares `/tmp`: run this from your home
directory, not from there (see the note under
[Standard Installation](#standard-installation-linux)).

This installs to `~/.local/fivenines` and creates helper scripts:

```bash
~/.local/fivenines/start.sh    # Start the agent
~/.local/fivenines/stop.sh     # Stop the agent
~/.local/fivenines/status.sh   # Check status and recent logs
~/.local/fivenines/logs.sh     # Follow log output
~/.local/fivenines/refresh.sh  # Refresh capabilities (after permission changes)
```

It also installs the automatic updater (see
[Automatic updates (Linux user-level installation)](#automatic-updates-linux-user-level-installation));
pass `--no-auto-update` to install it turned off.

To auto-start on reboot, add to crontab (`crontab -e`):
```
@reboot ~/.local/fivenines/start.sh
```

> **Note:** User-level installation has limited monitoring capabilities. Features requiring sudo (SMART, RAID, fail2ban, WireGuard) are unavailable unless you add a sudoers rule naming your own user. See [Permissions](#permissions) section.

### Switching Between User-Level and System Installation

Either installation can be moved to the other. The move keeps the agent's
identity -- its token and machine id -- and its state (the journal allowlist,
the capture nonce), so the dashboard keeps the same host and its history
instead of enrolling a second one. The
agent being replaced is stopped before the new one starts, and its files are
removed only once the new one is in place.

**User-level to system** (by the user whose installation it is, with sudo):

```bash
wget -T 3 -q -O fivenines_setup.sh https://releases.fivenines.io/latest/fivenines_setup.sh && sudo bash fivenines_setup.sh --from-user
```

`--from-user` moves the installation of the user who ran `sudo`; name another
one with `--from-user USER`. The system agent keeps that installation's token,
so the host goes on reporting to, and taking its configuration from, the
fivenines account the token belongs to -- and the token is a file the user
controls. Moving another user's installation (or running the script as root
directly) is therefore confirmed: the script asks at the terminal, and without
one refuses unless `--yes` is given. Add `--with-sudoers` to also write the
sudoers rules of [Full Monitoring](#full-monitoring-recommended), which is
what the system installation is usually for. An installation made with
`FIVENINES_INSTALL_DIR` or `FIVENINES_CONFIG_DIR` needs the same values here
(`sudo FIVENINES_INSTALL_DIR=... FIVENINES_CONFIG_DIR=... bash fivenines_setup.sh --from-user`),
and the move refuses while another agent of the user uses the same config
directory from another install directory (it would go on reporting as the same
host). Every file in the user's home is read and removed as that user, never
as root, with none of root's environment and away from root's terminal (the
user's own `stop.sh` runs during the move, and is stopped after a minute).
Only the user's own processes that run the installation's agent binary count
as their agent. A `.env` is not carried
into the system installation, whose agent runs with more access than the user
has (an `API_URL` there would send it to another server; for a server of your
own, root names it with [`--server`](#reporting-to-your-own-fivenines-server)): it stays where it
is, and the script says so. If the move fails, or is interrupted, the script
takes back what it created of the system installation (the service, the
`fivenines` account, its directories, the sudoers rules it wrote) and restarts
the user-level agent, unchanged -- unless that agent was signalled and has not
exited yet, in which case it says how to start it once it has, or the new
service does not stop, in which case it leaves the service and the system
installation in place and says how to stop and remove them first. A crontab entry
that starts the user-level agent again during the move is removed, and the
agent stopped again, before its files go.

**System to user-level** (as the user the agent is to run as; sudo is needed
to read, stop and remove the system installation):

```bash
wget -T 3 -q -O fivenines_setup_user.sh https://releases.fivenines.io/latest/fivenines_setup_user.sh && bash fivenines_setup_user.sh --from-system
```

The agent is checked to run as you (a home mounted `noexec` would stop it)
before anything of the system installation is touched; if it does not, what
the script installed for you is removed again. The system
installation is removed by the release's `fivenines_uninstall.sh`, checked
against the signed `SHA256SUMS` before it runs as root. Its state is copied by
root into a directory of root's own, which you can read a file from but not
write to, then by you into your private work directory, never through sudo's
output, which
sudo's I/O log (`Defaults log_output`) would keep. Its `.env` is copied as
`.env.system`, which the agent does not read: `/etc/fivenines_agent` belongs to
the `fivenines` account, so review it, and rename it to `.env` if you need it
(with a [server of your own](#reporting-to-your-own-fivenines-server) there is a
`.env` already: copy the lines you need to its end instead).
If the system agent's token is still there afterwards, or the move is
interrupted before the uninstaller removed it, the move is undone and the
system agent put back as it was: started again if it ran, enabled again if it
was enabled (if the uninstaller had already removed its service, the script
says so, and to run `--from-system` again to finish the move); interrupted
after, the script keeps the agent's identity in your config directory and says
how to start it. An `@reboot` line is added to your crontab, since the system
agent started at boot, unless one already runs `start.sh`; your crontab is
left untouched when it cannot be read, and a path with a `%` (cron's newline)
gets no line. If the agent does not start, the script says so and exits with
an error. The sudoers rules `--with-sudoers` wrote go with the system
installation; rules you wrote yourself in `/etc/sudoers.d/fivenines` stay,
naming a user that no longer exists, so remove them.

Neither move runs on UNRAID. Both refuse, before changing anything, when the
destination already has an installation, or a state file (`TOKEN`,
`MACHINE_ID`...) an earlier one left there: remove that installation first,
or move the file aside. `fivenines_setup.sh`, `fivenines_update.sh` and
`fivenines_setup_user.sh --from-system` run one at a time: one started while
another runs is refused (a lock in `/run`, taken over when the run that held it
is gone).

### Windows Installation

Supported: **Windows Server 2019, 2022 and 2025** and **Windows 10 / 11**, x64
only. Windows Server 2016 is **not supported** -- it is not in the build or test
matrix and no release artifact is validated against it.

The agent ships as an MSI that does the whole install in one step: the frozen
agent binary, a [WinSW](https://github.com/winsw/winsw) wrapper registered with
the Service Control Manager, a dedicated low-privilege service account, and the
ACLs and WMI delegation that account needs.

From an **elevated** PowerShell session:

```powershell
iwr https://releases.fivenines.io/latest/fivenines_setup.ps1 -OutFile setup.ps1
.\setup.ps1 -Token TOKEN
```

Before `msiexec` reads the downloaded MSI, `setup.ps1` and `update.ps1` check
it as the Linux installers check their tarball (see
[Verifying a release artifact](#verifying-a-release-artifact)): they fetch the
release's `SHA256SUMS` and `SHA256SUMS.sig` once, from the directory the MSI
came from, verify the signature against the public key embedded in the script,
and compare the MSI's SHA-256 with the one the manifest lists. An MSI that
carries an Authenticode signature must also have a valid one, and `update.ps1`
(or `setup.ps1` over an installed agent) refuses an MSI older than the
installed version. Any failure stops the script before anything is changed.
The token is checked too: letters, digits, `.`, `_` and `-` only, as the
dashboard issues them. To install a build no stable release lists, pin its
digest with `$env:FIVENINES_AGENT_SHA256 = "<sha256>"` before running the
script; `$env:FIVENINES_SKIP_VERIFY = "1"` installs without any check, loudly
(the same two overrides as the Linux installers).

`fivenines_setup.ps1` and `fivenines_update.ps1` end once the agent has run
for 10 seconds. If it keeps ending, they say so after about a minute, name the
folder of its log and exit with 1, or with 3010 when Windows needs a restart to
finish the install, which may be the cure.

> **The MSI is not code-signed yet.** SmartScreen will warn on a manual
> double-click ("Windows protected your PC" -> **More info** -> **Run anyway**),
> and a downloaded MSI carries Mark-of-the-Web, which makes a silent `/qn`
> install fail with no obvious error. `fivenines_setup.ps1` handles this for you
> by calling `Unblock-File` before `msiexec`; if you deploy the MSI yourself, run
> `Unblock-File .\fivenines-agent-windows-amd64.msi` (or use **Unblock** in the
> file's Properties dialog) first. Authenticode signing via Azure Trusted Signing
> is tracked in [#63](https://github.com/Five-Nines-io/fivenines_agent/issues/63).

#### Silent install (GPO / SCCM / Intune)

Download `fivenines-agent-windows-amd64.msi` from
[releases.fivenines.io/latest](https://releases.fivenines.io/latest/fivenines-agent-windows-amd64.msi)
or from a tagged [GitHub release](https://github.com/Five-Nines-io/fivenines_agent/releases),
then:

```cmd
msiexec /i fivenines-agent-windows-amd64.msi TOKEN=xxxxx /qn /norestart
```

| MSI property | Purpose |
|---|---|
| `TOKEN` | Enrollment token (required on a first install; an upgrade over an installed agent keeps its token when none is given). |
| `AUTOUPDATE` | `0` installs with automatic updates off, `1` turns them back on; absent leaves the setting as it is (see [Automatic updates (Windows)](#automatic-updates-windows)). |
| `UPDATEHELPER` | `1` installs the optional [Windows Update helper](#windows-update-helper-optional) (a refusal fails a first install), `0` removes it; absent keeps the choice an earlier install recorded, so an upgrade keeps it. Off unless asked. |
| `INSTALLFOLDER` | Installs into another folder than `%ProgramFiles%\fivenines-agent`. Name a new or an empty folder of its own for the agent, on a local NTFS or ReFS volume, without `[` or `%` in its name: one that holds other files, a junction or a symbolic link, a folder below a link, a mounted volume or a file, or one of the agent's data folders under `%ProgramData%` is refused and nothing is changed. The installer keeps the agent's folder writable by administrators only, wherever it is installed. Its own scripts stay in `%ProgramFiles%\fivenines-agent`. Name a folder below ones that only administrators can change; below another one, automatic updates stay off. An update that does not name `INSTALLFOLDER`, an automatic one included, installs into the default folder. An uninstall leaves the folder there, empty. |
| `SERVICEACCOUNT` | Use an existing **local** account instead of the MSI-managed one. Domain accounts must be pre-staged by the deployer. |
| `SERVICEACCOUNTPASSWORD` | Required when `SERVICEACCOUNT` names an account the MSI did not create, so operator-managed credentials are never silently rotated, and on a domain controller whose account the MSI may not rotate (see [Domain controllers](#domain-controllers)). For an existing account it is checked first: a password that does not log the account on is refused. It cannot contain `"`, end with `\` or start with `-`. |
| `SECRETSFILE` | Path of a file that holds the token on its first line and the service account's password after it (nothing after it when there is none), read instead of `TOKEN` and `SERVICEACCOUNTPASSWORD`. Let only SYSTEM and administrators read it, and delete it after the install. |

`TOKEN` and `SERVICEACCOUNTPASSWORD` are declared in `MsiHiddenProperties`,
and so is the custom-action data built from them, so neither lands in the
installer log (`fivenines_setup.ps1` and `fivenines_update.ps1` always write a
verbose one). Given as properties, both are briefly visible on the process
command line, and so in process-creation auditing if your policy records
command lines, and in your deployment tool's history -- acceptable for an
enrollment-only secret, which the backend swaps for a per-host token on the
agent's first sync; for a service account password, prefer the account the MSI
manages itself, or `SECRETSFILE`, which the two scripts use.

- **GPO**: assign the MSI per-machine (Computer Configuration -> Software
  Installation). Per-user assignment will not work; the service is machine-scoped.
- **SCCM / Intune**: use the `msiexec` line above as the install command and
  `msiexec /x {ProductCode} /qn` as the uninstall command (it keeps the
  agent's configuration, see [Windows Removal](#windows-removal)). Detect on the
  `fivenines-agent` service or on `%ProgramFiles%\fivenines-agent\`.
- Unblock the MSI on the distribution point (or repackage it) so
  Mark-of-the-Web does not block the silent install on clients.

Upgrades are in-place: the MSI carries a `MajorUpgrade` element, so installing a
newer MSI over an older one stops and re-registers the service and rotates the
MSI-managed service-account password automatically -- no operator credentials
needed. The upgrade stops the running agent before it removes the earlier
release; if the upgrade then fails, the earlier release stays installed with
its agent stopped. `setup.ps1` and `update.ps1` start it again, but an upgrade
run with `msiexec` directly leaves it stopped until the next boot, or until you
start the `fivenines-agent` service.

#### Domain controllers

A domain controller has no local accounts, so on a DC the MSI creates
`fivenines-agent` as a **domain** account (in the `Users` container). The
installer adds it to the domain's built-in `Performance Monitor Users` and
`Users`, which every DC of the domain shares; like every domain account, it is
also in `Domain Users`, its primary group. A domain account can be shared by
several DCs, so on a DC the password is rotated only when that cannot break
another DC:

- **One DC**: install as usual. The account gets a random password and the
  description `Fivenines agent, managed on <DC name>`; that DC's updates rotate
  it, uninstalling there deletes it.
- **Several DCs, one account**: pick a password and pass it on every DC, the
  first one included, at install **and** update. The first install creates the
  account with it; if the account already exists (say, the first DC was
  installed without a password), set that password on it in Active Directory
  first, then update the first DC with it too:

  ```powershell
  $pw = Read-Host -AsSecureString "fivenines-agent password"
  .\setup.ps1 -Token TOKEN -ServiceAccountPassword $pw
  .\update.ps1 -ServiceAccountPassword $pw
  ```

  The account is then tagged `Fivenines agent, operator-managed password` and
  never rotated, and uninstalling the agent from a DC keeps it (only that DC's
  `Log on as a service` grant and WMI access are removed). When the version
  is already installed, `update.ps1 -ServiceAccountPassword` (and `setup.ps1`)
  applies the password to it with the MSI's own account step and restarts the
  service: run it on every DC after you change the password in Active
  Directory. It does so only when the service runs as `fivenines-agent`
  already; otherwise (an account of your own, or `fivenines-agent` deleted)
  it changes nothing and asks you to reinstall: `uninstall.ps1 -KeepAccount`,
  then `setup.ps1 -Token TOKEN -ServiceAccountPassword $pw`. Applied in place,
  `setup.ps1` writes no `-Token`: the agent keeps its TOKEN.
- **Nothing is changed when the installer would refuse**: `setup.ps1` and
  `update.ps1` first ask the MSI they downloaded what it will do with the
  account, and stop before installing or removing anything when it would
  refuse (a second DC without the password, an operator-managed account
  without its password, a password that does not log the account on, or an
  agent directory under `%ProgramData%` that is a junction, a symbolic link
  or not a directory at all and does not carry the account's access yet).
  `msiexec` used directly refuses the same cases with exit code 1603 and the
  reason in the install log, but on an upgrade Windows Installer has already
  removed the running agent by then. A password the check could not verify
  is used with a warning: if it is wrong, the service does not start, and
  running the script again with the right password fixes it.
- **Uninstalling** deletes the account only when this DC's installer created
  it, or when it is the account an earlier release left behind after failing
  on a DC (described `Fivenines monitoring agent service account`).
- **`Log on as a service`** is granted in the DC's own security policy, which
  the Default Domain Controllers Policy leaves undefined. If one of your GPOs
  defines that right for the domain controllers, add `fivenines-agent` to it,
  or the next policy refresh removes the grant and the service no longer
  starts.
- **Install one DC at a time**, and on the next DC only once the account has
  replicated to it: two DCs that both find no account create two
  `fivenines-agent` users.
- **Renaming a DC** makes the account it created read as another DC's: its
  next update asks for `-ServiceAccountPassword`, and uninstalling keeps the
  account. Set a password on the account and pass it, as for several DCs.
- Read-only domain controllers have not been tested.

#### Update and uninstall

```powershell
# Update to the latest release (refuses if the agent is not already installed)
iwr https://releases.fivenines.io/latest/fivenines_update.ps1 -OutFile update.ps1
.\update.ps1

# Uninstall: removes the MSI, the service, the local service account,
# its SeServiceLogonRight grant and WMI Storage access (a deny entry set
# for it is kept). The configuration stays (see "Windows Removal").
# Pass -KeepAccount to leave a pre-staged account in place. On a domain
# controller, an account shared with other DCs is kept.
iwr https://releases.fivenines.io/latest/fivenines_uninstall.ps1 -OutFile uninstall.ps1
.\uninstall.ps1
```

`update.ps1 -ServiceAccountPassword` passes the password of an account the
MSI does not rotate; on the version already installed it applies it in place,
to the account the service runs as only (see
[Domain controllers](#domain-controllers)).

Exit codes, for RMM, Intune or SCCM deployments: `setup.ps1`, `update.ps1`
and `uninstall.ps1` exit 0 on success, and 3010 when the work is done but
Windows needs a restart to finish (the scripts never restart it themselves).
A failed `msiexec` ends the script with msiexec's own exit code. When the
Windows Installer service is busy (1601 or 1618), msiexec is retried three
times, 20 seconds apart, before that code is returned; when it stays busy
during their preflight check, `setup.ps1` and `update.ps1` exit 1601 or 1618
before changing anything. Any other refusal or failure exits 1.

#### Security model

The Windows install is least-privilege by construction -- the agent never runs
as `LocalSystem` and never as an administrator:

- **Dedicated local service account.** The MSI creates a local account --
  `<ComputerName>\fivenines-agent` unless you override `SERVICEACCOUNT`; a
  domain account on a domain controller, see
  [Domain controllers](#domain-controllers) -- with a
  cryptographically random 192-bit password that is never displayed and never
  written to the install log; only the SCM's LSA secret holds it. Its only group
  memberships are `Users` (to read the install directory) and **Performance
  Monitor Users** (for the PDH handle-count metric), plus, on a domain
  controller, `Domain Users`, the primary group of every domain account; and it
  is granted exactly one privilege: `SeServiceLogonRight`, which the SCM
  requires to start a service under a non-built-in account (through the LSA
  policy API, for that account's SID alone). The service is registered
  demand-start and becomes Automatic (Delayed Start) only once it has been
  switched to that account, so no boot can start it under the `LocalSystem`
  placeholder Windows Installer registers it with. Re-installs rotate
  the password. If the account
  already exists and was **not** created by the MSI, the install stops and asks
  for `SERVICEACCOUNTPASSWORD` instead of clobbering credentials your
  config-management system may own. Groups and built-in principals are
  resolved by their well-known SID, never by name, so the install works
  whatever language Windows was installed in.
- **Scoped WMI delegation.** Disk health reads
  `root\Microsoft\Windows\Storage`, which is admin-only by default. Rather than
  making the account an administrator, the installer delegates read access to
  **that one namespace**. No other WMI namespace becomes reachable.
- **Restrictive ACLs.** `%ProgramData%\fivenines_agent\` holds `TOKEN` and
  `MACHINE_ID`; it is created with inheritance broken and access limited to the
  service account, `Administrators` and `SYSTEM`. The install directory
  `%ProgramFiles%\fivenines-agent\` is admin-write-only.
- **No open port.** The agent sends what it collects to the fivenines API over
  HTTPS and never listens on a port. No inbound firewall rule is needed, and the
  installer creates none. It also connects to the services and devices added in
  the dashboard, on this server or on your network, and to nothing else there
  (see [Reading Other Servers' node_exporter](#reading-other-servers-node_exporter)
  for the part that you can refuse on the machine itself).

#### Windows-specific collectors

Core metrics (CPU, memory, disk I/O, network, partitions, ports, processes) and
every HTTP-based application integration behave the same as on Linux. Five
things differ:

- **Disk health** (the Windows counterpart to SMART) reads `MSFT_PhysicalDisk`
  from the WMI Storage namespace for the drive inventory -- friendly name, media
  type, bus type, size, serial, health and operational status -- and merges in
  `MSFT_StorageReliabilityCounter` for temperature, power-on hours, read/write
  error counts and SSD wear. Windows serves those counters to administrators
  only: under the MSI's service account, which is not one, the inventory and
  health status are reported without them. Each disk also carries its disk number, the N
  of its `PhysicalDriveN` disk I/O row, read from `MSFT_Disk` and reported
  only when both classes agree it is the same disk, so a VHD or VHDX file
  attached as a disk (bus type "File Backed Virtual": profile containers on a
  multi-session host, MSIX app attach) can be told apart from the machine's
  own storage. The disks and the counters are read by two short-lived
  `Get-CimInstance` subprocesses, given 15 and 5 seconds; after disks that did
  not answer in time, the next read waits a minute, then two.
- **Windows services** (the counterpart to the systemd units) lists every
  Windows service with its state (running, stopped, paused...), start type
  (automatic, manual, disabled), the "delayed start" and "trigger start" flags
  services.msc shows, its process id and its exit codes, read from the Service
  Control Manager on every collection. Per-user services and drivers are left
  out. The service account is not an administrator, and Windows hides from it
  any service whose security settings deny it the status read.
- **Software inventory** enumerates the `Uninstall` registry keys under
  `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall` **and** the 32-bit
  `WOW6432Node` view, so 32-bit applications on a 64-bit host are not missed.
  This feeds the same vulnerability scanner as the Linux package inventory.
- **Windows Update state**, when the server asks for it: the OS build and
  update revision, the update source (Windows Update or a WSUS, named by its
  host and port only, never its path or credentials) and its policies, the
  last successful searches and the search failures with their error codes,
  the restart signals (Windows Update's, the servicing stack's, pending file
  renames as a count, a pending computer rename) and the installed KBs. It is
  read hourly on a thread of its own, as the service account. The list of
  updates Windows Update would offer needs an administrator: it is read only
  on a host where you turned on the
  [Windows Update helper](#windows-update-helper-optional).
  Once the dashboard asks for it, the same hourly read also lists what Windows
  installed or failed to install, from Windows Update's own entries (19 and
  20) in the System log, the last 30 days on the first read: each update's
  title, KB numbers, id and revision, its time, its error code when it
  failed, the entry's number and a key; never the computer's name, an account
  or another entry of that log. The agent keeps where it stopped reading in
  its configuration directory (`windows_update_events_cursor`; to have the
  last 30 days sent again, which fivenines recognises, stop the service,
  delete the file and start the service).
- **No load average**, and **handle count instead of file handles**. Windows has
  no load-average equivalent and psutil's emulation reads zero on an idle system,
  so the metric is omitted rather than faked. Likewise there is no
  `/proc/sys/fs/file-nr` equivalent, so Windows reports a total kernel
  `handle_count` under its own key rather than a used/limit pair the backend
  would otherwise conflate with the Linux metric.

Linux-only collectors (SMART via smartctl, mdadm RAID, ZFS, Ceph, fail2ban,
QEMU/libvirt, Proxmox, systemd, journald logs, WireGuard, OpenVPN) are absent
from the Windows capability set entirely -- the agent sends a Windows-shaped
payload rather than Linux keys marked unavailable. OpenVPN is Linux-only
because this collector reads the management **unix socket**, and OpenVPN on
Windows exposes TCP management only.

#### Windows Update helper (optional)

The service account cannot list the updates a host is missing: Windows
answers that search to an administrator only. The helper is a scheduled task
that does it as `SYSTEM`, **only on a host where you turn it on**:

```powershell
# At install time
.\setup.ps1 -Token TOKEN -UpdateHelper
msiexec /i fivenines-agent-windows-amd64.msi TOKEN=xxxxx UPDATEHELPER=1 /qn /norestart

# On an installed agent (elevated; Windows PowerShell 5.1, also from PowerShell 7)
& "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "$env:ProgramFiles\fivenines-agent\UpdateHelper.ps1" -Enable
& "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "$env:ProgramFiles\fivenines-agent\UpdateHelper.ps1" -Disable
& "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "$env:ProgramFiles\fivenines-agent\UpdateHelper.ps1" -Status
```

`UpdateHelper.ps1` runs under Windows PowerShell 5.1 only, as the MSI runs
it: started from PowerShell 7, it refuses and prints the command above.

`setup.ps1` recommends it when it is off; `-NoUpdateHelper` (or
`UPDATEHELPER=0`) removes it. The choice is kept as `UpdateHelper` under
`HKLM\SOFTWARE\Five-Nines.io\fivenines-agent`, so an upgrade keeps it.

What it does:

- The task `\Fivenines\fivenines-agent-update-helper` runs
  `fivenines-agent-windows-amd64.exe --windows-update-snapshot` as `SYSTEM`
  once an hour (at a minute drawn when it is registered), one run at a time,
  for 30 minutes at most, in the install folder.
- It searches Windows Update's local data for the updates pending and the
  ones hidden on the host, and once a day asks the update service the host
  already uses (Microsoft's, or its WSUS) for a fresh list. It installs,
  downloads and hides nothing, and changes no Windows Update setting.
- It writes `%ProgramData%\fivenines_update_helper\snapshot.json`, which the
  agent reads as its own account. The directory sits beside the agent's
  config directory, never inside it: it is owned by Administrators, with
  inheritance broken, full control for `SYSTEM` and Administrators and read
  for the service account only. A directory at that path that another
  account created first is refused, never taken over, and so is anything
  but a plain directory; the agent checks the directory and the file the
  same way before it reads them.
- It reads nothing of the agent: not its config directory, `.env`, `TOKEN`
  or logs. It loads only the standard library, its own two modules and
  pywin32's `pythoncom`, `pywintypes` and `win32evtlog`, and never imports
  `win32com`. It restricts
  DLL loading to the system directories and its own, never `PATH`, and as a
  PyInstaller build it ignores the `PYTHON*` environment variables. It logs
  to the Application event log, source `fivenines-agent-update-helper`.
- The task is registered only when the install folder and everything in it
  (the executable and the runtime it loads from `_internal`) are owned by
  `SYSTEM`, Administrators or TrustedInstaller, hold no junction or symbolic
  link and are writable by them alone, and the folders above it can be
  changed by them alone (the default `%ProgramFiles%` passes). On a first
  install with `UPDATEHELPER=1` a refusal fails the install; on an upgrade
  it is only logged, the agent stays installed and the helper stays off
  (`setup.ps1 -UpdateHelper` then reports it).

Uninstalling the agent removes the task, the directory, the event source and
the recorded choice; so does `fivenines_uninstall.ps1`. Only the helper's
own files are removed from the directory: one holding anything else is left
with it, and so is a directory or a file at that path that another account
owns. Known limits: `msiexec` succeeds even when `UPDATEHELPER=0` could not
remove the helper, and only the MSI log says so (`UpdateHelper.ps1 -Disable`
reports it and exits 1). A downgrade to a release older than the helper
leaves its task in place, and that release's agent refuses
`--windows-update-snapshot` (the task then fails hourly until you run
`fivenines_uninstall.ps1` or reinstall a newer release). After a reinstall
under another service account, the agent cannot read the last snapshot until
the helper's next run rewrites it (within the hour).

#### Service management and logs

The service is registered as `fivenines-agent`, Automatic with delayed start so
the network stack and WMI service are up before the first capability probe:

```powershell
Get-Service fivenines-agent
Restart-Service fivenines-agent
```

Lifecycle events (started / stopped / failed) go to the Windows Event Log, so
the agent is visible in `services.msc` and Event Viewer with no extra setup.
Captured stdout/stderr lands in `%ProgramData%\fivenines_agent\logs\`, rotated at
10 MB with 5 generations kept. On failure the service is restarted after 10s,
30s and 60s (failure actions the MSI sets), resetting the counter after an hour
of clean running.

### Alpine Linux (OpenRC)

Use the [standard installer](#standard-installation-linux) -- it detects musl and
OpenRC, downloads the Alpine build, installs `/etc/init.d/fivenines-agent`, and
runs `rc-update add fivenines-agent default`:

Run it as root -- Alpine ships neither `sudo` nor `bash` by default:

```bash
wget -T 3 -q -O fivenines_setup.sh https://releases.fivenines.io/latest/fivenines_setup.sh && sh fivenines_setup.sh TOKEN
```

```bash
rc-service fivenines-agent status
rc-service fivenines-agent restart
```

At a stop, the agent finishes the round under way, tries to send it, and ends
within 45 seconds. OpenRC waits up to 60 seconds for it, then kills it.

> **Alpine 3.19 or newer is required.** The musl binary uses `pwritev2`, which
> Alpine 3.18 and older do not provide. CI builds and tests the Alpine amd64 and
> arm64 binaries on Alpine 3.21.

WireGuard peer health works here as it does on systemd (agent **1.17.6+**): the
dump is read through a `sudo` rule rather than a process capability, so install
`sudo` (Alpine ships none) and add the rule from
[Full Monitoring](#full-monitoring-recommended). Before 1.17.6 it depended on
an ambient capability that OpenRC cannot grant to a non-root user, and was
unavailable here unless the agent ran as root.

The Alpine build bundles pynvml and proxmoxer, the libraries the NVIDIA GPU
and Proxmox VE collectors load (agent **1.21.6+**). Earlier Alpine builds
shipped without both, so NVIDIA GPU always read unavailable here (`pynvml not
installed`), and Proxmox VE reported `null` even on a host the agent detected
as a Proxmox VE node (`/etc/pve` or `pvesh`).

### UNRAID

Use the [standard installer](#standard-installation-linux) -- it detects UNRAID
(`/etc/unraid-version`) and installs to the flash drive rather than to `/opt`,
because UNRAID's root filesystem lives in RAM and is rebuilt on every boot:

```bash
wget -T 3 -q -O fivenines_setup.sh https://releases.fivenines.io/latest/fivenines_setup.sh && bash fivenines_setup.sh TOKEN
```

> **Note:** UNRAID rebuilds `/etc` from RAM on every boot, so a sudoers rule
> written to `/etc/sudoers.d/fivenines` (see [Permissions](#permissions))
> survives until the next reboot and then silently disappears -- SMART, RAID,
> fail2ban and WireGuard would go back to reporting unavailable. Keep all of
> fivenines' sudo rules in one file on the flash drive,
> `/boot/config/fivenines-sudoers`, and add each collector's lines to that
> same file: two files copied to `/etc/sudoers.d/fivenines` at boot would
> leave one collector without its rules after the next reboot. Then add this
> line to `/boot/config/go` once:
>
> ```bash
> visudo -cf /boot/config/fivenines-sudoers && install -m 0440 -o root -g root /boot/config/fivenines-sudoers /etc/sudoers.d/fivenines
> ```
>
> It checks the file, then installs it owned by root and writable by nobody:
> sudo ignores a file in `/etc/sudoers.d` that another account owns or that
> others can write to. Once the rules are in the file, run the same line once
> yourself, so they apply without a reboot, and again after each change to
> the file: removing an old `*` rule (see [Permissions](#permissions))
> included, since the copy in `/etc/sudoers.d` keeps granting it until then.
> `--with-sudoers` is no substitute here: it writes
> `/etc/sudoers.d/fivenines`, which the next boot loses.

What it does differently:

- Installs the agent under `/boot/config/custom/fivenines_agent/` on the flash
  drive, and symlinks the binary to `/usr/local/bin/fivenines_agent`.
- Installs a boot script at
  `/boot/config/custom/fivenines_agent/fivenines_boot` and appends it to
  `/boot/config/go`, so the agent starts automatically on every boot.
- **Persists the machine identity to flash.** `/etc` is a ramdisk on UNRAID, so
  `TOKEN` and `MACHINE_ID` are copied from flash into `/etc/fivenines_agent` at
  boot and copied back whenever the agent changes them. Without this, every
  reboot would look like a brand-new machine to the backend and enroll a
  duplicate host. Requires agent version **1.14.5+**. Root writes the two
  files while `/etc/fivenines_agent` is root's alone, and the copy back to
  flash reads them as the `fivenines` account (a regular file of at most
  4096 bytes), never as root.

### Synology Installation (DSM 7+)

For Synology NAS devices running DSM 7 and higher, the agent is distributed as a native `.spk` application.

1. Download the appropriate `.spk` package for your architecture (x86_64 or ARM64) from the releases page.
2. Open **Package Center** in DSM and click **Manual Install**.
3. Upload the `.spk` file and follow the wizard.
4. When prompted by the UI, paste your Fivenines API token. For a Fivenines
   server of your own, write its address in the second field
   ([below](#reporting-to-your-own-fivenines-server)); leave it empty otherwise.
   The agent will automatically configure itself and start.

> **Note:** To comply with Synology DSM 7's strict security policies, the agent runs as a dedicated low-privilege system user (`sc-fivenines-agent`), not as `root`. Because it cannot use `sudo`, deep system hardware telemetry (like SMART disk health, RAID mapping, and raw `sysfs` temperature sensors) may be gracefully disabled depending on your NAS model permissions. QEMU, Proxmox and NVIDIA GPU metrics are also excluded from the Synology build.

### Reporting to your own Fivenines server

For a Fivenines installed on your own machine, name it when you install the
agent: `--server HOST[:PORT]`. Everything then comes from that server alone:
the agent reports to it from its first start, and its installer, its updates,
the updater's downloads and a rollback's never ask fivenines.io nor GitHub for
anything, nor go through a proxy or a redirect. What it serves is checked
against the same release signature as ever, by the key in the scripts. (One
exception: BusyBox's `wget`, on Alpine, follows a redirect and has no option
against it. Leave none in front of `/agent/` and `/up`; a file it brings from
elsewhere still has to carry our signature.)

```bash
# As root, a system installation (Linux, Alpine, UNRAID)
wget -T 3 -q -O fivenines_setup.sh https://monitoring.example.internal/agent/latest/fivenines_setup.sh && sudo sh fivenines_setup.sh TOKEN --server monitoring.example.internal
# As a user, without sudo
wget -T 3 -q -O fivenines_setup_user.sh https://monitoring.example.internal/agent/latest/fivenines_setup_user.sh && sh fivenines_setup_user.sh TOKEN --server monitoring.example.internal
```

```powershell
# Windows, from an elevated PowerShell session
iwr -UseBasicParsing https://monitoring.example.internal/agent/latest/fivenines_setup.ps1 -OutFile $env:TEMP\fivenines_setup.ps1
& $env:TEMP\fivenines_setup.ps1 -Token TOKEN -Server monitoring.example.internal
```

When its certificate comes from an authority of your own that the machine does
not know:

- **Linux:** name the authority's file (PEM or DER) to both the download and
  the installer:

  ```bash
  wget -T 3 -q --ca-certificate=/etc/ssl/ca.pem -O fivenines_setup.sh https://monitoring.example.internal/agent/latest/fivenines_setup.sh && sudo sh fivenines_setup.sh TOKEN --server monitoring.example.internal --ca-file /etc/ssl/ca.pem
  ```

  The installer keeps a copy, `/etc/fivenines_server_ca.crt` (in the agent's
  config directory for a user-level installation). To replace it, install
  again with the new file. BusyBox's `wget` (Alpine) has no
  `--ca-certificate`: add the authority to the system's list first
  (`update-ca-certificates`), and leave `--ca-file` out.
- **Windows:** add the authority to the **machine's** trusted root certificates
  first, from an elevated session: `Import-Certificate -FilePath ca.crt
  -CertStoreLocation Cert:\LocalMachine\Root`. PowerShell, the updater and the
  agent all read it there; one that only your own account trusts is refused.
  There is no `-CaFile`.

Before anything changes, the installer asks that server once for `/up`; a
server that does not answer, or whose certificate the machine does not trust,
stops it. The certificate is always checked: no option turns that off.

Your server publishes each release as we do: every file its `SHA256SUMS` lists,
under `/agent/v<version>/`, the newest one under `/agent/latest/` too. That
includes `MIN_VERSION`, the [oldest version the updaters
accept](#automatic-updates-linux-system-installation): an update to a release
that lists it and does not serve it fails, and is tried again later.
The updater's daily read of that file, when it is turned on, asks your server
alone too; while the newest release there is older than the last one this host
read, that read counts as failed and is tried again every hour, with one small
request.

What comes after needs no option:

- **Update**: the usual script, downloaded from your server
  (`https://monitoring.example.internal/agent/latest/fivenines_update.sh`,
  `fivenines_update_user.sh` or `fivenines_update.ps1`), and
  [automatic updates](#automatic-updates-linux-system-installation), go by the
  address recorded at the install: the `server=` and `ca_file=` lines of
  `/etc/fivenines_updater.conf` (`updater.conf` in the install directory of a
  user-level installation), which only root, or that user, can write; on
  Windows, the value `Server` of
  `HKLM\SOFTWARE\Five-Nines.io\fivenines-agent`. A record that cannot be used
  stops an update; it never falls back to fivenines.io. Neither does one whose
  agent would report elsewhere: on Windows, the install and update scripts stop
  when `.env` no longer names the recorded server, and say which line to write.
- **An agent from another address** (`FIVENINES_AGENT_URL` on Linux, `-MsiUrl`
  on Windows) does not go with a server of your own: the scripts refuse the two
  together, before they ask for anything.
- **Install again** without `--server`: refused, so that leaving the option out
  never sends the host to fivenines.io. To change servers, uninstall first on
  Windows; on Linux, install again with the new `--server` and a token of that
  server. If that run stops half way, run it again.
- **Move** a [system installation to a user](#switching-between-user-level-and-system-installation):
  `--from-system` takes the address and the authority along. The other way,
  root names them again: `--from-user --server HOST[:PORT]` (and `--ca-file`),
  since the user's `.env` is a file the user controls. Without them the move is
  refused, with nothing changed.
- **UNRAID**: the address and the authority are kept on the flash drive, and
  the boot script puts both back before it starts the agent.
- **Uninstall**: takes the record and the address away with the rest. On
  Windows, `fivenines_uninstall.ps1` does; removing the MSI alone leaves both.

On **Synology**, the installation wizard asks for the address, in its second
field: `HOST[:PORT]`, or `https://HOST[:PORT]`. One the agent cannot use stops
the installation, with nothing installed. The package writes it as `API_URL`
in the agent's `.env`, below, before the token, so the agent reports to that
server from its first start. An upgrade asks nothing and changes neither, and
a field left empty leaves the `.env` of an earlier installation, and the
address in it, as it is. When the server's certificate comes from an authority
the NAS does not trust, copy that authority's file to
`/var/packages/fivenines-agent/etc/`, name it in an `API_CA_FILE` line of that
`.env`, then restart the package: until then the agent refuses the certificate
and sends nothing. The package itself, a new version included, is the one you
upload: DSM does not fetch it from your server.

#### By hand: `.env`

An agent reports to fivenines.io unless `API_URL` names another server. The
installers write it; these are the two lines of the agent's `.env`
(`/etc/fivenines_agent/.env`, `~/.config/fivenines_agent/.env` for a user-level
installation, `%ProgramData%\fivenines_agent\.env` on Windows,
`/var/packages/fivenines-agent/etc/.env` on Synology):

```
API_URL=monitoring.example.internal
API_CA_FILE=/etc/fivenines_agent/ca.crt
```

- `API_URL` is a host name, `host:port` or `https://host:port`; the host can be
  an IP address (`[2001:db8::5]:8443` for IPv6 with a port). A name is looked up
  the way the system does it, `/etc/hosts` included, then through DNS. Plain
  `http://` is accepted for this machine only (`http://127.0.0.1:3000`;
  `localhost` alone means it too), since every request carries the host's token.
- `API_CA_FILE` is needed only when the server's certificate comes from an
  authority of your own that the system does not know yet: the absolute path of
  that authority's root certificate (PEM, one or more, or DER), readable by the
  agent's account. With `API_URL` set, the agent trusts the system's certificate
  list (the machine's Root and Intermediate stores on Windows), the public list
  it ships with, and this file.
- On Windows, keep that file in `%ProgramData%\fivenines_agent`, beside `.env`,
  and write its path in full and without quotes
  (`API_CA_FILE=C:\ProgramData\fivenines_agent\ca.crt`): between double quotes a
  backslash starts an escape. Never keep it in the folder the agent is installed
  in: one named in `INSTALLFOLDER` must hold the agent's own files only, or the
  next install over it is refused. The installer never writes this line on
  Windows: it goes by the machine's trusted roots.
- The certificate is always checked; there is no setting to turn that off.
- Written by hand on a host installed without `--server`, they change where the
  agent reports and nothing else: its updates still come from fivenines.io, and
  UNRAID, which rebuilds `/etc` at every boot, forgets them. A move
  (`--from-system`, `--from-user`) stops on such a host and asks for `--server`,
  rather than take that server's token to fivenines.io.

Restart the agent after a change of either line, of the file, or of the system's
list. With a value it cannot use, or a `.env` its account may not read, the
agent sends nothing, writes one line that starts with `[CRITICAL]` in its log
and exits; its service starts it again a few
seconds later (up to a minute on Windows). Nothing does on UNRAID, on Synology
or for a user-level agent: start it yourself. `.env` is a UTF-8 file: the
UTF-16 one that `>` writes in Windows PowerShell stops the agent with a Python
error instead. A server it cannot reach or whose certificate it refuses is an
`[ERROR]` line with the reason.

### Cloning VMs or building golden images

The agent keeps two per-machine files in its config directory
(`/etc/fivenines_agent` by default): the per-host `TOKEN` and `MACHINE_ID`, a
stable identifier the backend uses to recognize a machine across
re-enrollments. If the agent is installed **and started** before a VM template
or golden image is captured, both files are baked into the image and every
clone inherits them, so the backend treats all the clones as one host and
merges their metrics.

The reliable approach is to install and enroll the agent **after** cloning
(via cloud-init, a provisioning script, or by hand), so each machine gets its
own identity.

If the agent must be present in the image, remove its per-machine state before
capturing the template so each clone regenerates it on first start:

```bash
sudo rm -f /etc/fivenines_agent/TOKEN /etc/fivenines_agent/MACHINE_ID
```

Use `~/.config/fivenines_agent` for a user-level install or
`/boot/config/custom/fivenines_agent` on UNRAID. Each clone then needs the
agent re-enrolled with a fresh token.

### Verifying a release artifact

Every release publishes a `SHA256SUMS` manifest alongside the artifacts, on
both mirrors:

- `https://releases.fivenines.io/latest/SHA256SUMS` (and
  `https://releases.fivenines.io/v<version>/SHA256SUMS` for one specific release)
- the `SHA256SUMS` asset on the matching
  [GitHub release](https://github.com/Five-Nines-io/fivenines_agent/releases)

A detached `SHA256SUMS.sig` is published next to each manifest; see
[Signatures](#signatures) below.

**The install and update scripts already do this for you** (install scripts
from release **v1.17.7** onward -- the check lives in the scripts, so an older
agent picks it up as soon as it is updated). Before anything is unpacked as
root they fetch `SHA256SUMS` and its signature from the same mirror that served
the tarball, check the signature, compare the digest, and abort -- with the
existing installation left exactly where it was -- if either does not match.
There is no quiet "carry on anyway" path: a `SHA256SUMS` that cannot be
downloaded, or that does not list the tarball, aborts the install too, so the
check cannot be silently downgraded by suppressing one request.

The Windows `fivenines_setup.ps1` and `fivenines_update.ps1` check the MSI the
same way, against the same signed manifest and key, before `msiexec` reads it
(see [Windows Installation](#windows-installation)). They also require the
release's signed `VERSION` (listed in `SHA256SUMS`, its digest checked,
`MAJOR.MINOR.PATCH`) to equal the MSI's ProductVersion, so an earlier,
genuinely signed release cannot be served as the current one; an installed
agent whose version cannot be read is refused unless
`FIVENINES_ALLOW_DOWNGRADE=1`. With `FIVENINES_AGENT_SHA256` or
`FIVENINES_SKIP_VERIFY=1` no VERSION is read. The MSI cannot be repaired
(`msiexec /f`, or Repair in Apps & Features, is refused); to reinstall, run
`fivenines_uninstall.ps1 -KeepAccount`, then `fivenines_setup.ps1 -Token
<token>`. The bootstraps never start a service that is not registered to run
as its own account: they set it to manual start and exit 1 (with msiexec's
own exit code when msiexec failed).

From **v1.18.1** this covers the **startup definitions** as well as the agent
tarball: the systemd unit, the Alpine/OpenRC init script and the UNRAID boot
script. Those three used to be downloaded and written straight to their final
path unchecked -- and on the GitHub fallback they came from the `main` branch,
which no manifest covers -- so a compromised download server could not touch
the verified agent binary but could still hand every installing host an
`ExecStart` of its choosing, running as root at every boot. They are published
release assets now, listed in the same signed `SHA256SUMS`, staged in a
private temporary directory, and moved into place only after they verify. A
failed check leaves the currently installed unit exactly as it was.

Each release builds **one** manifest, signs it once, and publishes that same
signed file, with the same files, on both mirrors. It also lists `VERSION`, the
release's version, and `MIN_VERSION`, the oldest version the updaters still
accept (see [Automatic updates](#automatic-updates-linux-system-installation)).
The install and update scripts read the manifest once per
run and check every file of the run against it (the tarball, the startup
definition, VERSION), so the files of one install always come from one
release. They refuse a manifest that lists no `VERSION`, and a release older
than the one installed (recorded in `release_version` in the install
directory at each install or update, only for a tarball checked against the
signed manifest, through a temporary file renamed into place, so a write
that fails keeps the previous record; a record that is there but cannot be
read is refused too; `FIVENINES_ALLOW_DOWNGRADE=1` goes back to an older
release, or past such a record, on purpose). Every later file of a run comes from the mirror that served its
manifest. The update scripts download and check everything they will install
-- the tarball, its release, and for the system update the service definition
-- while the agent still runs: a refusal changes nothing and leaves it
running, and a failure after the stop that left the previous agent in place
starts it again. A published version is never rewritten: `v<version>/` on R2
and the GitHub release's assets are written once. A publication cut short can
be run again: it only completes the same signed set, byte for byte, and
never replaces a file by another. The GitHub release stays a draft until all
its assets are there. `latest/`, and GitHub's latest release, follow the highest
`vMAJOR.MINOR.PATCH` tag. The agent tarballs store their files as owned by
root (0:0).

To check an artifact by hand:

```bash
wget -q -O fivenines-agent-linux-amd64.tar.gz \
  https://releases.fivenines.io/latest/fivenines-agent-linux-amd64.tar.gz
wget -q -O SHA256SUMS https://releases.fivenines.io/latest/SHA256SUMS

grep ' fivenines-agent-linux-amd64.tar.gz$' SHA256SUMS | sha256sum -c -
# fivenines-agent-linux-amd64.tar.gz: OK
```

`SHA256SUMS` covers the files it lists, and vouches for no other: the four Linux
tarballs, both Synology `.spk` packages, the Windows MSI, the startup
definitions (`fivenines-agent.service`, `fivenines-agent.openrc`,
`fivenines_script.sh`), the install, update and uninstall scripts (shell and
PowerShell), `VERSION` and `MIN_VERSION`. So the `grep`
narrows the check to the one file you downloaded. `sha256sum -c SHA256SUMS` without it reports every file
you did not download as missing.

#### Signatures

`SHA256SUMS` is itself signed. Each release publishes a detached
`SHA256SUMS.sig` next to it -- ECDSA P-256 over SHA-256, chosen over Ed25519
because OpenSSL 1.0.2 on CentOS 7 cannot verify Ed25519 -- and the install
scripts check it against a public key embedded in the script before they trust
any digest in the manifest. The signing key never touches the release bucket,
so a mirror that rewrote `SHA256SUMS` cannot re-sign it. It is a secret of a
GitHub environment that only builds of a `v*` release tag can use: a workflow
run for any branch cannot read it, whatever that branch's workflow file says.
Test builds published from development branches are therefore unsigned, and
the installers never read their manifest.

Once a public key is embedded, **stripping the signature is not a way around
it**: a missing or empty `SHA256SUMS.sig` aborts the install exactly like a bad
one.

The public key releases are signed with, so you can verify one yourself:

```
-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEYEeNw0yIcXeLpQifrLGT7iU02K9R
36O9k+TrWYiVYF2xyCrykF3qFkwOOAl+gbFmi6c/9oFsMFcuinr8p9UJtw==
-----END PUBLIC KEY-----
```

It is the same key embedded in the install scripts -- you can read it out of
`fivenines_setup.sh` on any host and compare. `FIVENINES_REQUIRE_SIGNATURE=1`
turns a signature that could not be checked into a hard failure, which is the
setting to use if you want the guarantee enforced fleet-wide.

To check a signature by hand:

```bash
wget -q -O SHA256SUMS https://releases.fivenines.io/latest/SHA256SUMS
wget -q -O SHA256SUMS.sig https://releases.fivenines.io/latest/SHA256SUMS.sig

# with the key above saved as fivenines-release.pub
openssl dgst -sha256 -verify fivenines-release.pub \
  -signature SHA256SUMS.sig SHA256SUMS
# Verified OK
```

**A host with no `openssl` fails the install** (from **v1.18.1**; earlier
versions warned and fell back to the checksum). Without it the signature
cannot be looked at, and a digest read out of a manifest nobody authenticated
proves only that the mirror agrees with itself -- which is free for whoever
controls the mirror. The installer says so and names the fix:

```
[-] This host has no openssl, so the release signature cannot be checked.
[-] Install it and re-run:
[-]   apk add openssl  |  apt-get install -y openssl  |  yum install -y openssl
[-] To proceed anyway, with checksum-only verification, re-run with
[-] FIVENINES_ALLOW_UNSIGNED=1 (see the README).
```

Minimal Alpine images are the common case -- `busybox` has no `openssl`
applet, so `apk add openssl` is a real prerequisite there. To install anyway,
accepting checksum-only verification, re-run with `FIVENINES_ALLOW_UNSIGNED=1`.

This is checked **before anything is touched** -- before the update script
stops the agent, before any download. "No openssl" is a property of the host,
so it would fail on every attempt; discovering it after the agent was stopped
would leave the host unmonitored. The preflight fails while the agent is still
running and nothing has changed.

One case still degrades to checksum-only with a warning rather than failing:
an installer that embeds **no** public key at all. That is the documented key
rotation escape hatch, a property of the script rather than of your host, and
`FIVENINES_REQUIRE_SIGNATURE=1` makes it fatal too.

#### Build provenance

From **v1.19.1**, every release asset has a signed
[build provenance attestation](https://docs.github.com/en/actions/concepts/security/artifact-attestations):
the tarballs, Synology packages, Windows MSI and startup definitions, and on
`releases.fivenines.io` the install, update and uninstall scripts as well. An
attestation records the repository, workflow file, commit and tag that produced
the file. It is signed with a short-lived Sigstore certificate issued to that
one workflow run, and the signature is recorded in the public Rekor
transparency log. All of them are listed at
[github.com/Five-Nines-io/fivenines_agent/attestations](https://github.com/Five-Nines-io/fivenines_agent/attestations).

The signature on `SHA256SUMS` shows that a file is what fivenines published.
The attestation shows that it was built by this repository's release workflow,
on a GitHub-hosted runner, from the source at that tag, and it does not depend
on the release signing key.

**The install scripts do not check provenance** -- they check the signature
and the digest, as described above. Provenance is for reviewing a release
yourself. To verify one pinned release end to end, use `openssl` and the
[GitHub CLI](https://cli.github.com/). The CLI looks attestations up through
the GitHub API, so it must be logged in (`gh auth login`); any GitHub account
will do.

```bash
VERSION=v1.19.2
FILE=fivenines-agent-linux-amd64.tar.gz
BASE="https://releases.fivenines.io/${VERSION}"

wget -q -O "${FILE}" "${BASE}/${FILE}"
wget -q -O SHA256SUMS "${BASE}/SHA256SUMS"
wget -q -O SHA256SUMS.sig "${BASE}/SHA256SUMS.sig"

# 1. The manifest carries the fivenines release signature
#    (the public key above, saved as fivenines-release.pub)
openssl dgst -sha256 -verify fivenines-release.pub \
  -signature SHA256SUMS.sig SHA256SUMS
# Verified OK

# 2. The file is the one the manifest lists
grep " ${FILE}\$" SHA256SUMS | sha256sum -c -
# fivenines-agent-linux-amd64.tar.gz: OK

# 3. It was built by this repository's release workflow, from that tag
gh attestation verify "${FILE}" \
  --repo Five-Nines-io/fivenines_agent \
  --signer-workflow Five-Nines-io/fivenines_agent/.github/workflows/build-release.yml \
  --source-ref "refs/tags/${VERSION}" \
  --deny-self-hosted-runners
# Verification succeeded!
```

Use the versioned path (`/v1.19.2/`) rather than `latest/`, which every new
release overwrites, so every file comes from the same release. The same assets
are attached to the [GitHub release](https://github.com/Five-Nines-io/fivenines_agent/releases) for that tag.
v1.19.1 was published on the GitHub release only -- its sync to
`releases.fivenines.io` failed -- so verify v1.19.1 from the GitHub release
assets; `releases.fivenines.io` starts at `/v1.19.2/`.

Each step fails loudly: `openssl` prints `Verification failure`, `sha256sum`
prints `FAILED`, and `gh` exits non-zero. `--source-ref` rejects a genuine
artifact from a different release, or one built from a development branch.
`--signer-workflow` rejects anything signed by another workflow in this
repository. The same `gh attestation verify` command works for any other
asset: the MSI, an `.spk`, or `fivenines_setup.sh` from the versioned path. On
Windows, Authenticode signing of the MSI -- the signature Windows itself
checks -- is tracked separately in
[#63](https://github.com/Five-Nines-io/fivenines_agent/issues/63).

Releases older than v1.19.1 have no attestation, and `gh` reports
`no attestations found` for them.

#### What each layer proves

| Layer | Catches | Does not catch |
|-------|---------|----------------|
| `SHA256SUMS` digest | Truncated download, half-finished mirror sync, swapped or mislabelled asset | An attacker who owns the mirror -- they rewrite the manifest too |
| `SHA256SUMS.sig` | An attacker who owns the mirror or the GitHub release | A compromise of the signing key itself; a **rollback**, since the manifest carries no version binding and the installers always read `latest` -- a mirror owner can keep serving an older, genuinely signed release, or one of the development test builds published before v1.19.1, whose manifests were signed with the same key (those signatures were removed from the GitHub pre-releases on 2026-09-25, but a copy taken earlier still verifies; the provenance check's `--source-ref` rejects them) |
| Build provenance (manual check) | A file this repository's release workflow did not build from the tag you pinned: built elsewhere and signed with a stolen release key, built from a branch, or an older release served as a newer one | A malicious change committed to the repository itself; a compromised base image. What the build downloads is verified -- the agent's Python dependencies are hash-locked in `poetry.lock`, the build tools and libvirt-python in `ci/requirements/`, and the libvirt, libtirpc and Python sources are checked against pinned SHA-256 digests -- but the builder images start from base images pinned by tag, not digest, and the Windows MSI's WiX toolchain is installed by version from nuget.org |

The digest and signature layers apply to the same set of files: the agent
tarball **and** the systemd unit, OpenRC init script and UNRAID boot script the
installer puts in place as root, plus the release's `fivenines_uninstall.sh`
that `fivenines_setup_user.sh --from-system` runs as root.

#### Installing a custom or pre-release build

`FIVENINES_AGENT_URL` points the installer at an arbitrary tarball, which by
definition has no published `SHA256SUMS` to check it against. **That path is a
development escape hatch and is unverified** unless you pin the digest
yourself:

```bash
wget -T 3 -q -O fivenines_update.sh https://releases.fivenines.io/latest/fivenines_update.sh \
  && sudo FIVENINES_AGENT_URL="https://github.com/.../fivenines-agent-linux-amd64.tar.gz" \
     FIVENINES_AGENT_SHA256="<expected-sha256>" \
     bash fivenines_update.sh
```

Fetch the update script in the same command, as above: run on its own,
`bash fivenines_update.sh` executes whatever copy is already in the directory,
and one older than **v1.17.7** ignores `FIVENINES_AGENT_SHA256` and installs
the tarball unverified.

Pre-release builds list their digests in the GitHub release notes. Without
`FIVENINES_AGENT_SHA256` the installer prints an `UNVERIFIED` warning and
continues.

`FIVENINES_AGENT_SHA256` pins the **tarball only**. On a system install the
startup definitions still come from the release and are still checked against
the signed `SHA256SUMS`, so a pinned digest does not exempt that host from
needing `openssl` -- pair it with `FIVENINES_ALLOW_UNSIGNED=1` on a minimal
image. A user-level install has no startup definition to fetch, so a pinned
digest is enough there -- except `fivenines_setup_user.sh --from-system`,
which also fetches the release's `fivenines_uninstall.sh` and checks it
against the signed `SHA256SUMS` before running it as root.

| Variable | Effect |
|----------|--------|
| `FIVENINES_AGENT_SHA256` | Expected SHA-256 of the tarball. Overrides the published `SHA256SUMS`, and is the only way to verify a `FIVENINES_AGENT_URL` download. Covers the tarball only -- the startup definitions a system install writes still go through the signed manifest. |
| `FIVENINES_ALLOW_UNSIGNED=1` | Install on a host with no `openssl`, with checksum-only verification. Without it, a missing `openssl` aborts the install (v1.18.1+). |
| `FIVENINES_ALLOW_DOWNGRADE=1` | Install a release older than the installed one (the `release_version` record in the install directory), or over a record that cannot be read. Without it, the scripts refuse to go back. |
| `FIVENINES_REQUIRE_SIGNATURE=1` | Abort even when the installer embeds no public key at all (the rotation escape hatch). A signature that cannot be checked is already fatal by default. |
| `FIVENINES_SKIP_VERIFY=1` | Install without verifying anything -- the agent tarball and the startup definitions alike. Unsupported; intended only for a host that has no `sha256sum`, `shasum` or `openssl` at all. |

On Windows the artifact to verify is the MSI, which `SHA256SUMS` also covers:
`fivenines_setup.ps1` and `fivenines_update.ps1` check it before they install
it (see [Windows Installation](#windows-installation)).

## Update

### Standard Update (with sudo/root)

```bash
wget -T 3 -q -O fivenines_update.sh https://releases.fivenines.io/latest/fivenines_update.sh && sudo bash fivenines_update.sh
```

### Automatic updates (Linux system installation)

A system installation on systemd or OpenRC also installs the fivenines
updater, a root script at `/usr/local/libexec/fivenines/fivenines_updater.sh`.
The agent itself never downloads or runs an update: when the fivenines
server asks this host to run another release, the agent writes that version
to `/etc/fivenines_agent/update_request`, and the updater does the rest:

1. It downloads the release from releases.fivenines.io (GitHub as a
   fallback), or from [your own server](#reporting-to-your-own-fivenines-server)
   alone when the agent was installed for one, and checks it against the release's signed `SHA256SUMS`, the
   same check as the installer. A release older than one this host already
   ran is refused, unless it ran here too and is still on disk. A release
   that failed here before is refused as well.
2. It unpacks the release in its own directory under
   `/opt/fivenines/releases/` and runs its `--version` and `--check-imports`
   as the `fivenines` account, before anything changes. A server too busy to
   run one of them within 2 minutes keeps its release (`refused` /
   `check_timeout` in the status): the new one is not marked failed, and the
   updater tries it again after an hour, then less and less often, down to
   every 6 hours.
3. It points `/opt/fivenines/fivenines_agent` at the new release (an atomic
   link swap) and restarts the agent: it stops it, rewrites the copy of a
   Proxmox VE node's Ceph configuration (see
   [Proxmox VE](#proxmox-ve-ceph-managed-by-proxmox)), then starts it.
4. It waits for the new agent to collect and send metrics (at least 5
   minutes, 3 collection intervals). If the agent crashes, or the fivenines
   API rejects what it sends, the updater puts the previous release back and
   restarts it. The release is then marked failed on this host.
   If the server reboots during that check, the new agent gets that time
   again. Known limit: a server that keeps rebooting faster than that keeps
   a new release that does not report, without a verdict.

If the fivenines server refuses the agent three times in a row (401 or 402),
the agent removes `update_request`. It writes it again when the server's
configuration asks for an update again. An update whose install has begun
goes on.

A full disk is not held against the release. The updater needs 300 MB free
in `/var/lib/fivenines-updater` for a download, and 20 MB and 100 inodes
wherever the agent and the updater write, or it changes nothing (`failed` /
`disk_space` in the status). If the disk fills up while the new release
starts, the updater puts the previous one back, says the same, and tries
again later, less and less often: a day after the fifth time, then two, then
four, up to 16. If the new release changes the definition of the agent's
service and its directory takes no file (read-only, immutable), it changes
nothing either (`failed` / `interrupted`) and tries again after an hour, then
less and less often, down to once a day.
Not to wait, make room, then run `--update-now` below, or use "Retry" on the
host's page when it is shown there.

The two previous releases stay on disk. Files named
`fivenines-agent.service.fivenines-back` beside the unit, or
`/etc/init.d/fivenines-agent.fivenines-back`, are the updater's own: it
removes them. The updater runs from a systemd
path unit (`fivenines-agent-updater.path`) and an hourly timer, or, on
OpenRC, from the `fivenines-agent-updater` service. What it did last is
in `/var/lib/fivenines-updater/status`, which the agent reports to the
dashboard.

To install the agent with automatic updates turned off, pass
`--no-auto-update` to `fivenines_setup.sh` or `fivenines_update.sh`. On an
installed host, as root:

```bash
# Turn automatic updates off (the host stays on the release it runs)
sh /usr/local/libexec/fivenines/fivenines_updater.sh --disable
# Turn them back on
sh /usr/local/libexec/fivenines/fivenines_updater.sh --enable
# What the updater did last
sh /usr/local/libexec/fivenines/fivenines_updater.sh --status
# Update now, to the latest release or to a given one
sh /usr/local/libexec/fivenines/fivenines_updater.sh --update-now [X.Y.Z]
```

While you keep the agent's service stopped, no automatic update installs a
version or starts it again, unless one was interrupted during its switch: the
next run finishes or undoes it, and starts the agent. An update asked for meanwhile is
installed about an hour after the service's next start, at the latest.

`--disable` writes `enabled=0` to `/etc/fivenines_updater.conf`, which is
the local veto: no request from the server overrides it. `--update-now`
works with automatic updates off, and also retries a release that failed
before. `fivenines_update.sh` installs through the updater too, so a
manual update gets the same checks and the same rollback.

**The oldest version the updater accepts.** Each release states, in its
signed `MIN_VERSION` file, the oldest version the updaters still accept. The
updater keeps the highest one it has read, in
`/var/lib/fivenines-updater/min_version` (`version=X.Y.Z`), and never lowers
it. It refuses to install an older version (`refused` / `below_min_version`
in the status), whether the server or `--update-now` asks for it and even if
this host ran that version before. One exception: when a new release does
not work, the updater still puts the previous one back, whatever its version.
`fivenines_update.sh` can still install an older release (see
[its variables](#installing-a-custom-or-pre-release-build));
the recorded version stays.

The updater trusts this file only while it is root's alone. After a restored
backup or a `chown -R`, it reads the latest release's `MIN_VERSION` again
before it installs a version the lost value could refuse.

The updater reads this file when it installs a release. To have it also read
the latest release's once a day, without installing anything, as root:

```bash
sh /usr/local/libexec/fivenines/fivenines_updater.sh --min-version-refresh on   # or off (the default)
```

It then asks releases.fivenines.io once a day for the latest version number,
and for four small files more when that release is new. This read works with
automatic updates off.

UNRAID and Synology are not updated automatically yet. Windows has
its own updater, below.

### Automatic updates (Linux user-level installation)

A user-level installation updates itself the same way, with no sudo: the
installer puts the same updater script at `~/.local/fivenines/fivenines_updater.sh`,
and the agent starts it itself, in the background, when the server asks for
another release (and hourly while an update is pending). No cron entry or
timer is added. The updater checks the release as above, as your user,
unpacks it under `~/.local/fivenines/releases/`, stops the agent with
`stop.sh`, points `~/.local/fivenines/current` (which `start.sh` runs) at
the new release, starts it with `start.sh`, and judges it as above: if it
crashes, or the fivenines API rejects what it sends, the previous release
goes back. Its state and status are in `~/.local/fivenines/updater/`, its
log in `~/.local/fivenines/updater.log`.

To install with automatic updates turned off, pass `--no-auto-update` to
`fivenines_setup_user.sh` or `fivenines_update_user.sh`. On an installed
host, as your user:

```bash
sh ~/.local/fivenines/fivenines_updater.sh --disable   # or --enable
sh ~/.local/fivenines/fivenines_updater.sh --status
sh ~/.local/fivenines/fivenines_updater.sh --update-now [X.Y.Z]
```

`--disable` writes `enabled=0` to `~/.local/fivenines/updater.conf`.
`fivenines_update_user.sh` installs through the updater too. The oldest
version the updater accepts works as above (`updater/min_version`), without
the daily read. An installation made before the updater is moved to this layout by its next
`fivenines_update_user.sh` run.

### User-Level Update (no sudo/root)

```bash
wget -T 3 -q -O fivenines_update_user.sh https://releases.fivenines.io/latest/fivenines_update_user.sh && bash fivenines_update_user.sh
```

### Windows Update

From an elevated PowerShell session (see [Windows Installation](#windows-installation)):

```powershell
iwr https://releases.fivenines.io/latest/fivenines_update.ps1 -OutFile update.ps1
.\update.ps1
```

#### Automatic updates (Windows)

The MSI also installs the Windows updater,
`%ProgramFiles%\fivenines-agent\fivenines_updater.ps1`, and a scheduled task,
`\Fivenines\fivenines-agent-updater`, that runs it as SYSTEM every 5 minutes
and a few minutes after each boot. As on Linux, the agent never downloads or
runs an update: it writes the version the fivenines server asks for to
`%ProgramData%\fivenines_agent\update_request`, and the updater does the
rest:

1. It downloads the release from releases.fivenines.io (GitHub as a
   fallback), or from [your own server](#reporting-to-your-own-fivenines-server)
   alone when the agent was installed for one, and checks the MSI against the release's signed `SHA256SUMS`
   and its signed `VERSION`. An MSI that carries an Authenticode signature
   must have a valid one, and once the installed release's MSI was signed,
   an unsigned one is refused. A release older than one this host already
   ran is refused, unless it ran here too and is still on disk. A release
   that failed here before is refused as well.
2. Before anything changes, it extracts the MSI (`msiexec /a`), runs the
   release's agent with `--version` and `--check-imports` (a check cut after
   2 minutes is `refused` / `check_timeout`, tried again later as on Linux),
   and asks the release's account step what it would do with the service
   account. An account whose password the operator manages
   (`SERVICEACCOUNTPASSWORD`) cannot be updated unattended: the updater has
   no password to pass, and leaves that host to
   `fivenines_update.ps1 -ServiceAccountPassword`.
   Before each download and each install step it also checks that every
   disk it writes to (the system drive, `%ProgramData%` and
   `%ProgramFiles%\fivenines-agent`, where the MSI installs the agent) keeps
   50 MB free once the release is on it. When one would not,
   it installs nothing, reports `failed` / `disk_space` (the host's disk,
   never held against the release) and tries again later: after 5 minutes,
   then twice as long each time, up to 6 hours.
3. It installs the MSI, which keeps the account, `TOKEN` and the service's
   configuration, and checks the service runs as the same account.
4. It waits for the new agent to collect and send metrics (at least 5
   minutes, 3 collection intervals). If the agent crashes, or the fivenines
   API rejects what it sends, it installs the previous release's MSI again,
   kept with its digest in `%ProgramData%\fivenines_updater\msi\`.

While an update is under way, a second task,
`\Fivenines\fivenines-agent-updater-recovery`, stands by with a copy of the
updater in `%ProgramData%\fivenines_updater`. If the machine stops while the
MSI is being replaced, this task finishes the update or installs the previous
release again, once the machine has been up for 15 minutes without a run of
the updater. It checks the kept MSI against that release's signed
`SHA256SUMS` first. The task and its copy are removed when the update ends,
and by an uninstall.

While you keep the agent's service stopped, no automatic update installs a
release or starts it again, unless one was interrupted halfway: the next run
finishes or undoes it, and starts the agent. An update asked for meanwhile is
installed within minutes of the service's next start.

What it did last is in `%ProgramData%\fivenines_updater\status`, which the
agent reports to the dashboard, and its log in
`%ProgramData%\fivenines_updater\updater.log`.

To install with automatic updates off, pass `-NoAutoUpdate` to
`fivenines_setup.ps1` or `fivenines_update.ps1`, or `AUTOUPDATE=0` to
`msiexec`. On an installed host, from an elevated PowerShell session:

```powershell
$updater = "$env:ProgramFiles\fivenines-agent\fivenines_updater.ps1"
# Turn automatic updates off (the host stays on the release it runs)
& $updater -Disable
# Turn them back on
& $updater -Enable
# What the updater did last
& $updater -Status
# Update now, to the latest release or to a given one
& $updater -UpdateNow [-Version X.Y.Z]
```

`-Disable` writes `AutoUpdate=0` under
`HKLM\SOFTWARE\Five-Nines.io\fivenines-agent`, the local veto: no request
from the server overrides it. `-UpdateNow` works with automatic updates off,
and also retries a release that failed before.

As on Linux, the updater keeps the oldest version it still accepts, as the
releases state it, in `%ProgramData%\fivenines_updater\min_version`, and
refuses an older one, except to put the previous release back when a new one
does not work. An older MSI can still be installed by hand
(`ALLOWDOWNGRADE=1`); the recorded version stays. An MSI from before
`MIN_VERSION`, installed over a folder named in `INSTALLFOLDER`, refuses the
`MIN_VERSION` file it finds there: leave `INSTALLFOLDER` out, or remove that
file first. To read the latest
release's `MIN_VERSION` once a day, without installing anything (off by
default, and independent of `-Disable`):

```powershell
& $updater -MinVersionRefresh on   # or off
```

## Remove

### Standard Removal (with sudo/root)

```bash
wget -T 3 -q -O fivenines_uninstall.sh https://releases.fivenines.io/latest/fivenines_uninstall.sh && sudo bash fivenines_uninstall.sh
```

The script must run as root and needs no `sudo` of its own: on a host
without sudo, run it from a root shell (`bash fivenines_uninstall.sh`). It
exits with an error when it could not remove the service, the configuration
directory (with the agent's token) or the `fivenines` account.

### User-Level Removal (no sudo/root)

```bash
wget -T 3 -q -O fivenines_uninstall_user.sh https://releases.fivenines.io/latest/fivenines_uninstall_user.sh && bash fivenines_uninstall_user.sh
```

It first ends an automatic update in progress (and refuses while an installer
runs on the installation), then stops only the agent run from its own
installation directory and removes only the crontab lines that start it (with
its path written as is, or under `~/` or `$HOME/`). It removes only the files
the installer, the updater and the agent write (the helper scripts, the agent
and its `releases/`, the updater with its state in `updater/`, the logs,
`TOKEN`, `MACHINE_ID` and the other state files, `.env`), then each
directory if nothing else is left in it: one that holds other files
(`FIVENINES_INSTALL_DIR=$HOME/bin`) is kept, and the script says what it still
holds. An installation made with
`FIVENINES_INSTALL_DIR` or `FIVENINES_CONFIG_DIR` needs the same values here:
without a `start.sh` where it looks, the script refuses rather than delete a
config directory whose agent it cannot find.

### Windows Removal

From an elevated PowerShell session:

```powershell
iwr https://releases.fivenines.io/latest/fivenines_uninstall.ps1 -OutFile uninstall.ps1
.\uninstall.ps1                 # add -KeepAccount to keep a pre-staged service account
```

The agent's configuration and logs stay in `%ProgramData%\fivenines_agent`,
with its token (`TOKEN`) and the machine's identity (`MACHINE_ID`): an agent
installed again on this machine is the same host. `msiexec /x` and Programs
and Features keep them too. To remove them, once the agent is uninstalled, run
from an elevated session:

```powershell
cmd /c "cd /d %ProgramData% && rmdir /s /q fivenines_agent"
```

## Debug

If you need to debug the agent collected data, you can run the following command:

```bash
# Standard installation
sudo -u fivenines /opt/fivenines/fivenines_agent --dry-run

# User-level installation (one installed before automatic updates:
# ~/.local/fivenines/fivenines-agent-linux-*/fivenines-agent-linux-* instead of current)
CONFIG_DIR=~/.config/fivenines_agent ~/.local/fivenines/current --dry-run

# UNRAID
/usr/local/bin/fivenines_agent --dry-run
```

On Windows, run the agent binary directly as a console app (the service itself
stays untouched):

```powershell
& "$env:ProgramFiles\fivenines-agent\fivenines-agent-windows-amd64.exe" --dry-run
```

### Public IP detection on a host with no IPv6

With `ipv6` enabled on a host that has no routable IPv6 address -- a container
on a v4-only bridge is the usual case -- the agent reports `ipv6: null` and
says why **once**, then stays quiet (agent version **1.18.1+**; earlier
versions retried the lookup and logged the failure every few minutes forever):

```
[ERROR] No routable IPv6 address on this host: skipping the IPv6 lookup for ip.fivenines.io
```

It checks the host's own interfaces before doing any network work, so there is
no DNS lookup and no connection attempt to fail. A v6 address configured later
is picked up within a few minutes, and the first failure of any *new* outage is
always reported at error level -- only the repeats are demoted to debug. Turn
the `ipv6` setting off for the host if you want the null gone too.

## Permissions

The agent runs as the `fivenines` user and automatically detects available monitoring capabilities at startup. Most metrics work without any special permissions.

> This section describes the **Linux** permission model. On Windows the
> installer provisions everything the agent needs (a dedicated low-privilege
> service account, a scoped WMI Storage delegation, and restrictive ACLs) with
> no manual steps -- see [Security model](#security-model).

### Full Monitoring (Recommended)

For full monitoring capabilities, add the following to `/etc/sudoers.d/fivenines`
(on UNRAID, to `/boot/config/fivenines-sudoers`: see [UNRAID](#unraid)):

```
Defaults:fivenines always_set_home
fivenines ALL=(ALL) NOPASSWD: /usr/sbin/smartctl
fivenines ALL=(ALL) NOPASSWD: /usr/sbin/nvme version
fivenines ALL=(ALL) NOPASSWD: /usr/sbin/nvme smart-log /dev/nvme[0-9] -o json, /usr/sbin/nvme smart-log /dev/nvme[1-9][0-9] -o json
fivenines ALL=(ALL) NOPASSWD: /sbin/mdadm --version
fivenines ALL=(ALL) NOPASSWD: /sbin/mdadm --detail /dev/md[0-9], /sbin/mdadm --detail /dev/md[0-9][0-9], /sbin/mdadm --detail /dev/md[0-9][0-9][0-9]
```

Optional, only if you monitor these features (fail2ban takes two lines, WireGuard one):

```
fivenines ALL=(ALL) NOPASSWD: /usr/bin/fail2ban-client version, /usr/bin/fail2ban-client status
fivenines ALL=(ALL) NOPASSWD: /usr/bin/fail2ban-client status *
fivenines ALL=(root) NOPASSWD:NOLOG_OUTPUT: /usr/bin/wg show all dump
```

Without `fail2ban-client status *`, the agent reads the fail2ban summary but
no jail.

The `Defaults` line gives the commands the account runs through sudo root's
`HOME`: `fail2ban-client` is a Python script, and where sudo keeps the
caller's `HOME` (Ubuntu before 19.10, or `env_keep += HOME`) Python would run
the files the account put in its own `~/.local` as root.

On an older RHEL/CentOS 7 whose `/etc/sudoers` still sets `Defaults
requiretty`, also add:

```
Defaults:fivenines !requiretty
```

requiretty makes sudo refuse every command run without a terminal, which is
how the agent runs them. sudo applies `Defaults` lines in the order it reads
them, so this works where requiretty is set before the `#includedir` line (as
that RHEL 7 file does), not where a file read after
`/etc/sudoers.d/fivenines` sets it again. Leave it out everywhere else, and
always under sudo-rs: sudo-rs has no requiretty, its `visudo` refuses the
line, and then saves nothing at all.

sudo opens a PAM session for each command, and PAM logs its start and its end:
three journal lines per command. The agent reads the disks and the RAID arrays
every 5 minutes, and a minute later what it could not read; fail2ban and
WireGuard every minute or two. To keep only the line that names the command
(sudo 1.8.7 or later, not sudo-rs):

```
Defaults:fivenines !pam_session
```

It covers every command the `fivenines` account runs through sudo, one you
allowed yourself included.

**sudo-rs** (Ubuntu's default sudo from 25.10, 26.04 LTS included; `sudo -V`
prints `sudo-rs <version>`) reads three of these rules differently:

- It matches no `[0-9]` class in a command's arguments. Releases 0.2.13 to
  0.2.15 accept the two `[0-9]` lines but compare them as written, so they
  never match and RAID and NVMe stop reporting; 0.2.16 and later refuse them.
  Leave them out and list each array and NVMe controller instead
  (`cat /proc/mdstat`, `ls /sys/class/nvme`), one more entry when a device
  appears.
- A lone `*` as the last argument means "any further arguments" (from
  0.2.13), so `fail2ban-client status *` works as it is.
- It has no I/O log, and its `visudo` refuses the `NOLOG_OUTPUT` tag: write
  the WireGuard rule without it.

For a host with arrays `md0` and `md127` and one NVMe controller:

```
Defaults:fivenines always_set_home
fivenines ALL=(ALL) NOPASSWD: /usr/sbin/smartctl
fivenines ALL=(ALL) NOPASSWD: /usr/sbin/nvme version, /usr/sbin/nvme smart-log /dev/nvme0 -o json
fivenines ALL=(ALL) NOPASSWD: /sbin/mdadm --version, /sbin/mdadm --detail /dev/md0, /sbin/mdadm --detail /dev/md127
fivenines ALL=(ALL) NOPASSWD: /usr/bin/fail2ban-client version, /usr/bin/fail2ban-client status
fivenines ALL=(ALL) NOPASSWD: /usr/bin/fail2ban-client status *
fivenines ALL=(root) NOPASSWD: /usr/bin/wg show all dump
```

sudo-rs's `visudo` saves nothing when one line of the file is refused, so
check it with `sudo visudo -cf /etc/sudoers.d/fivenines`.
`--with-sudoers` (below) detects sudo-rs and writes these rules itself.

The mdadm and fail2ban rules name the commands the agent runs, and nothing
else: a rule for the bare command would let the account run code as root
(`mdadm --monitor --program`, `fail2ban-client set <jail> action ...`). sudo
matches a `*` across argument boundaries, which is why the mdadm rule spells
`/dev/md[0-9]` out three times instead of `--detail *`: that would also match
`--detail /dev/md0 --stop /dev/md1`. It covers `md0` to `md999`, the kernel's
names; an array the kernel names otherwise (`CREATE names=yes` in
`mdadm.conf`) needs its own `--detail /dev/<name>` entry.

The nvme rule matters on a host with NVMe drives and `nvme-cli` installed:
smartctl gives the agent each drive's identity and health verdict, while the
wear, temperature, spare capacity, media errors and data written come from
`nvme smart-log`. It names the two commands the agent runs, and nothing else:
a rule for the bare command would let the account format, erase or reflash a
drive. It covers `/dev/nvme0` to `/dev/nvme99`, the controllers smartctl
lists. A drive in a USB enclosure is read through smartctl only: nvme-cli
cannot reach it behind the bridge, so the agent never runs it there.

For a SATA or SAS drive `smartctl --scan` lists, one `smartctl -i -A -H -l
ssd` gives the agent its health verdict and, when the drive reports them, its
temperature and, for an SSD, its wear. A SATA drive gives them as its
overall-health self-assessment, its temperature attribute and its Device
Statistics endurance indicator (else a vendor wear attribute). A SAS (SCSI)
drive gives them in its own words:

- the verdict from `SMART Health Status:`. `OK` is reported as `PASSED`.
  Any other status is an informational exception the drive raised, which
  smartctl counts as a failing drive. Only a failure the drive predicts
  (`Failure prediction threshold exceeded`, `Media impending failure
  endurance limit met`...) is reported as `FAILED` and raises the Disk Health
  (SMART) alert. Every other status is reported as `WARNING`, which does not
  raise it: a warning (`Warning - specified temperature exceeded`, `Warning -
  background self-test failed`, `Warning - enclosure degraded`...) and the
  test exception an operator can ask the drive for (`Failure prediction
  threshold exceeded (false)`);
- the temperature from `Current Drive Temperature:` (`0 C`, which smartctl
  prints for a device that reports no temperature, such as a virtual disk, is
  not reported);
- an SSD's wear from `Percentage used endurance indicator:` (`SS Media used
  endurance indicator:` on smartctl 6.2), the percentage of its rated
  endurance used, which passes 100 on a drive past it.

A drive behind a MegaRAID controller (Broadcom / LSI MegaRAID, Dell PERC
and others) is read too: `smartctl --scan` lists it as
`/dev/bus/0 -d megaraid,8`, and the agent reads it with that `-d` option
and reports it as `bus0-megaraid8` (the command that reads it by hand is
`smartctl -a -d megaraid,8 /dev/bus/0`). A SAS drive behind it gives the SAS
verdict above, a SATA drive the SATA one. The smartctl rule above covers
it, and so does a `smartctl *` rule.
The controller's own virtual disks (`/dev/sda` on a PERC) have no SMART data
of their own and are still listed with none. A drive the controller passes
through to the system (JBOD, non-RAID, HBA mode), which `smartctl --scan`
lists twice, as `/dev/sdb` and behind the controller, is reported once,
under its `/dev/sdX` name, with the worse of the two reads' verdicts
([#385](https://github.com/Five-Nines-io/fivenines_agent/issues/385)).
It is reported under both names until the agent has proven them one drive
(the same world wide name or serial number, with every drive on that
controller read in the same collection), and again after a restart until it
is proven anew.
After listing the drives, the agent spends at most 30 seconds a collection
reading them, whatever their number; a drive it had no time to read, or whose
read failed, is reported without a verdict, so fivenines keeps the last one
it received. Each read of the drives starts with the next one, so every
drive is read first, with its full time, once every as many reads as there
are drives.

An earlier version of this README gave the bare `/sbin/mdadm` and
`/usr/bin/fail2ban-client` rules, and the fivenines settings page
`mdadm *`, `fail2ban-client *` and `nvme *`: if your sudoers files still have
one, replace it with the rules above. The agent works with such a rule, but
while sudo still lists one for the `fivenines` account the setup and update
scripts recommend narrowing it, after their completion banner: one line per
rule, naming the local sudoers file that holds it when there is one, then the
fix for that host. On UNRAID, remove it from
`/boot/config/fivenines-sudoers` or `/boot/config/go`, wherever you keep it,
then run the line you added to `/boot/config/go` once more (see
[UNRAID](#unraid)), so the copy in `/etc/sudoers.d/fivenines` loses it too.

The WireGuard rule pins the **exact command**, on purpose: `sudo` matches the
full argument list, so this grants one read-only dump and denies `wg set` and
everything else. Do not add a wildcard, and keep the arguments verbatim -- a
rule for `/usr/bin/wg` alone would hand over the ability to reconfigure
tunnels, and a rule with different arguments is simply not matched (the agent
then reports a collection failure, never an empty peer list).

`NOLOG_OUTPUT` matters only if your sudoers enables I/O logging
(`Defaults log_output`, common in audited environments): `wg show all dump`
prints the interface private key and every peer's preshared key, and sudo's
I/O log would capture that output to disk before the agent ever sees it. The
agent itself never stores or transmits those keys. Keep the tag even if you do
not log I/O today -- it costs nothing and survives someone enabling it later.
(Needs sudo 1.8.7+, which every supported distribution ships. sudo-rs has no
I/O log and refuses the tag; see above.)

The installer can write these rules for you, with `--with-sudoers` on
`fivenines_setup.sh` (a new installation, or a move with `--from-user`) or on
`fivenines_update.sh` (an existing installation):

```bash
wget -T 3 -q -O fivenines_update.sh https://releases.fivenines.io/latest/fivenines_update.sh && sudo bash fivenines_update.sh --with-sudoers
```

It writes `/etc/sudoers.d/fivenines` with the rules above, plus the
`!requiretty` line (requiretty can come from an included file or LDAP; the line
does nothing where it is not set) and the `!pam_session` line under sudo, for
each of
smartctl, nvme, mdadm, fail2ban-client and wg installed on the host, naming the
path sudo itself runs: the first one found in this host's `secure_path`, as
`sudo -V` reports it (on RHEL-family hosts `/sbin:/bin:/usr/sbin:/usr/bin`,
with no `/usr/local`), or in `/usr/local/sbin`, `/usr/local/bin`, `/usr/sbin`,
`/usr/bin`, `/sbin`, `/bin` when sudo reports none; and only for a tool that
only root can change: the file, every directory above it, and every symbolic
link on the way and its target, root's and writable by no one else. The mdadm and
nvme rules also get one exact entry for each array `/proc/mdstat` lists,
whatever its name (`md0`, `md_d0`, `CREATE names=yes`), and for each
controller `/sys/class/nvme` lists, on the line without patterns. An array
created later needs the command run again when its name is not
`md0`-`md999`, and under sudo-rs whatever its name, as does a controller
under sudo-rs; otherwise the agent's read of it is refused, which on Debian
and Ubuntu mails root, and that array is not reported (the others still are). Under sudo-rs it writes neither of these two lines and no `[0-9]` line (the exact
entries above are all sudo-rs can match), keeps `fail2ban-client status *`,
and writes the WireGuard rule without `NOLOG_OUTPUT` when its `visudo`
refuses the tag; under sudo a refused tag means no WireGuard rule, never one
without it. Each line is checked with the host's `visudo` on its own, and one
it rejects is left out with a warning rather than written. A `/etc/sudoers.d/fivenines` you wrote
yourself is never touched: the installer marks its own with a first comment
line, and `fivenines_uninstall.sh` removes only a marked one. Each
`--with-sudoers` run rewrites a marked file, and removes it when none of the
five tools may get a rule any more. smartctl is the
one tool left without an argument list: the agent's options and devices vary
by drive. It runs no command and writes no file, but the rule lets the account
change a drive's settings (`smartctl -s`, `--set`, or start a self-test with
`-t`).

Check the binary paths on your distribution and adjust if needed
(`command -v wg`, `command -v smartctl`); `wg` is `/usr/bin/wg` on
Debian/Ubuntu, RHEL-family and Alpine. Confirm the path you use is root-owned
and in a root-only directory -- a rule pointing at a group-writable location
(some hand-rolled `/usr/local/bin` setups) would let anyone who can write there
run their own code as root. Note that `sudo` itself must be installed -- Alpine
does not ship it by default.

> **Mail to root.** The stock `/etc/sudoers` of Debian and Ubuntu sets
> `Defaults mail_badpass`: every `sudo` call that sudo refuses for an account
> it knows mails root a "SECURITY information" message. The agent first asks
> whether the account may use sudo without a password at all (`sudo -n -v`,
> or `sudo -n -l` for a member of the `sudo` or `wheel` group), then
> `sudo -n -l <command>` before running a command: for an account with a
> NOPASSWD rule, as above, or with no sudo rule at all, none of these needs a
> password and nothing mails. It remembers every refusal, across restarts, and
> asks again only once `/etc/sudoers`, `/etc/sudoers.d` or `/etc/group`
> changes (on RHEL, whose `/etc/sudoers.d` the agent cannot list, editing an
> existing file in place does not count: save it with `visudo` or recheck),
> the agent restarts with other groups, the permissions are rechecked
> (`SIGHUP` or the dashboard), or -- for a feature you enabled -- a day has
> passed. Rules that come from LDAP or sssd show only at a recheck or that
> daily retry, so an agent that asked before sssd answered at boot waits for
> one of them.
>
> The one mail left: an account whose sudo rules all need a password (a user
> installation run by a member of the `sudo` group), on a sudo older than
> 1.9.16p1 (Ubuntu 24.04 and older, Debian 12), gets one when the agent first
> asks (two if the account is in neither the `sudo` nor the `wheel` group)
> -- and again once a day while one of the SMART, RAID, fail2ban or
> WireGuard features is enabled -- as sudo mails every refusal there. The
> cure is the NOPASSWD rules above, after which nothing mails. Short of that,
> `sudo visudo -f /etc/sudoers.d/fivenines-nomail` with the line
> `Defaults:fivenines !mail_badpass` (naming the account the agent runs as)
> stops those mails, and those of agents before this change, but also every
> mail about a mistyped password for that account: keep it to a dedicated
> service account, never a person's.

> **Upgrading from an agent older than 1.17.6?** The WireGuard rule is new in
> **1.17.6**. Before that release the packaged systemd unit granted
> `AmbientCapabilities=CAP_NET_ADMIN` to the whole agent process; it no longer
> grants any capability. If you monitor WireGuard, add the rule above -- until
> you do, WireGuard reports a collection failure (your existing peers and
> incidents are preserved, but no new peer data arrives). Nothing to do on
> hosts that do not monitor WireGuard.

### Limited Monitoring (No Sudo)

The agent works without sudo, but these features will be unavailable (this is also the default behavior for the Synology DSM 7 `sc-fivenines-agent` package):

| Feature | Requirement |
|---------|-------------|
| SMART disk health | `sudo smartctl` |
| RAID array status | `sudo mdadm` |
| Fail2ban status | `sudo fail2ban-client` |
| Docker containers | `docker` group membership |
| QEMU/KVM VMs | `libvirt` group membership for the default `qemu:///system` URI; a `qemu:///session` URI instead needs that user's own session daemon already running (the agent never auto-spawns it) |
| ZFS pools | ZFS delegation or permissions |
| NVIDIA GPU metrics | NVIDIA driver + pynvml library |
| SNMP device polling | `net-snmp` tools (`snmpget`, `snmpbulkwalk`); on Windows, Cygwin's `net-snmp-utils` on the system `Path` (see [SNMP Network Device Monitoring](#snmp-network-device-monitoring)) |
| Ping checks from the agent | `net.ipv4.ping_group_range` covering the agent's group, or a `ping` command it may run; nothing on Windows (see [Ping and TCP Checks From an Agent](#ping-and-tcp-checks-from-an-agent)) |
| systemd unit metrics | `systemd` init system (`systemctl`; `journalctl` only for failure journal tails) |
| systemd failure journal tails | journal read access: the bundled service unit grants `SupplementaryGroups=systemd-journal`; for user installs add your user to the `systemd-journal` group (tails degrade to empty without it) |
| Log monitoring (journald capture + signals + log lines) | journal read access (`systemd-journal` group) |
| WireGuard peer health | `sudo wg show all dump` -- one exact-argv sudoers rule, no capability granted to the agent itself (agent version **1.17.6+**) |
| OpenVPN instance + client health | a readable **management unix socket** per instance: two config lines (`management <path> unix` + `management-client-group <group>`) and a restart, no sudo (agent version **1.18.0+**) |
| Tailscale node state | `tailscale` CLI on `PATH` + a reachable `tailscaled` (no extra privilege) |
| Ubuntu Pro entitlement | `pro` CLI on `PATH` (ubuntu-advantage-tools), or a readable `/var/lib/ubuntu-advantage/status.json` (no extra privilege) |
| Per-unit cgroup metrics | cgroup v1 or v2 mounted at `/sys/fs/cgroup` |
| Ceph cluster status | `ceph` CLI + read-only cephx keyring (no sudo) |
| Docker image vulnerability scanning | same Docker socket as container metrics (no extra privilege) |
| HAProxy stats socket | read access to the socket (e.g. `/run/haproxy/admin.sock`); the HTTP CSV endpoint needs none |
| Windows disk health | WMI `root\Microsoft\Windows\Storage` read access (delegated by the MSI); reliability counters (temperature, wear) need an administrator account |
| Windows services | Service Control Manager connect + enumerate access; a service whose security settings deny the account the status read is left out of the list |
| Windows software inventory | `HKLM\...\Uninstall` registry read access |
| Windows Update state | the Windows Update registry keys, the `Microsoft.Update.AutoUpdate` and `Microsoft.Update.SystemInfo` COM objects, the `wuauserv` service's start type (Service Control Manager), the WindowsUpdateClient Operational log, that provider's entries in the System log and WMI `Win32_QuickFixEngineering` (all readable by the service account) |

### Capabilities by Permission Level

**Always Available (no special permissions):**
- CPU usage and model
- Memory and swap usage
- Load average
- Disk I/O statistics, plus on Linux what each block device is stacked on
  (`/sys/block/<dev>/slaves/`; for an NVMe native-multipath head, its path
  disks, from `multipath/` on Linux 6.15+ or the kernel's `nvme{S}c{C}n{H}`
  naming before that) and which rows are partitions, so an mdraid, LVM/LUKS,
  bcache or multipath host's total I/O is what its physical disks did, not
  every layer added on top (agent version **1.20.0+**, collected once the
  dashboard enables it)
- Network I/O statistics, per interface: byte/packet/error/drop counters plus
  interface type (bridge / physical / virtual), link speed from
  `/sys/class/net/<if>/speed`, and bridge member count, so the dashboard can
  compute per-interface saturation (agent version **1.11.6+**)
- The machine's own network interfaces, once a minute when the dashboard asks
  for them: name, addresses (private and public), MAC, state, speed, MTU, and
  which one carries the default route. Those of containers, pods and VMs are
  only counted
- Disk partition usage
- Open file handles (kernel handle count on Windows)
- Listening ports
- Process list (own user's processes)
- Installed packages (dpkg / rpm / apk / pacman / synopkg, or the Windows
  Uninstall registry). On Debian/Ubuntu, only packages whose files are
  actually on disk are reported: one removed with `apt remove` rather than
  `apt purge` keeps its name and version in dpkg's database forever and used
  to be scanned as if it were still installed -- on one Ubuntu 24.04 host,
  eleven removed kernel ABIs accounted for about 94% of the vulnerabilities
  reported, and no amount of `apt autoremove --purge` could clear them (agent
  version **1.17.2+**). A Debian/Ubuntu binary versioned unlike the source it
  was built from (Debian 13's `libldb2` `2:2.11.0+samba4.22.11...`, built from
  `samba` `2:4.22.11...`; an epoch-1 `bsdutils` from `util-linux`; a binNMU's
  `+bN`) is reported with that source and its version, read from dpkg's
  `Source:` field, because security advisories name the source and its
  versions
- APT state on Debian, Ubuntu and Proxmox VE (collected once the dashboard
  enables it): the repositories apt is configured with and whether each one's
  index is there and fresh, held packages, a pending reboot (including a newer
  installed kernel of the running kernel's flavour: a newer `-rt-amd64` or
  `-lowlatency` kernel says nothing about a host running `-amd64` or
  `-generic`), on Proxmox VE a failing nightly
  `pveupdate`, and what is pending: the upgrades `apt-get dist-upgrade` would
  install and from which repository, the packages it keeps back, the phased
  updates it defers, and each package's installed and candidate versions;
  and every package change dpkg made (install, upgrade, downgrade, reinstall,
  remove, purge), timed and grouped by apt command, from `/var/log/dpkg.log`
  and its rotated files (the last 7 days on the first read; apt's
  `history.log`, which names who ran what, is never read).
  Read hourly as the agent's own user through `apt-get indextargets`,
  `apt-get -s dist-upgrade` (a simulation that never takes apt's lock), `apt-cache policy`, `dpkg-query`
  and the files apt and dpkg already keep: no sudo, no `apt-get update`,
  and the agent writes nothing outside its own configuration directory, where
  it keeps where it stopped reading dpkg's log (`dpkg_log_cursor`;
  deleting it only makes the next read send the last 7 days again, which
  fivenines recognises) (an agent running as root lets apt refresh its
  own stale package caches, `/var/cache/apt/*.bin`, as any `apt-cache` run
  does; the system installation runs as the `fivenines` account). The two
  pending reads take about 2.5 s an hour on a 1 vCPU host with 700 packages
  (5 s at half a vCPU), measured cold. It never sends the URL
  or the credential a source is configured with, only its host (its scheme
  without one), its suite and components when they are words, a release's path
  (`bookworm/updates`) or a distribution's own (`main/debian-installer`), and a
  hash of its path; a short mark stands for any other suite, unless it is a
  flat repository's folder made of plain words, releases or CRAN's names. It
  also sends what the repository's own release file says of it: its origin,
  label, suite and codename, as that file writes them, and its dates. Every 6
  hours the agent also asks each repository whether its index changed (a
  conditional GET of the same `InRelease` (or `Release`) file apt fetches,
  through apt's own proxy, never with a credential, at most 64 repositories,
  10 s each, following a redirect only to the repository's own host and
  port); for this inventory, that is its only request to anything but
  fivenines. To turn these
  checks off, add `APT_REPOSITORY_CHECKS=off` to the agent's `.env`
  (`/etc/fivenines_agent/.env`, or `~/.config/fivenines_agent/.env` for a
  user-level installation) and restart it; the dashboard then shows those
  repositories as not verified.
- Package state on Alpine (apk 2.14 and 3; collected once the dashboard
  enables it): the repositories apk is configured with and the date of each
  one's index on the machine, the updates `apk upgrade` would install and
  those held back (with the version `/etc/apk/world` holds them at), every
  installed package with those no configured repository offers, and a pending
  reboot (the running kernel against the one its package installed). Read
  hourly as the agent's own user, from the files apk keeps and
  `apk --version`, `apk version -l '<'`, `apk upgrade --simulate` and
  `apk policy`: no sudo, no `apk update`, nothing downloaded and nothing
  changed. The three lists are asked only when every repository has its index
  on the machine, since apk 3 would download a missing one. It never sends a
  repository URL, a path or a credential: a repository is named by its host,
  its tag, its branch and name when they are Alpine's own (`v3.22`, `main`)
  and a hash. Every 6 hours the agent also asks each HTTPS repository for the
  date of its index (one `HEAD`, never a credential, 10 s each, at most 64
  repositories, following a redirect only to the same host over HTTPS). The
  same `APT_REPOSITORY_CHECKS=off` setting above turns these checks off too.
  Once the dashboard asks for that too, the agent keeps the installed list it
  read in its configuration directory (`apk_events_state`) and sends what
  changed since: each package installed, removed, upgraded or downgraded, with
  its versions and when. The time is exact when apk 3's own log has the change;
  otherwise it is given as between two reads. A package added and removed
  between two reads is not seen. Nothing else of the log is sent, its command
  lines least of all. Deleting the file starts the history again.
- DNF state on Red Hat-like systems (RHEL 8+, Rocky, Alma, Oracle Linux,
  CentOS Stream, Fedora, Amazon Linux 2023; collected once the dashboard
  enables it): the repositories dnf is configured with and when each one's
  metadata was last refreshed, the refresh failures dnf logged for them,
  the packages excluded or version-locked, and a pending reboot (a newer
  kernel than the running one, or a core package updated since boot:
  `kernel`, `kernel-rt`, `glibc`, `linux-firmware`, `systemd`, `dbus`,
  `dbus-broker`, `dbus-daemon`, `microcode_ctl`, and any package listed in
  `/etc/dnf/plugins/needs-restarting.d/*.conf`, dnf's own
  `needs-restarting` rule). Read hourly as the agent's own user through
  `dnf -C` (or `dnf5 -C`: from dnf's cache only, never a refresh), `rpm -q`,
  `systemctl show` (dnf's makecache timer, the boot time) and the files dnf
  already keeps: no sudo, no `dnf makecache`, and the agent never changes
  dnf's own state or cache (dnf5 runs with a private temporary home,
  removed after each read; dnf 4, run as a user other than root, keeps its
  own log files in a per-user directory under `/var/tmp`, `dnf-<user>-*`,
  which the system installation's service keeps private). It never sends a
  repository URL or credential: a repository is named by its id when that is
  one the agent knows (main ones of the distributions such as `baseos`,
  Oracle's repositories of one update such as `ol8_u5_baseos_base`, those a
  vendor publishes in its `.repo` file such as `docker-ce-stable`, a COPR
  project's) and by a short mark in its place otherwise; by its name; by its
  host and by a hash of its source. A name that looks like a URL or a
  credential, that a tool made, that holds the repository's id when the agent
  does not send it, or that is 128 characters or longer is replaced: by the id
  when the agent knows it, else by the host, or by the scheme without one.
  Every 6 hours the agent
  also fetches each repository's metalink or `repomd.xml` over
  HTTPS (the file dnf itself fetches, through dnf's own proxy, never with a
  credential, at most 64 repositories, 10 s each, following a redirect only to
  the same host over HTTPS) to tell whether its local copy is current. The
  same `APT_REPOSITORY_CHECKS=off` setting above turns these checks off
  too. Once the dashboard asks for it, the same hourly read also lists the
  updates dnf would install, each with the advisories that offer it
  (`dnf -C check-update` and `dnf -C updateinfo list --updates`, or dnf5's
  `check-upgrade`, `advisory list` and `list --obsoletes --json`), the
  updates an exclude or a version lock holds back (the same reads with them
  lifted, dnf5's `list --obsoletes --json` included, only where one is
  set), and every installed package (`rpm -qa`) with those no enabled
  repository offers (`dnf -C list --extras`): every installed package and
  each update dnf offers or withholds, by name, architecture and version,
  with a hash standing for each repository and each advisory's id, type and
  severity; never a URL, a credential or a raw log line.
  Once the dashboard asks for that too, the same read also lists every
  package change dnf made (install, upgrade, downgrade, reinstall, remove),
  timed and grouped by dnf run: on dnf 4 from `/var/log/dnf.rpm.log` and
  its rotated files, on dnf5 from `dnf5 -C history list --json` and
  `history info --json` (the last 7 days on the first read). Each change is
  sent as its package name, architecture, old and new versions, its time,
  its run's start and a key; never a user, a command line, a comment, a
  repository or a raw log line (a scriptlet's output, which dnf writes into
  its log, included). Only changes made through dnf are seen: an `rpm -i`
  or `rpm -U` outside dnf is not, nor PackageKit when its backend writes
  neither dnf log. The agent keeps where it stopped reading in its
  configuration directory (`dnf_events_cursor`; deleting it only makes the
  next read send the last 7 days again, which fivenines recognises).
  Limits: a dnf command started while another one's transaction runs can
  split that transaction's grouping in two, and the dnf runs started within
  the hour after a dnf killed mid-upgrade logged its last change are
  grouped with the killed one
  (merged, not split; no change lost or repeated in either case); a
  change is sent 2 minutes after dnf logged it at the earliest, so a
  package whose install scriptlet fails more than 2 minutes after dnf
  logged its install is sent as installed, and an
  upgrade whose dnf was killed before it logged the version it replaced is
  sent without that version once dnf has logged no change for an hour (an
  upgrade that runs for hours is waited for while it logs); on dnf5, a transaction that
  ended in error is sent only for the packages rpm shows it installed
  (still installed at the read, at the version it installed), never for
  what it removed, and not at all when it is dated more than an hour ahead
  of the agent's clock (the clock was moved back); dnf 4's log is read at its default path only: where
  `/etc/dnf/dnf.conf` sets `logdir` elsewhere, or cannot be read by the
  agent's user, the change history is sent as unknown and the configured
  path is never followed; a dnf 4 still running when another dnf rotates
  the log may go on writing to the rotated file, and what it writes there
  once the agent has moved on to the new log is not read (and if it keeps
  that file open across two rotations, the lines of the newer rotated
  file can be skipped too, since the rotated files are read in the order
  they were last written); when the clock
  was moved back by less than an hour and the agent then loses its place
  (a log rotated by compression, a dnf5 history rebuilt), the changes
  dated before where it had stopped are not read; changes are dated to
  the second, so two dnf5 runs started in the same second are grouped as
  one run, and the same change made twice in one second (the same package
  reinstalled twice, or installed, removed and installed again), on dnf 4
  as on dnf5, is sent once, while a retry installing a package in the
  very second a failed dnf5 transaction ended is sent for both; reading dnf 4's log is bounded by its size
  (64 MiB a file, 64 rotated files), not by a time limit (the read's 60
  seconds bound only the commands it runs), and so is the memory the read
  uses: a dnf run's changes are held until its end, whatever the cap of
  5,000 changes a message; no change older than 7 days is ever sent, so
  when more than 5,000 changes fall in that window, those within 10
  minutes of its edge age out before the next read and are not sent; and
  an upgrade sent without its old version, whose dnf then logs that
  version, can be sent a second time with it after the agent loses its
  place in the log (one extra row).
  dnf is not read when the agent runs as root.
- yum state on Amazon Linux 2 and on RHEL, CentOS, Oracle Linux and
  Scientific Linux 7 (collected once the dashboard enables it): the
  repositories yum is configured with and when each one's metadata was
  last confirmed (yum's own cookie file in its cache), the subscription
  state on RHEL 7, and a pending reboot (a newer kernel than the running
  one, or one of the packages yum-utils' `needs-restarting -r` lists
  installed since boot: `kernel`, `kernel-rt`, `glibc`, `linux-firmware`,
  `systemd`, `udev`, `openssl-libs`, `gnutls`, `dbus`). No list of pending
  updates, no advisories and no change history on these releases. Read
  hourly as the agent's own user through one
  `yum -C repolist -v enabled` (from yum's cache only, never a refresh,
  and no per-user cache copy under `/var/tmp`), `rpm -q` and the files yum
  already keeps: no sudo, no `yum makecache`, and never as root. A
  repository is named as for dnf above (id, name, host, a hash of its
  source), and the same 6-hourly HTTPS check, which the same setting turns
  off, fetches its metalink, `repomd.xml` or, for a repository with only a
  mirror list, that list over HTTPS and then the first HTTPS mirror's
  `repomd.xml`.

**May Work Without Sudo/Root:**
- Hardware temperatures (depends on `/sys/class/hwmon` permissions, or
  `/sys/class/thermal` on a machine whose hwmon has no temperature)
- Fan speeds (depends on `/sys/class/hwmon` permissions)
- NVIDIA GPU metrics (requires NVIDIA driver and pynvml library)

**Requires Group Membership:**
- Docker: Add `fivenines` user to `docker` group
  ```bash
  sudo usermod -aG docker fivenines
  ```
- QEMU/libvirt: Add `fivenines` user to `libvirt` group
  ```bash
  sudo usermod -aG libvirt fivenines
  ```
  The connection URI is also checked against an agent-side allowlist before the
  agent connects -- see [QEMU/KVM VM Monitoring](#qemukvm-vm-monitoring).
- OpenVPN: two lines in each instance's config rather than a group you add the
  agent to, plus -- on RHEL-family only -- membership of the `openvpn` group so
  the agent can traverse the runtime directory. See
  [VPN Monitoring](#vpn-monitoring-wireguard--openvpn--tailscale).

**Requires Sudo Configuration:**
- SMART storage health monitoring
- RAID (mdadm) array monitoring
- Fail2ban jail status
- WireGuard peer health (one exact-argv rule: `wg show all dump`)

### Rootless Docker

This section covers how the agent reaches the Docker socket. For what it
collects once it gets there, see [Docker Monitoring](#docker-monitoring).

Two setups get called "non-root Docker", and they are not the same:

- **Agent as a non-root user (`User=fivenines`) talking to a root daemon** via
  `/var/run/docker.sock` works out of the box once `fivenines` is in the
  `docker` group (see above). This is the common case and needs no extra
  privilege for
  [image vulnerability scanning](#image-vulnerability-scanning) either -- it uses
  the same socket.
- **Rootless Docker** (the daemon itself runs as an unprivileged user, with its
  socket at `$XDG_RUNTIME_DIR/docker.sock`, e.g. `/run/user/1000/docker.sock`)
  needs the agent pointed at that socket, because the daemon's on-disk layers
  are owned by subordinate UIDs (`/etc/subuid`, 100000+) that a process outside
  the user namespace cannot read at all. The archive API is the only way in, and
  it works only against the daemon's own socket.

The agent resolves the Docker socket in this order, and both the collector and
the capability probe follow it:

1. the socket URL configured for this host in the fivenines UI (sent as
   `docker.socket_url` in the agent config),
2. the `DOCKER_HOST` environment variable,
3. `/var/run/docker.sock`,
4. `$XDG_RUNTIME_DIR/docker.sock` (rootless).

To monitor a rootless daemon, use **one** of:

1. **Point the service at the rootless socket** with a systemd drop-in
   (`sudo systemctl edit fivenines-agent`):
   ```ini
   [Service]
   Environment=DOCKER_HOST=unix:///run/user/1000/docker.sock
   ```
   Replace `1000` with the rootless daemon's UID. Note that `/run/user/<uid>`
   is mode `0700` and owned by that UID, so the `fivenines` user generally
   **cannot** reach another user's rootless socket -- run the agent as that user
   instead (option 2) unless you have explicitly widened the permissions.
2. **Run the agent as the rootless user**, so `XDG_RUNTIME_DIR` is set and
   `/run/user/<uid>/docker.sock` resolves via step 4 above (no `DOCKER_HOST`
   needed).

The agent will **not** auto-discover another user's rootless socket: `/run/user/<uid>`
is `0700` by design, and reaching into it would be wrong. If the socket is not
reachable, the capabilities banner reports the exact path it tried.

> **User-install trap:** `fivenines_setup_user.sh` starts the agent from an
> `@reboot` cron job, where `XDG_RUNTIME_DIR` is typically unset. `docker.from_env()`
> then works in an interactive shell but fails under cron -- a classic rootless
> false negative. Set `DOCKER_HOST` explicitly (option 1) for cron-launched
> user installs.

### Refreshing Capabilities After Permission Changes

The agent automatically re-probes capabilities every 5 minutes. After a permission change you can ask for it sooner. A restart does it at once, except for what sudo refused (see below). `SIGHUP` does it at the start of the agent's next round, once the round under way and its wait are over (within a minute or so at the default interval):

```bash
# Send SIGHUP to refresh capabilities at the next round, without restart
sudo kill -HUP $(pgrep -f fivenines_agent)

# Or restart the service
sudo systemctl restart fivenines-agent
```

Either one also releases the Proxmox Backup Server reads the agent holds after
a timeout (see Proxmox Backup Server Monitoring): if a datastore on that PBS is
still broken, repair it first, or each release sends the stuck request again.

A restart alone does not make the agent ask sudo again about a command sudo
refused: it keeps those refusals across restarts (see **Mail to root** under
[Full Monitoring](#full-monitoring-recommended)). After a sudo change the agent
cannot see -- a rule from LDAP or sssd, or on RHEL a file in `/etc/sudoers.d`
edited in place rather than saved with `visudo` -- send `SIGHUP` instead.

### Viewing Available Capabilities

When the agent starts, it displays a banner showing which features are available:

```
============================================================
  Fivenines Agent - Capabilities Detection
============================================================

  Core Metrics:
    [+] Cpu
    [+] Memory
    [+] Load Average
    [+] Io
    [+] Network
    [+] Partitions
    [+] File Handles
    [+] Ports
    [+] Processes

  Hardware Sensors:
    [+] Temperatures
    [-] Fans (no accessible sensors)
    [-] Nvidia Gpu (requires NVIDIA driver)

  Storage:
    [-] Smart Storage (requires sudo smartctl)
    [-] Raid Storage (requires sudo mdadm)
    [-] Zfs (requires zfs permissions)
    [-] Ceph (requires ceph CLI + client keyring)

  Services:
    [+] Docker
    [-] Qemu (requires libvirt group)
    [+] Proxmox
    [+] Systemd
    [+] Cgroup v2

  Security:
    [-] Fail2Ban (requires sudo fail2ban-client)
    [+] Packages

  Networking:
    [+] Icmp Ping
    [+] Snmp
    [-] Wireguard (requires sudo wg show all dump)
    [-] Openvpn (requires management <path> unix + management-client-group <agent group> on each instance)

  Logs:
    [+] Journald

  [!] Some features unavailable. See: https://docs.fivenines.io/agent/permissions

============================================================
```

Windows reports a Windows-shaped capability set rather than Linux keys marked
unavailable -- no load average, and native groups instead of the Linux
storage, services and security ones:

```
  Core Metrics:
    [+] Cpu
    [+] Memory
    [+] Io
    [+] Network
    [+] Partitions
    [+] File Handles
    [+] Ports
    [+] Processes

  Hardware Sensors:
    [-] Temperatures (no accessible sensors)
    [-] Fans (no accessible sensors)
    [-] Nvidia Gpu (requires NVIDIA driver)

  Storage:
    [+] Disk Health

  Services:
    [+] Windows Services

  Networking:
    [+] Icmp Ping

  Inventory:
    [+] Software Inventory
    [+] Windows Update
```

## Security evidence

These are automated checks and release metadata a security team can inspect
directly. They are evidence, not a guarantee. None of them is an audit or a
certification, and a clean result means the tools found nothing, not that
there is nothing to find.

| Check | What it covers | Latest results |
|-------|----------------|----------------|
| CodeQL | Static analysis of the agent's Python code and of the CI workflows, with the `security-extended` queries. Runs on every pull request, every push to `main` and weekly. A run **fails** if it finds anything and lists each result in its run summary, because GitHub shows code scanning alerts only to maintainers. On a pull request it reports only results in the lines the pull request changes; the runs on `main` and the weekly run cover the whole codebase. | [CodeQL runs](https://github.com/Five-Nines-io/fivenines_agent/actions/workflows/codeql.yml?query=branch%3Amain) |
| Bandit | Python security lint of the shipped code. Fails on any finding that is not suppressed under the [policy](CONTRIBUTING.md#findings-and-suppressions). Each run's summary lists every suppression with its reason. | [Bandit runs](https://github.com/Five-Nines-io/fivenines_agent/actions/workflows/bandit.yml?query=branch%3Amain) |
| OpenSSF Scorecard | Repository and supply-chain practices (pinned dependencies, workflow token permissions, branch protection, code review, signed releases and more), each scored 0-10 with the reason. Runs weekly and on every push to `main`. | [scorecard.dev](https://scorecard.dev/viewer/?uri=github.com/Five-Nines-io/fivenines_agent) |
| Dependabot | Security updates for the Python lockfile (`poetry.lock`, which every release build installs from) and for the pinned GitHub Actions, and version updates for the container base images that are pinned by digest. The alerts themselves are visible only to maintainers. | [configuration](.github/dependabot.yml) |
| Signed checksums | ECDSA-signed `SHA256SUMS` over every release asset. The Linux install and update scripts check it before anything is unpacked, and the Windows `fivenines_setup.ps1` and `fivenines_update.ps1` before `msiexec` reads the MSI; an MSI installed with `msiexec` directly and the Synology packages are not verified automatically yet (Windows code signing: [#63](https://github.com/Five-Nines-io/fivenines_agent/issues/63)). | [Verifying a release artifact](#verifying-a-release-artifact) |
| Build provenance | A signed attestation for every release asset (from v1.19.1) that ties it to the tag, commit and workflow that built it. | [attestations](https://github.com/Five-Nines-io/fivenines_agent/attestations), [how to verify](#build-provenance) |

Each results page lists every run with its date and outcome. Use it rather
than the badges at the top of this README: a badge shows the last result, even
if the check has since stopped running. The Scorecard page lists every check
with its score and reason, including the ones that score low.

What these checks do not cover: the fivenines service the agent reports to,
and the behaviour of the agent on your hosts (see [Permissions](#permissions)
for what it can read, and the [systemd unit](fivenines-agent.service) for how
it is sandboxed). No independent third-party review of the agent has been
published. To report a vulnerability, see [SECURITY.md](SECURITY.md).

## Docker Monitoring

Enabled per host from the fivenines dashboard. The agent talks to the Docker
daemon over its socket -- see [Rootless Docker](#rootless-docker) for how the
socket is resolved and what rootless setups need.

### Container states and metrics

Requires agent version **1.11.2+**. Every container ships an identity + state
block on **every** tick, from its first sighting, whatever its status:

- Name, image, image id, image tags and repo digests
- `status`, `exit_code`, `oom_killed`, `restart_count`
- `started_at` / `finished_at`, and the container's health-check state

That is deliberately unconditional: "why did this container die" needs the exit
code and the OOM flag of a container that is no longer running, so state is not
gated behind the resource stats. **Running** containers additionally report CPU,
memory, block I/O and per-network counters -- but only from their second tick,
since CPU percent needs a delta between two samples. They are read after every
state, in what is left of the 25 seconds of a tick: with a Docker before 24.0.7,
which answers more slowly, and hundreds of running containers, one container's
figures can come every two or three ticks.

Failure and emptiness are distinct signals, which is what keeps a daemon hiccup
from looking like a mass deletion: a genuinely empty host reports zero
containers and the dashboard prunes its rows, while an unreachable daemon
reports a collection failure and the dashboard changes nothing.

Two bounds worth knowing: containers are capped at 500 per tick (running ones
first, then newest-first, so a large graveyard of exited containers cannot bloat
the payload), and a container that both starts and exits between two ticks --
`docker run --rm` of something short-lived -- is never observed. Catching those
needs the Docker events API and is a later phase.

### Image vulnerability scanning

Requires agent version **1.14.0+**, and `image_inventory` enabled for the host
(which also requires Docker collection to be on, since the image list is derived
from the containers). The agent extracts the **OS package list from inside each
container image** and uploads it so the backend can match it against
vulnerability feeds -- the same scanner that covers host packages, pointed at
your images.

Nothing runs inside your container. The agent asks the daemon to tar a path out
of the image's layers (`GET /containers/{id}/archive`, the same call `docker cp`
uses) and parses the package database from the stream. That choice buys four
things:

- **No binary is needed inside the image** -- no `dpkg-query`, no `rpm`, not even
  a shell, so distroless images are covered.
- **Stopped and never-started containers are covered.** A `created` container
  that has never run is still scannable.
- **Nothing executes in your container**, unlike `docker exec`.
- **It is the only design that works under rootless / userns-remap Docker**,
  where the on-disk layer files belong to subordinate UIDs a host process cannot
  read at all. The daemon lives inside that namespace; the archive API is the way
  in.

Phase 1 reads **dpkg** (Debian / Ubuntu) and **apk** (Alpine). RPM-based images
are reported as `unsupported` rather than silently empty.

A package is scanned whenever its files are unpacked in the image, not only
when its dpkg status is the exact string `install ok installed`. That
distinction matters for pinned images: `apt-mark hold` -- a standard Dockerfile
idiom -- records a package as `hold ok installed`, and agents before version
**1.17.2** skipped those silently, so the packages an image author deliberately
froze at an old version, the ones most likely to carry a CVE, went unscanned
while the image still rendered as clean. Packages awaiting trigger processing
are scanned for the same reason. Entries that are removed but not purged stay
excluded -- their files are gone. A package whose `Source:` line names another
version than its own (`Source: samba (2:4.22.11...)` on `libldb2`) is reported
with that source and its version, as on a host.

Because an image digest is immutable, each image is extracted **once, ever** --
not once per tick. Completed digests are recorded on disk and survive a restart.
All of it (the archive fetches, the tar parsing, the upload) runs on a dedicated
worker thread, never on the collection loop, so scanning a host with many images
cannot stretch a collection tick.

> **Honesty contract.** A security feature must never emit a false all-clear, so
> an extraction failure is never reported as an empty-and-clean package list.
> Every failure path records a structured reason and the dashboard renders
> `not scannable: <reason>` instead of "0 vulnerabilities".

## Proxmox VE Monitoring

Enabled per host from the fivenines dashboard, for Proxmox VE clusters and
standalone nodes. Reports:

- **Cluster**: status and quorum
- **Nodes**: CPU, memory and uptime
- **Guests**: per-VM (QEMU/KVM) and per-LXC-container metrics
- **Storage**: per-pool usage (total / used / available / active)
- **Backups** (agent **1.19.0+**): per-guest latest backup on every storage
  (PBS, NFS, local alike), vzdump task outcomes, backup job definitions and the
  guests covered by no job at all
- **Subscription**: the Proxmox VE subscription status of the node the agent
  runs on (`new`, `notfound`, `active`, `invalid`, `expired` or `suspended`)
  and its next due date, never the key or the server ID. Any token can read
  the status; the due date needs `Sys.Audit` on the node (the `PVEAuditor`
  role has it). It is read only when the configured `host` is this machine
  (`localhost`, the default, or a name or address of one of its own
  interfaces): through another machine's API a node of the same name could
  answer, so the subscription is then reported as unknown

Authenticate with a Proxmox **API token** (`token_id` in the
`user@realm!tokenname` form, plus `token_secret`); `host`, `port` (default 8006)
and `verify_ssl` are configurable from the dashboard. A read-only role is enough.

Each section is collected independently and carries its own completeness flag
(agent version **1.10.0+**): if the storage call fails but the node call
succeeds, you get node metrics plus an explicit "storage incomplete" marker
rather than a blank tick, so a partial API failure never reads as "the cluster
lost its VMs".

Agent version **1.11.7+** adds the `pool` property to `zfspool`, `rbd` and
`cephfs` storage entries -- the join key that lets the dashboard line a Proxmox
storage pool up with the [ZFS pool health](#zfs-pool-health) or
[Ceph](#ceph-cluster-monitoring) data collected from the same host.

Agent version **1.21.1+** marks each storage entry with `shared` (left out only
when Proxmox reports no usable flag for that storage). Proxmox lists a storage
once per node, so a shared storage (PBS, NFS, CIFS, Ceph, iSCSI, or one you
marked shared yourself, such as a directory or LVM storage) appears once on
each node that sees it, while `local` and `local-lvm` exist on every node and
are different disks. The flag lets the dashboard show a shared storage once and
keep each node's local storage separate. For a directory storage you mount
yourself and mark shared, set Proxmox's `is_mountpoint` option: without it, a
node whose mount dropped keeps reporting the storage as active, with the size
of the disk underneath (usually its system disk).

Agent version **1.21.2+** also marks each storage entry with `enabled` (left
out only when Proxmox reports no usable flag). Proxmox lists every storage on
every node, including storages you disabled and the nodes a storage's `nodes`
option leaves out; those entries are `enabled: false` and inactive. The flag
lets the dashboard leave them out instead of reporting a storage that is
limited to some nodes as inactive on the others.

Agent version **1.21.3+** names each cluster node with its corosync state
(`members`, read from the same cluster status call as the node counts). A node
that is down answers none of the per-node calls, so it drops out of the node,
guest and storage lists: before this version the dashboard could see that a
node was missing but not which one, and could not alert on it by name.

Agent version **1.19.0+** adds a `backups` block so the dashboard can answer
"has every VM and container had a backup in the last N hours, whatever the
target?" and "which guests are in no backup job?". It reads four things: the
backup volumes on each storage
(aggregated agent-side to the **latest backup per guest per storage**, so a
PBS datastore with thousands of snapshots stays a handful of entries; a shared
storage is listed once, a local one once per node), the finished `vzdump`
tasks per node (job-level outcomes, `status` passed through verbatim), the
backup job definitions, and PVE's own list of guests not covered by any job.
All four reads work with the read-only `PVEAuditor` role the setup guide
provisions -- no token change. The per-guest backup volumes are read through
PVE's backup **prune-preview** (a dry run that changes nothing), which returns
each backup's date and id under plain audit rights; the ordinary content
listing would hide them behind a write-class privilege. If a storage's backups
genuinely cannot be read (for example a PBS datastore whose credentials lack
prune rights), that storage is reported as *unknown*, never as "no backups", so
a read failure can never turn into a false "not backed up" alert.
The block is refreshed every 10 minutes rather than every tick, since
listing the backup volumes is the most expensive call the collector makes and
backup age moves in hours; its `age_s` tells the server how old the snapshot
is. One
refresh is bounded by a 30-second budget, so a wedged PVE or PBS can never
stall the agent: reads left over when the budget runs out are reported as
errors rather than silently dropped. A
sub-read that fails (for example a storage the token cannot list) is reported
per storage inside the block, so the dashboard can mark that storage's guests
as *unknown* rather than *never backed up*, and the block never affects the
completeness flags above.

This view sees a backup's *existence* through Proxmox VE. Whether it is
intact (verification), encrypted, how big it is, and whether the offsite sync
job still runs are read on the Proxmox Backup Server itself: see
[Proxmox Backup Server Monitoring](#proxmox-backup-server-monitoring). Agent
version **1.21.0+** adds a `pbs` object to each PBS storage entry whose
configuration names a server and a datastore (its server, port, datastore,
namespace and the certificate fingerprint PVE pinned), so the dashboard can
line a guest's backups up with that PBS report even when several clusters back
up to the same PBS. A PBS whose certificate Proxmox VE trusts through a CA (no
pinned fingerprint) cannot be lined up yet.

Agent version **1.21.4+** no longer reports a PBS backup that has not finished
as a guest's latest backup. Proxmox VE lists a backup on a PBS storage from the
moment its upload starts, and keeps listing one PBS left behind when it died
mid-backup, so a backup still running, or one that never completed, could make
a guest read as backed up. The agent now reads the prune preview with
`keep-last=1` (still a dry run that deletes nothing, under the same read-only
role) and uses the mark PBS gives each backup to leave out the ones it proves
unfinished, from both the latest backup and the count. Known limit: a guest's
first backup to a PBS, and a backup of a guest whose earlier backups there are
all protected (every run of a backup job that has always set `protected`), can
still be named while it runs (or, if PBS died during it, until the next backup
finishes), because the marks cannot tell it from a finished one; the Proxmox
Backup Server report only ever names a finished backup and covers that case
where the two are lined up. Other storage types are unchanged: Proxmox VE lists
their backups only once they are written.

Agent version **1.21.4+** also tells the server how long each collection
waited before it was sent (the `X-Fivenines-Queued-Ms` request header, from the
start of the collection to each send attempt), so the dashboard can date the
backups block and the
[Proxmox Backup Server report](#proxmox-backup-server-monitoring) by when they
were read. Before, a collection held back by an outage of the fivenines API was
dated by when it finally arrived, and a backup listing read before a backup
failed could pass for a newer one.

## Proxmox Backup Server Monitoring

Enabled per host from the fivenines dashboard (agent **1.21.0+**). The agent
reads the Proxmox Backup Server REST API directly, which answers what the
Proxmox VE backups view cannot: is the latest backup intact, is it encrypted,
is the offsite copy still running, when will the datastore be full? It
reports:

- **Datastores**: usage, PBS's own estimated-full date, garbage-collection
  status (a GC that keeps failing is a datastore that fills up),
  deduplication counters and maintenance mode
- **Backup groups**: every VM, container and host backed up to the PBS --
  including bare-metal machines using `proxmox-backup-client`, which Proxmox VE
  never sees. Per group: the newest *finished* backup, its size and encryption
  mode, the result and date of its last verification, the newest backup known
  to verify OK, and how many snapshots failed verification. A backup that is
  still uploading is flagged, never counted as the latest. Only verifications
  that ran on that datastore count: a sync copies each backup's verification
  result from the source, and PBS's verify jobs then skip the copy by default
  (their "skip verified" option), so an offsite copy PBS shows as verified can
  read *never verified here* -- which it is. Clear "skip verified" (or set
  "re-verify after") on the target's verify job to have it checked. A failed
  verification of the datastore counts even when it was recorded under the
  PBS's previous host name -- but on a sync target, each sync run re-pulls the
  newest backup and puts the source's manifest back over it, erasing a local
  verification of that one (failed included): enable "resync-corrupt" on the
  sync job so a copy that failed verification is downloaded again.
- **Jobs**: sync (pull and push -- your offsite copies), verify and prune
  jobs, with their last run state

### Setup: the agent on the PBS, with a read-only token

Install the agent on the Proxmox Backup Server itself (the
[standard Linux installation](#standard-installation-linux)). It then also
monitors the PBS host (disks, SMART, ZFS), the agent only ever sends the API
token to the PBS on the same machine, and each PBS is reported exactly once.
Configure each PBS on one agent only: an agent that finds a datastore's
namespace walk stuck stops sending walks until it is reloaded, but that
protection is per agent, so every extra agent polling the same PBS can pin one
more of its proxy threads.
The token secret itself is stored in your fivenines account and delivered to
the agent in its configuration -- which is why it must be read-only. Create
one on the PBS:

```bash
proxmox-backup-manager user create fivenines@pbs
proxmox-backup-manager user generate-token fivenines@pbs monitoring
# PBS intersects a token's privileges with its user's: grant BOTH.
for id in 'fivenines@pbs' 'fivenines@pbs!monitoring'; do
  proxmox-backup-manager acl update /datastore DatastoreAudit --auth-id "$id"
  proxmox-backup-manager acl update /remote RemoteAudit --auth-id "$id"
done
```

Then enter the token id (`fivenines@pbs!monitoring`), its secret and the
certificate fingerprint (see [TLS](#tls) below) in the dashboard, with host
`localhost`. `RemoteAudit` is only needed to see sync jobs; without it they are
reported as unknown. Keep the ACLs propagating (the default): a grant on
`/datastore` without propagation reaches no datastore at all. Keep this user
dedicated to monitoring, and give neither it nor its token any other ACL
entry below `/datastore` or `/remote`: in PBS a deeper entry REPLACES the
inherited role at that path instead of adding to it, so any role there
without the audit privilege -- `NoAccess`, a `RemoteAudit`, or a
`DatastoreBackup` the user holds for backups on `/datastore/store1` -- leaves
the token without it there, and PBS then hides `store1` from it without an
error. Adding `DatastoreAudit` to that user with propagation turned off does
not fix it: `store1`'s namespaces stay hidden. The agent catches such an entry
when PBS still reports that path to the token -- with another privilege (the
`RemoteAudit` case), without propagation, or because the token still audits
something below it -- or when a namespace listing shows a namespace without
its parent (a `NoAccess` without propagation on that parent): it then reports
the block and its job lists as partial
(for an entry below `/remote`, the sync jobs only), so nothing is taken for
deleted. Because a hidden namespace shows only in a namespace listing, the
job lists are also reported as partial whenever a datastore's namespaces
could not be read in that refresh (or the PBS has more than 100 datastores):
a job deleted on such a PBS, or while a datastore is in offline maintenance or
a removable datastore is unplugged, stays listed until a refresh reads the
namespaces of every datastore -- which never happens on a PBS with more than
100 datastores. An entry that leaves the token nothing at
all, with no other ACL entry below it, cannot be told from a deleted
datastore, namespace or remote: a `NoAccess` without propagation on
`/datastore/store1` hides `store1` whole, although its namespaces still
inherit the audit.

### A read-only token, enforced

On every refresh the agent reads the token's effective privileges and
**refuses any token holding more than `Datastore.Audit` and `Remote.Audit`**:
`DatastoreReader` can restore -- read the full content of -- every backup,
`DatastoreBackup`, `DatastorePowerUser` and `DatastoreAdmin` can write or prune
them, and even the built-in `Audit` role carries `Sys.Audit`, which reads the
PBS system journal. Such a token is reported as *over-privileged* and nothing
is collected, so a token created "with every right, to make it work" is caught
on the first tick instead of sitting in your monitoring configuration. A token
that cannot audit any datastore is reported too: PBS answers an
under-privileged token with empty lists rather than an error, and the agent
will not report an empty PBS it simply cannot see. After an *authentication
failed* (a revoked or mistyped token) the agent leaves the PBS alone for
5 minutes, so it does not fill the PBS authentication log; a new secret is
tried at once.

A token restricted to one datastore or one namespace works, but PBS then hides
the jobs defined outside that scope, so the dashboard shows those job lists as
partial.

### TLS

PBS uses a self-signed certificate by default. **Pin its SHA-256
fingerprint** -- shown by the PBS web UI (*Dashboard > Show Fingerprint*) or
`proxmox-backup-manager cert info`, and the same one Proxmox VE asks for when
you add the PBS storage. That is recommended on the PBS itself too: with
verification off, whatever answers on the local port 8007 while the PBS proxy
is stopped would receive the token. Turning `verify_ssl` off is accepted for
`localhost` only, as a fallback. For a **remote** PBS the agent never sends the
token over unverified TLS: either the certificate chains to a public CA
(`verify_ssl` on; the agent's bundled CA list, not the operating system's, so
an internal CA needs the fingerprint), or its fingerprint is pinned. A remote
host with verification off and no fingerprint is refused before any request is
made. When TLS fails -- for example after a pinned certificate is renewed --
the dashboard shows the fingerprint that was presented (read with a bare TLS
handshake, no token sent). It is **unverified**: whatever answered on that
port presented it, so compare it with `proxmox-backup-manager cert info` on the
PBS itself before pinning it. With verification off, `localhost` is dialled as
`127.0.0.1`. Proxy environment variables are ignored.

### Freshness and partial reads

The datastore, group and job snapshot is refreshed every 5 minutes (listing
every snapshot is the costliest call), but reachability is checked every
minute, so a PBS that goes down is reported on the next tick. One collection
works within a 20-second budget, which also shortens each request's timeouts,
and is cut off at 30 seconds whatever blocks it (a host name that does not
resolve, or whose addresses do not answer), which is then reported as a timeout
until that collection returns (no second one starts meanwhile, even after a
configuration change); the next refresh starts where this one was cut off
(even when datastores or namespaces were added or removed in between), so a
slow tail is not starved, and a datastore or namespace that alone outlasts
the budget is moved to the back instead of blocking the others. A read the
Proxmox Backup Server may still be working on after it timed out is not
requested again blindly. The reads that walk namespaces -- every datastore's
namespace listing and the usage summary -- are sent only with their whole
timeout left in the refresh, and are held together: as soon as one of them
times out, none is sent again until the agent is reloaded or restarted. (A
token scoped to some datastores never reads the usage summary, which would
walk every other datastore on the PBS: it reports the usage of a datastore it
audits as a whole from that datastore's own status. A usage summary so slow
that it leaves no time to walk any namespace is skipped for a while, retried
less and less often, and each datastore's usage is then read from its own
status, without its estimated full date.) With a datastore on a stale or broken mount, PBS never finishes
that walk and each request holds one of its proxy threads for good, so one
broken storage costs one thread for those walks however many datastores it
carries. Every
other slow read is retried later, less and less often (at most every 6
hours) -- a datastore's own status and garbage-collection status included,
which on a dead mount may never end either: each retry then holds one more
proxy thread. Meanwhile the dashboard shows every datastore's namespaces as
unknown and the job lists as possibly incomplete, but the backups of the
namespaces the agent listed before keep being refreshed (one deleted meanwhile
is only removed once the walks resume) -- until one of those reads times out
too: then no backup is refreshed until the agent is reloaded, so a dead
storage costs at most one more proxy thread (on a PBS older than 2.2, with a
token scoped to some datastores or while the usage summary is skipped,
nothing lets the agent hold those reads, so each retry there may hold one
more thread); a full-scope token still reports each
datastore's usage, without its estimated full date. Act on it quickly: the stuck walk keeps one
PBS core busy and logs an error on every turn until `proxmox-backup-proxy`
restarts. Once the datastore is repaired, restart
`proxmox-backup-proxy` on the PBS, then reload the agent
(`sudo kill -HUP $(pgrep -f fivenines_agent)`; on Windows, restart the
service). Any reload or restart releases them -- one sent for another reason,
an agent update, a crash restart (an agent restarting in a loop sends the
read that hangs again at each start, one more pinned proxy thread each
time: stop the loop first) -- so repair a broken datastore before
reloading the agent for anything else (if it is still broken, the refreshes
after the reload read the namespaces and backups of every other datastore
first and leave its namespaces for later -- unless every datastore is
broken -- so it can block the walks again only after that round (when two
datastores were flagged, those after the second one in that round wait for
it, and, on a storage still broken, for the next reload; the refreshes
after the reload skip the usage summary until the namespaces of every
datastore not flagged have been requested since the reload -- those
refreshes request the datastores not requested yet first, so this takes a
few refreshes even on a large PBS -- and read each datastore's usage from its
own status); a datastore
repaired without restarting the proxy is read again once that round is done,
which on a large PBS takes a few refreshes, and reloading the agent for
another reason meanwhile does not restart that round); changing the PBS host,
fingerprint or token in the dashboard does not. Known limit: a storage that
still lists its directories but blocks reading its files (for example CephFS
with inactive data placement groups) lets every namespace listing answer, so
nothing holds the reads: each refresh then sends one backup listing that
never ends -- about one more stuck proxy thread per refresh at first (a dozen
an hour), fewer as each namespace's retry backs off, down to one try every 6
hours -- watch for it after a storage incident, and restart
`proxmox-backup-proxy` once the storage is repaired. A first backup that is still uploading is never shown as the
latest backup. Anything that could not be read -- a datastore in offline maintenance,
a namespace whose group listing failed -- is reported per datastore and
namespace, so the dashboard shows those backups as *unknown*, never as
missing; a namespace whose snapshot listing timed out still shows its latest
backups as PBS's group listing reports them, with their verification details
unknown (on PBS before 4.0.17 that listing can name an older backup, or none,
while an upload runs, so it is only a lower bound there).

## QEMU/KVM VM Monitoring

Enabled per host from the fivenines dashboard, for hosts running VMs under
libvirt. The agent opens a **read-only** libvirt connection and reports, per
VM: state and uptime, vCPU/CPU time, memory (assigned, balloon, RSS, swap),
per-disk I/O and per-interface network counters, plus hypervisor-level
vCPU/memory/domain totals. With the default `qemu:///system` URI it needs
`libvirt` group membership (see [Permissions](#permissions)); a
`qemu:///session` URI sees only the VMs of the account the agent runs as.

A VM's uptime is the age of its QEMU process, found by the `-uuid` argument
libvirt starts it with, because libvirt has no API for a VM's start time
(agent **1.20.4+**; earlier agents always reported 0). A VM that is not running,
or whose QEMU process the agent cannot see, reports 0: `/proc` mounted with
`hidepid=`, or SELinux confining QEMU as `svirt_t` (RHEL family), which the
agent's policy does not grant access to.

The **libvirt URI** defaults to `qemu:///system` and is configurable from the
dashboard, but the agent enforces its own allowlist before connecting
(agent **1.17.5+**). A libvirt URI selects a *transport* as well as a
hypervisor, and some transports execute a local command (`qemu+ext://`) or
open a network/SSH connection (`qemu+ssh://`, `qemu+tcp://`, `qemu+tls://`,
`qemu+libssh://`) regardless of the connection being read-only. Accepted:

- `qemu:///system`, `qemu:///session`, `qemu+unix:///system`,
  `qemu+unix:///session` -- each optionally with `?socket=<path>` and/or
  `?mode=auto|direct|legacy`, the only two parameters the local socket
  transport reads. `socket=` must point at a file inside a libvirt socket
  directory (`/run/libvirt/`, `/var/run/libvirt/` or
  `$XDG_RUNTIME_DIR/libvirt/`), because any other local socket that accepts
  and never answers (such as `docker.sock`) would block the collection for
  good: QEMU would report `null` until the agent restarts (see the time
  bound below).

Everything else -- any other scheme (spelled exactly as libvirt matches it),
any URI with a host component (`qemu://HOST/system` is an implicit TLS
connection), `qemu:///embed`, any other query parameter, a `;` in the query, a
fragment, a URI longer than 512 characters, and an empty URI (which would
otherwise fall back to `LIBVIRT_DEFAULT_URI` or `libvirt.conf`, and so could
resolve to any of the above) -- is refused: the agent logs the reason once
(never the URI itself, so a credential embedded in a hostile URI cannot reach
the journal), makes no libvirt call at all, and reports `null` for QEMU, which
the dashboard shows as a collection failure rather than as zero VMs. A failed
connection or domain listing also reports `null` (agent **1.17.5+**); `[]`
now means libvirt answered and listed zero VMs.

Each collection is also bounded in time (agent **1.20.4+**). libvirt calls
carry no timeout, and on a VM whose QEMU monitor is stuck (a hung QEMU, a
long-running job, storage stalled under the guest) every monitor call waits up
to 30s for the VM's job lock -- enough, with a couple of disks, to stall the
agent past its systemd watchdog, which restarted it and lost every host metric
on each tick. The agent now gives up on QEMU after 15s and reports `null` for
that tick (a collection failure, never a partial VM list, which would read as
the missing VMs being gone); every other metric is sent as usual. A libvirt
call that never returns is left to finish in the background, and no second
collection starts behind it. So a VM with a stuck monitor shows up as QEMU
collection failing for as long as it stays stuck, and the agent's journal
says where the collection ran out of time: the VM it was reading, or the step
it was on (opening or closing the connection, listing the VMs, reading the
QEMU processes' start times).

After a collection that ran out of time the agent skips QEMU for 60s, then
120s, counted from the end of that collection (every 2nd, then every 3rd
collection at the default 60s interval), so a VM that stays stuck does not
cost 15s of every collection; QEMU shows up again within about 3 minutes of it
recovering. A VM that libvirt listed but cannot read -- the daemon restarted
mid-collection by an update, directly or behind `virtproxyd` -- also makes the
collection report `null`, never the VMs read before it; only a VM deleted
during the collection is left out on its own. The bound also caps how large a
host can be: one whose VMs cannot all be read in 10s -- a budget that also
covers the uptime lookup, about 0.1ms per process on the host -- reports `null`
on every tick, and the same journal line says how many VMs it got through.

The agent also never starts a hypervisor daemon on your behalf: it sets
`LIBVIRT_AUTOSTART=0` at startup, so a `qemu:///session` URI needs the session
daemon already running or socket-activated (`systemctl --user enable --now
virtqemud.socket`). Set `LIBVIRT_AUTOSTART=1` in the service environment to
restore libvirt's default auto-spawn if you really want it.

## systemd Unit Monitoring

Requires agent version **1.9.1+** and a systemd host. Enabled per host from the
dashboard; `unit_types` selects which unit types to watch (default
`service,timer,socket`).

Two surfaces:

**Per-tick health.** One `systemctl list-units` plus one bulk `systemctl show`
for *all* units (not one call per unit), giving active/sub state, load state and
restart counts. Per-unit CPU and memory come from the unit's cgroup, read
directly from `/sys/fs/cgroup` with no extra process spawned -- the agent
detects a v1 or v2 hierarchy at startup and reports which one it found in the
capabilities banner.

**Failure drilldown.** When a unit newly enters a failed state, the agent
collects a journal tail and its reverse dependencies for that unit only, so an
alert arrives with the error text and the list of what else depends on it.
Journal tails require journal read access; the bundled systemd unit grants
`SupplementaryGroups=systemd-journal`. Without it, everything else still works
and the tails are simply empty. A host-side
[`journal_units.allow`](#locally-enforced-unit-allowlist) file bounds these
tails too: a failed unit the local allowlist does not cover still reports its
health, restarts and resource usage, with an empty tail.

**Inventory sync.** With `scan` enabled the agent snapshots full unit properties
-- including **disabled** units, since a disabled unit is still configuration --
hashes the snapshot and uploads it only when the hash changes, so a stable host
costs nothing after the first send. Secrets are redacted from `Exec*` argv before
the snapshot is hashed or sent. Sending `SIGHUP` forces a full resend.

## Log Monitoring

Requires agent version **1.11.1+** and journal read access (the `journald`
capability -- the bundled systemd unit grants `SupplementaryGroups=systemd-journal`;
for user installs, add your user to the `systemd-journal` group). Signals and
captures are enabled per host from the dashboard. Log monitoring uses the text of
no unit but those the server asks for; to find its place in the journal, it also
looks at the date and position of other entries.

Two host-side controls sit **underneath** that dashboard setting, for fleets
where the answer is not "whatever the dashboard says":
[removing journal access](#removing-journal-access) entirely, and a
[locally enforced unit allowlist](#locally-enforced-unit-allowlist) for hosts
that keep the feature.

**Continuous signals.** Each tick the agent scans a short window (60s by
default) of each allowlisted unit's journal and reports per-severity error/warn
counts plus the top error **fingerprints** -- a stable hash of the message with
variable parts masked out, so "connection refused to 10.0.0.7:5432" and
"connection refused to 10.0.0.9:5432" collapse to one recurring signal instead
of two novel ones. The agent stays deliberately stateless here: it reports this
window's counts and the backend derives new-vs-recurring from its own history.
Up to 400 units are read together, in two reads of the journal of 3 seconds each,
and each unit has its own limit, so a noisy one leaves room to the others. A unit
that was not read is absent from the report, never sent with zeros. Each has its 20
most frequent fingerprints at most; what another limit cut says so (`truncated`).

**Incident capture.** When the backend needs context for an incident it can ask
for a bounded retroactive slice of a unit's journal. The agent runs one capped
`journalctl` query, turns it into a digest, and uploads it on a dedicated worker
thread -- never on the collection loop, so a large capture cannot stall metric
collection or trip the systemd watchdog. Each request carries a nonce that is
persisted to disk, so a capture fires exactly once and never replays after a
service restart.

**Log lines.** From the first release whose README has this paragraph, the agent
can also follow the journal of the systemd services the server names, mask each
line, and send it over HTTPS. It does so only while the server asks for it: while
**Keep the logs** is on for the host. Where fivenines.io offers that setting, it is
on by default for a host whose systemd collector is on, unless somebody turned log
monitoring off there. Turn it off in the dashboard, for a service, a host or your
whole organization, or bound it on the host with
[`journal_units.allow`](#locally-enforced-unit-allowlist). Turning it off for the
organization does not stop a host where somebody turned it on: turn that one off
too. It starts from the moment it is turned on: nothing logged before is sent.

### Removing journal access

On a host that needs no log monitoring, the cleanest control is not to
configure it off -- it is to take the permission away, so the agent could not
read the journal even if it were asked to. Journal access comes from one group
membership and nothing else.

**systemd installs** -- override the unit with a drop-in. Drop-ins survive the
updater, which overwrites `fivenines-agent.service` on every update:

```bash
sudo systemctl edit fivenines-agent
# then, in the editor:
[Service]
SupplementaryGroups=

sudo systemctl restart fivenines-agent
```

The empty assignment **resets** the list rather than appending to it. Confirm
it took effect -- the agent prints its capabilities at startup, and `journald`
should now be unavailable:

```bash
sudo journalctl -u fivenines-agent -n 50 | grep -i journald
# [-] Journald (requires systemd-journal group)
# Capability 'journald' unavailable: requires systemd-journal group (journalctl non-zero exit (systemd-journal group?))
```

The first line is the startup capabilities banner; the second is the
per-capability reason the agent logs beside it.

**OpenRC, UNRAID and user installs** -- there is no unit to override; the
access is a real group membership, so remove it **and restart the agent**:

```bash
sudo gpasswd -d fivenines systemd-journal   # or your own user, for a user install
sudo rc-service fivenines-agent restart     # OpenRC; UNRAID: re-run the boot script
```

The restart is not optional. Supplementary groups are fixed when the process
starts, so a running agent keeps the journal access it was given until it is
restarted -- `gpasswd` alone revokes nothing for the live process. `SIGHUP`
does not help either: it re-probes capabilities, it cannot change the groups
the kernel already granted. For a user install, the user also needs a fresh
login session before restarting the agent.

What this changes: the `journald` capability probes false, so the `logs`
collector is gated off entirely (the key is omitted from the payload, and
incident captures cannot run), no log line is sent, the systemd collector's failure drilldown
ships empty journal tails, and on Proxmox VE the APT state reports its
`pveupdate` failures as unknown. Unit health, restarts, resource usage and every
other metric are unaffected. Re-granting is the reverse -- add the group back, then restart
(`sudo systemctl restart fivenines-agent`). A restart is required in both
directions, for the same reason: `SIGHUP` re-probes capabilities but cannot
change a running process's groups.

### Locally enforced unit allowlist

For hosts that **do** run log monitoring but should never read certain units'
journals regardless of what the dashboard asks for, drop a
`journal_units.allow` file in the config dir (agent version **1.18.1+**):

```bash
sudo tee /etc/fivenines_agent/journal_units.allow > /dev/null <<'EOF'
# Only these units' journals may be read on this host.
nginx.service
postgresql@*.service
docker.socket
EOF
```

The file is a local **veto**, intersected with the dashboard's `units`
allowlist -- it can only ever remove access, never add it. It bounds the units
whose text the agent uses, in *every* journal read it makes: continuous signals,
incident captures, log lines, the systemd failure drilldown's journal tail, and the
Proxmox VE `pveupdate` failures the APT state reports.

| The file | Effect |
|----------|--------|
| absent | No local policy. The dashboard allowlist decides (the default; nothing changes for existing installs). |
| lists units | Only units matching a listed pattern may be read. Anything else the server asks for is refused. |
| present but empty (or only comments) | Nothing may be read. A deliberate "configured, but reads nothing" state. |
| present but unreadable by the agent | Nothing may be read, and the agent says so. A policy that exists but cannot be applied is never treated as no policy. |
| a symlink whose target is missing | Nothing may be read. A policy pointing at a file that is not there is broken, not absent -- reading it as "no policy" would open every journal at the moment a deployment broke. |
| not a regular file (a FIFO, a device) | Nothing may be read. Opening a FIFO with no writer blocks forever, and on the collection loop that is a watchdog restart. |
| larger than 64 KiB | Nothing may be read. An oversized file is refused rather than truncated: cutting it at a byte offset can leave a partial last line, and `*.service` cut to `*` would *widen* the policy to every unit. |
| more than 200 patterns | The first 200 apply and the rest are refused. The agent logs the overflow and the total, so a file that lost units is never silent. |
| a line longer than 200 characters | That line is ignored (the rest of the file still applies), and the agent logs how many it dropped. |

**What this bounds, and what it does not.** The allowlist constrains what the
*backend* can ask this host to read -- a compromised or misconfigured server
cannot widen it, because it is intersected with the server's list and never
unioned. It is not a barrier against code already running as the `fivenines`
user: the config directory is owned by that user, so anything running as the
agent could remove the file (and an absent file means "no local policy").
If you need the stronger guarantee, take the journal group away instead --
see [Removing journal access](#removing-journal-access).

Lines are shell globs matched against the unit name; `#` starts a comment and
blank lines are ignored. Globs are for **your** file only: a unit name that
*the server* sends containing `*`, `?` or `[` is refused outright, because
`journalctl -u` expands globs itself -- matching one literally against your
patterns would let a compromised backend request `app-*.service` and walk
through a policy that only allows `app-?.service`. A name with no unit suffix picks up systemd's own
implicit `.service` on both sides of the match, so `nginx` and `nginx.service`
are the same entry. With a policy in force the agent also matches at most 400
units per tick out of whatever the server asked for, and refuses the rest --
reported as refusals, not dropped silently. Edits are picked up on the next
collection tick -- no restart needed. `SIGHUP` applies them at the start of that
same tick, not sooner.

Refused units are also reported **in the payload** (`refused_units`), not just
in the agent's own journal: a unit that was never read must not render on the
dashboard as a unit with zero errors.

A refused unit is reported once, at error level, rather than on every tick:

```
[ERROR] journal allowlist: refusing 1 unit(s) requested by the server: mysql.service
```

For the log lines, refused units are reported in the payload alone, in
`log_lines.vetoed`, and not in the agent's journal. Names past the first 400 the
server sends are ignored.

### Redaction

**The journal is followed line by line only while keeping the host's logs is on**,
each line redacted first. Otherwise, log monitoring sends a digest: per-severity
counts, and for each fingerprint one *representative excerpt*, capped at 500
characters and redacted first. Apart from it,
[systemd unit monitoring](#systemd-unit-monitoring) sends the last error lines of a
unit that fails, redacted too. The redaction pass masks PEM private-key headers,
JWTs, AWS access keys, `Bearer` tokens, passwords embedded in connection strings
(`scheme://user:pass@host`) and the same password wherever the text repeats it,
generic `password=` / `secret=` / `token=` / `api_key=` / `authorization=`
assignments (also `=>`, a quoted value whole; `passphrase`, `PGPASSWORD` and
`DB_PASS` are read too), tokens known by their prefix (GitHub, GitLab, Slack,
Stripe and others) without a label, Ceph keyring material (`key = AQ...`),
email addresses, and any opaque base64/hex run of 38
characters or more (key bodies, session blobs, hashes -- 38 is the exact
length of a cephx key's base64 body, so one can never slip under it). The
same redaction is applied to the journal tails collected by
[systemd unit monitoring](#systemd-unit-monitoring) and, from agent version
**1.17.4**, to the stderr quoted into [Ceph](#ceph-cluster-monitoring) error
reports -- `ceph` can echo lines of a broken config or keyring into its own
parse errors.

Redaction is best-effort by nature -- it cannot recognise a secret format it has
never seen. With the digest alone, a novel secret format has to appear *inside* a
chosen fingerprint's single 500-character excerpt to escape. While log lines are
kept, it escapes from any line that holds it. If a service may log secrets, leave
it out in the dashboard or with `journal_units.allow`.

## ZFS Pool Health

Requires agent version **1.11.3+** and the `zpool` command. Enabled per host from
the dashboard; results are cached for 60s by default (`interval`) so a short
collection interval does not re-run `zpool status` every tick.

Per pool:

- `health` verbatim (`ONLINE` / `DEGRADED` / `FAULTED` / `OFFLINE` / ...) plus a
  stable numeric `health_code` for alerting
- Count of degraded vdevs, and the full vdev tree with per-device state and
  read / write / checksum error counters
- Resilver progress and scrub error counts
- Pool size, allocated and free bytes, capacity and fragmentation percentages,
  and dedup ratio
- The pool's `errors:` line as reported by `zpool status`

Both `zpool` calls run with a hard 10s timeout: a SUSPENDED pool or a dying
controller -- exactly the states this collector exists to report -- can wedge
`zpool` indefinitely, and that must never hang the collection tick.

On Proxmox hosts, pools reported here join to the Proxmox `zfspool` storage
entries through the `pool` key (agent version **1.11.7+**), so one pool is one
row rather than two unrelated ones.

## Ping and TCP Checks From an Agent

An agent can check the hosts of its own network that nothing outside can reach:
a ping (ICMP echo), or a connection to a TCP port. The server sends the list of
checks with the agent's configuration, and the agent sends each result with its
metrics. It takes a server that sends this list; without one, the agent checks
nothing.

- A ping is three packets, about a second apart at most, IPv4 or IPv6. One reply is
  enough for the check to pass; the lost packets are reported as a figure.
- A TCP check opens a connection and closes it at once. Nothing is sent on it.
- At most 25 checks and 10 name lookups run at once, on threads of their own. A
  slow target never holds the agent's metrics back by more than 10 seconds.
- Only a host name or an IP address is accepted. `0.0.0.0`, `::`,
  `255.255.255.255` and multicast addresses are refused, also when a name
  resolves to one, and so are link-local IPv6 addresses (`fe80::`), which need an
  interface name, and IPv4 addresses written as IPv6 ones (`::ffff:10.0.0.1`).
- After the agent lost its own connection to the server, the checks started
  before that connection came back are thrown away: they say that the agent was
  cut off, not that the targets were down.

### What a ping needs

| System | How the agent sends a ping | What it needs |
|--------|----------------------------|---------------|
| Linux | the kernel's unprivileged ICMP socket | the agent's group inside `net.ipv4.ping_group_range` |
| Linux, where the kernel refuses that socket | the system's `ping` command | `ping` installed, with the privilege its package gives it |
| Windows | the IP Helper API, the one `ping.exe` uses | nothing |

Neither needs root, sudo nor a capability on the agent. The kernel's own default
is a closed range, `1 0`; systemd's settings open it to every group since version
243, but not every distribution ships them. To see it, and to open it:

```bash
sysctl net.ipv4.ping_group_range

echo 'net.ipv4.ping_group_range = 0 2147483647' | sudo tee /etc/sysctl.d/60-fivenines-ping.conf
sudo sysctl -p /etc/sysctl.d/60-fivenines-ping.conf
```

With the range closed, a user without privilege could still ping through the
`ping` of CentOS 7, Debian 12 and Ubuntu 20.04, 22.04 and 24.04, but not through
the one of Rocky Linux 8 to 10, Fedora, Debian 13, Ubuntu 26.04 or Alpine
(measured in their container images): there, open the range as above. On Alpine,
also make sure it is set again at boot (`rc-update add sysctl boot`).

In a container, the container engine sets the range, whatever the image; Docker
opens it. A `ping` command with a file capability also stops working under a
service unit hardened with `NoNewPrivileges=`; the unit the agent ships does not
set it.

The agent tries all this when it starts, then every few minutes, and says what
it found as the `Icmp Ping` capability. `--dry-run` shows it too: it pings
`127.0.0.1` and prints the result under `uptime_checks`:

```bash
sudo -u fivenines /opt/fivenines/fivenines_agent --dry-run | grep -A 14 '"uptime_checks"'
```

An agent that cannot ping reports its ping checks as not checked, with the
reason, never as a target that is down, and never tries a TCP connection
instead. TCP checks need nothing.

On Windows, the time of a TCP check is read on the agent's own clock, where
Linux gives the time the kernel measured, and a closed port takes about two
seconds to be reported as refused, because Windows tries it three times.

## Reading Other Servers' node_exporter

An agent can read the Prometheus `node_exporter` of other servers that it
reaches on its network, so that they are monitored without an agent of their
own. The server sends the list of them with the agent's configuration; without
one, the agent reads nobody.

- **What it asks.** One `GET` of the page each time, `/metrics` unless another
  path was given, to the address and port added in the dashboard. The exporter
  has nothing to install or to change.
- **What it sends to fivenines.** Metrics whose name starts with `node_`, among
  those the server asks for: their names, their labels (a device, a mount point,
  the host's name...) and their numbers. Nothing else of the page leaves, and a
  read that fails is reported as a code, never as a text.
- **Where it refuses to go.** Link-local addresses (`169.254.0.0/16`,
  `fe80::/10`) and the metadata services of clouds, `0.0.0.0/8`, `240.0.0.0/4`
  and multicast, also when a name resolves to one. It connects to the very
  address it checked, uses no proxy, and never follows a redirect.
- **Passwords.** A user name and password, or a header, is sent over HTTPS only,
  and only to a certificate that is verified (against the certificate list
  bundled with the agent) or whose SHA-256 fingerprint you pinned. Otherwise the
  target is not read at all.
- **Limits.** 300 servers per agent, 8 MB a page, 10,000 values a read. A metric
  that does not fit is left out whole. At most 25 pages are read at once, on
  threads of their own. A server that no longer answers moves to 15 threads
  apart, so that it does not delay the others; when more are silent than those
  threads can try every minute, each is tried less often, and still every 5
  minutes or so. The tests asked for in the dashboard have threads of their own
  too, up to 25 while they run: 65 connections at once is the most.

**Finding them in your Prometheus.** When it is asked to from fivenines, the
agent looks once in the Prometheus (or VictoriaMetrics, or vmagent) that already
reads these servers, and reports which ones it found. It reads none of them, and
never looks by itself.

- **What it asks.** Six `GET`: the list of active targets
  (`/api/v1/targets?state=active`), two queries and two questions to
  `/api/v1/targets/metadata` that tell which of them are a `node_exporter`, and
  `/metrics` for the version of the Prometheus. The addresses it refuses and the
  rules for passwords are those above.
- **What it sends to fivenines.** The address (scheme, host, port and path) of
  each `node_exporter`, and of each target that does not answer Prometheus and is
  on port 9100 or in the same job as one. The names of these jobs, three totals,
  and the product with its version. Of the other targets, only how many there
  are. When nothing tells a `node_exporter` from the rest (behind a vmagent), each
  target on port 9100 is taken for one. When the lookup fails, only why: a code,
  an HTTP status, or the fingerprint of the certificate it refused. Never another
  label, an error text or a query string.
  A user and a password in an address are taken off. An address with a page made
  of anything but letters, digits and a few signs (a `%` or a `=`, say) is only
  counted, since a password could be there, and a job's name with such a sign,
  a `:` included, is not sent.
- **Limits.** 5,000 addresses and 900 kB sent. It stops reading the list at 64 MB or
  100,000 targets, and reports what it found until then. Five connections at
  once to that Prometheus, once its list is read.

**Asking your Prometheus for your own metrics.** For the metrics you add in
fivenines, the agent puts your questions to your Prometheus (or VictoriaMetrics)
and sends back the answers. The queries run there, never at fivenines.

- **What it asks.** `GET` alone, to five pages: `/api/v1/query` and
  `/api/v1/query_range` with the queries you chose or wrote, and, while you look
  for a metric, `/api/v1/label/<name>/values`, `/api/v1/labels` and
  `/api/v1/metadata`. The addresses it refuses and the rules for passwords are
  those above.
- **What it sends to fivenines.** The numbers of the answer, with the labels the
  question keeps. While you look for a metric: the names of the metrics seen in
  the last hour, what your Prometheus says of each (type, unit, help), and for one
  metric its labels, with 20 values of each at most. When a question fails, why: a
  code, an HTTP status, the fingerprint of the certificate it refused, or your
  Prometheus's own words when it cannot read the query (the addresses in them left out,
  and all of them when they hold a URL). A number that is not there is
  sent as missing, never as 0.
- **Limits.** 20 Prometheus per agent, and 10 more while you add some, 100
  questions each, four at a time, once every 30 seconds at the most. 1,000 series
  an answer: with more, the question is refused with their number, never cut. A
  question has 30 seconds at the most, all its requests together, and your
  Prometheus is told to stop there too.

To refuse all of this on a machine, whatever the dashboard says, add
`NODE_EXPORTER_TARGETS=off`, on a line of its own, to the agent's `.env`
(`/etc/fivenines_agent/.env`, `~/.config/fivenines_agent/.env` for a user-level
installation, `%ProgramData%\fivenines_agent\.env` on Windows) and restart it.
No request leaves then, and the dashboard is told that this agent refuses. Any
word there but `on`, `yes`, `true` or `1` refuses as well, and so does a line
that starts with that name and that the agent cannot read. Glued to the end of
another line, it refuses nothing. A later line of the file with exactly the same
name counts in its place, and so does that name in the environment the agent is
started with (a line of its service definition, for instance). With
`PYTHON_DOTENV_DISABLED=1` in that environment, the agent does not read the file
at all.

On UNRAID, which rebuilds `/etc` at every boot, add it at the end of
`/boot/config/custom/fivenines_agent/.env` instead, on a line of its own too,
and create that file if there is none. Keep the lines already in it: on an agent
installed with `--server`, they name your server, and without them the agent
would report to fivenines.io. Any other line you want in the agent's `.env` goes
in that file too. Add the first of these two to `/boot/config/go`, above the one
that starts `fivenines_boot`, then run both once yourself, and again after each
change of that file:

```bash
install -D -m 0644 /boot/config/custom/fivenines_agent/.env /etc/fivenines_agent/.env
bash /boot/config/custom/fivenines_agent/fivenines_boot
```

## SNMP Network Device Monitoring

The agent can poll network devices (switches, routers, firewalls, printers) via SNMP when configured from the fivenines dashboard.

### Requirements

Install `net-snmp` tools on the agent host:

```bash
# Debian/Ubuntu
sudo apt install snmp

# RHEL/Rocky/CentOS
sudo yum install net-snmp-utils

# Alpine
sudo apk add net-snmp-tools
```

On **Windows** the agent runs the same tools. Their maintained Windows build is
Cygwin's `net-snmp-utils` package; that package is all the agent needs, not a
Cygwin environment:

1. Run Cygwin's installer (`setup-x86_64.exe`, from
   [cygwin.com/install.html](https://cygwin.com/install.html)) and select the
   `net-snmp-utils` package. Unattended, from an elevated prompt:

   ```powershell
   .\setup-x86_64.exe --quiet-mode --root C:\cygwin64 --site https://mirrors.kernel.org/sourceware/cygwin/ --packages net-snmp-utils
   ```

2. Append `C:\cygwin64\bin` to the **end** of the system `Path` (appended, so
   Windows' own `find.exe` and `sort.exe` stay first).
3. **Reboot.** A Windows service only sees a new system `Path` entry after a
   reboot; restarting the `fivenines-agent` service is not enough, and until
   then the agent logs `snmpget not found in PATH`.

Then check from a prompt that the device answers:
`snmpget -v2c -c <community> -t 5 -r 1 -On <device-ip> 1.3.6.1.2.1.1.5.0`.
Verified with SNMPv2c against Net-SNMP 5.9.5.2 on Windows Server 2022.

### Supported Protocols

- **SNMPv2c** - Community string authentication
- **SNMPv3** - USM with auth (MD5/SHA) and privacy (DES/AES)

### Collected Metrics

**Per device:** hostname, description, uptime, and (agent version **1.24.4+**) sysObjectID, which the server detects the device's template by

**Per interface:** name, type, admin/oper status, speed, traffic (bytes/packets in/out), errors, discards, broadcast counts. Prefers 64-bit high-capacity counters when available, falls back to 32-bit.

**Custom OIDs:** The server can send vendor-specific OIDs (CPU, memory, temperature, etc.) based on the device model detected via `sysDescr`. No agent-side configuration needed. A gauge or counter OID whose value is not a number is left out, and the agent logs it and reports it to the server as a custom OID error.

**Template reads** (agent version **1.24.4+**): the server can also send a device's `reads`, the scalars and tables its templates need (disks, volumes, power supplies, fans, sensors, UPS battery, printer supplies...): five standard MIBs (HOST-RESOURCES, UCD-SNMP, ENTITY-SENSOR, UPS, Printer) on every device, plus one vendor template. The agent reads each with `snmpget` (scalars) or `snmpbulkwalk` (one per table column, at most a set number of rows: a larger table is read up to that many rows, marked truncated, and its walk stops there; at most 4 MB of output per device and poll), with DISPLAY-HINTs off so the values read the same whether the agent's host loads MIBs or not, on its own cadence (every 5 minutes by default), and returns the raw values; the server interprets them. Nothing to configure on the agent. A device's reads start once its own interface poll has answered, queued behind every device's poll of the tick, and run within the same 30s budget, so a slow table never delays interfaces: a read that fails or times out reports its own error and is read again at its next due time, one the budget cut short or left no time for reports a `deadline` error and is tried again on the next poll, and the device's interfaces still ship either way.

### How It Works

1. Add SNMP devices in the fivenines dashboard (IP + credentials)
2. The server sends `snmp_targets` to the agent via `sync_config`
3. The agent polls devices concurrently using `snmpget`/`snmpbulkwalk`
4. Per-device polling intervals are configurable from the dashboard. The agent polls on its collection ticks (every 60s by default) and never polls a device on two ticks closer than its interval (unless its settings change, see below): at or below the agent's interval, every tick; otherwise on the first tick once the interval has elapsed (a 90s device on a 60s agent is polled every 120s)
5. Between polls the agent re-sends the device's last successful answer, marked as cached (without its template reads, which only a fresh answer carries). After a failed poll it sends nothing for the device until it has a new answer, and a device whose address, credentials or SNMP settings change is polled on the next tick, so an older answer never hides an outage
6. `--dry-run` prints, per device, what each template read returned (values, rows, or its error)

## MQTT Broker Monitoring

Requires agent version **1.12.0+**. When MQTT monitoring is enabled for a host in the fivenines dashboard, the agent keeps a persistent background subscription to each configured broker and reports per-topic freshness every tick. This is the agent's first long-lived-connection feature; it relies on the bundled `paho-mqtt` client's own network thread, so nothing extra needs installing on the host.

### Scope (v1)

- MQTT **3.1.1** over TCP or **TLS**, username/password auth
- Subscriptions at **QoS 0 with a clean session** (the agent never publishes)
- Out of scope: MQTT 5, WebSockets transport, mTLS client certificates

### Collected Metrics

**Per broker:** connection `status` (connected / error / auth_error), an `error` detail, and `connected_age_s`.

**Per monitor** (a subscription filter, e.g. `iot/+/status`): `subscribed_age_s` (the alarm-arming input) and a `capped` flag, grouped by the concrete topics seen under it.

**Per topic:** `last_message_age_s` (any delivery), `last_live_seen_age_s` (RETAIN=0 deliveries **only** -- a stored retained replay is never counted as device liveness), `first_seen_age_s`, and, when payload capture is enabled, a truncated `last_payload` plus `last_payload_retained`. Everything is reported as an age in seconds, so the backend anchors freshness to its own receive time and agent clock drift is irrelevant.

### How It Works

1. Add MQTT brokers + topic monitors in the fivenines dashboard (host/port/TLS/credentials + topic filters)
2. The server sends the `mqtt` broker list to the agent via `sync_config`
3. Each tick the agent diffs desired-vs-current and only starts, stops, or resubscribes on an actual change (it never reconnects on an unchanged config, which would re-trigger retained replays)
4. A bounded per-topic snapshot is reported under `data["mqtt"]`; discovery is capped per monitor to bound memory under a topic storm

## VPN Monitoring (WireGuard + OpenVPN + Tailscale)

Requires agent version **1.16.0+** for WireGuard and Tailscale, **1.18.0+**
for OpenVPN. Each collector is enabled per host from the fivenines dashboard
and is off by default. They are fully independent: enable any combination.

### WireGuard

One `wg show all dump` per tick reports every interface and every peer:

- Per peer: last handshake **age**, cumulative rx/tx bytes, endpoint, AllowedIPs
  and the configured `PersistentKeepalive` interval
- Per interface: name, listen port and peer count (reported even when the
  interface has zero peers, so the per-interface rollups read an honest 0)

The dashboard turns each peer into its own row so a `wireguard_peer_stale`
incident fires per tunnel -- which is the point when a dead tunnel means blind
monitoring of everything behind it.

Two things worth knowing:

- **Peers without `PersistentKeepalive` are not watched by default.** WireGuard
  is silent by design, so an idle laptop with a three-hour-old handshake is
  perfectly healthy. The staleness alert only watches keepalive-configured
  peers, which are the ones that should be chattering.
- **Secrets never leave the host.** `wg show all dump` prints the interface
  private key and each peer's preshared key; the agent drops both and transmits
  only the peer's *public* key, which is public by construction and is the
  peer's durable identity.

**Privilege (changed in 1.17.6).** `wg show all dump` reads device state over
netlink, which needs root or `CAP_NET_ADMIN`, so the agent runs it through
`sudo -n` -- the same operator-granted, command-scoped pattern it already uses
for `smartctl`, `mdadm` and `fail2ban-client`. Add one rule to
`/etc/sudoers.d/fivenines`:

```
fivenines ALL=(root) NOPASSWD:NOLOG_OUTPUT: /usr/bin/wg show all dump
```

`sudo` matches the full argument list, so that grants exactly this one
read-only command and denies `wg set` and everything else. The agent process
itself gets no capability. `NOLOG_OUTPUT` keeps the dump -- which contains the
interface private key and every peer preshared key -- out of sudo's I/O log on
hosts that enable one; see [Full Monitoring](#full-monitoring-recommended).
Under sudo-rs, which has no I/O log and whose `visudo` refuses the tag, write
`fivenines ALL=(root) NOPASSWD: /usr/bin/wg show all dump`.

Until 1.17.6 the bundled systemd unit granted
`AmbientCapabilities=CAP_NET_ADMIN` instead. That line is gone: it applied to
every install whether or not it monitored WireGuard, and an *ambient*
capability is inherited across `execve` by every process the agent spawns --
effectively leaving "network root" (interfaces, routes, firewall rules, `tc`)
latent in the agent's whole process tree, on precisely the hosts where it
matters most. **If you already monitor WireGuard, add the sudoers rule when you
upgrade**: until you do, the collector reports a *collection failure*, never an
empty peer list, so existing peers and open incidents are preserved but no new
peer data arrives.

One upside of the change: WireGuard monitoring now works anywhere the sudoers
rule can be granted -- including OpenRC/Alpine (install `sudo`; Alpine ships
none) and user-level installs, which previously had no way to acquire the
capability short of running the agent as root. Name the account the agent
actually runs as in the rule: `fivenines` for a system install, your own user
for a user-level one.

**Peer names.** The dashboard labels peers by the `# Name = <alias>` comment
next to the `[Peer]` block in `/etc/wireguard/<interface>.conf`, the de-facto
convention. That file is root-only and is read directly, never through `sudo`
(the rule grants one dump command, not read access to a directory full of
private keys), so an agent running as `fivenines` will not see it and peers
fall back to a short key fingerprint; nothing else in the config is read.

### OpenVPN

One connection to each instance's **management unix socket** per tick reports,
for every OpenVPN 2.x daemon on the host:

- Per instance: name, mode (`server` / `client`), OpenVPN version, and how old
  the daemon's own status reading is
- Per connected client on a server instance: common name, real and virtual
  address, username, connected **age**, cumulative bytes in/out and the
  negotiated data channel cipher
- Per client instance: the connection state machine (`CONNECTED`,
  `RECONNECTING`, `WAIT`, `AUTH`, ...), which is where a down tunnel shows up

Unlike WireGuard, OpenVPN has no single kernel command that reports the whole
picture: state lives per daemon, behind an interface you have to turn on. That
is the only setup this collector needs.

**Enabling it.** Add two lines to each instance's config:

```
# /etc/openvpn/server/<name>.conf
management /run/openvpn-server/<name>.sock unix
management-client-group fivenines
```

then restart that instance:

```bash
sudo systemctl restart openvpn-server@<name>
```

Client instances are identical with `/run/openvpn-client/<name>.sock` and
`openvpn-client@<name>`; the legacy `openvpn@<name>` unit uses `/run/openvpn/`.
Those three directories are the only places the agent looks, and it globs them
for `*.sock` -- there is nothing to configure on the fivenines side beyond the
toggle, and the agent never reads your config files (they are root-only and
carry inline private keys).

**`management-client-group` must name the agent's PRIMARY group, and
`usermod -aG` will not do it.** OpenVPN checks the connecting process's
credentials at accept time and compares only its *primary* GID; a user carrying
the named group as a secondary group is refused. A standard system install is
already correct -- the `fivenines` user is created with its own `fivenines`
group as primary -- but for a user-level install name what `id -gn` prints:

```bash
id -gn fivenines      # system install  -> fivenines
id -gn                # user install    -> your own primary group
```

**The runtime directory needs a second step, and it differs by distro.** The
socket is world-accessible, but the *directory* it sits in is not, and an agent
that cannot traverse the directory never reaches the group check at all. These
are the modes the openvpn package's `tmpfiles.d` actually creates (measured on
Debian 12 / Ubuntu 24.04 / Rocky 9 -- note neither distro's units use
`RuntimeDirectory=`):

| Directory | Debian / Ubuntu | RHEL-family |
|---|---|---|
| `/run/openvpn-server` | `0710 root:root` | `0750 root:openvpn` |
| `/run/openvpn-client` | `0710 root:root` | `0750 root:openvpn` |
| `/run/openvpn` | `0755 root:root` | *(not shipped)* |

**On RHEL-family**, add the agent to the `openvpn` group. A *supplementary*
group is enough here, because directory traversal is an ordinary filesystem
check -- unlike `management-client-group` above:

```bash
sudo usermod -aG openvpn fivenines && sudo systemctl restart fivenines-agent
```

**On Debian and Ubuntu**, `0710 root:root` has no group to join, so there is
nothing to add the agent to. Either put the socket in `/run/openvpn` (mode
`0755`, readable, and the path the legacy `openvpn@` unit already uses):

```
management /run/openvpn/<name>.sock unix
management-client-group fivenines
```

or keep `/run/openvpn-server` and relax it once with a drop-in, which survives
package upgrades:

```bash
printf 'd /run/openvpn-server 0750 root fivenines -\n' \
  | sudo tee /etc/tmpfiles.d/openvpn-fivenines.conf
sudo systemd-tmpfiles --create && sudo systemctl restart openvpn-server@<name>
```

A missed step here never looks like a VPN that went away. The agent logs each
directory it could not read at error level; if a socket was found elsewhere, the
unreadable directory is reported as its own entry (so the tick is visibly
incomplete rather than quietly short), and if no socket was found anywhere the
whole reading is reported as a collection failure rather than as "no instances".

**Verifying it.** Do **not** test this with `test -r` or `test -w` on the
socket. OpenVPN creates it world-accessible (mode `0777`), so a file test
succeeds for every user on the box even when the daemon will refuse the
connection -- it tells you nothing. Connect instead and look for the greeting:

```bash
sudo -u fivenines python3 -c "import socket; s=socket.socket(socket.AF_UNIX); \
  s.settimeout(3); s.connect('/run/openvpn-server/<name>.sock'); \
  print(s.recv(200).decode() or 'REFUSED (check management-client-group)')"
```

An authorized agent sees `>INFO:OpenVPN Management Interface Version 5 ...`. A
refused one gets an immediate empty read, because the daemon accepts the
connection and closes it without a word. The agent's startup capabilities
banner reports the same thing as `openvpn` available or pending.

> **Security caveat, stated rather than buried.** The OpenVPN management
> interface has **no read-only level**. Anything that can talk to the socket can
> also `client-kill` a session or signal the daemon to stop. The agent only ever
> sends `version`, `status 3`, `state` and `quit`, but the *capability* is there, and it
> is granted to every member of the group you name -- so name a group that has
> only the agent in it. This is the same trust the HAProxy `level operator`
> stats socket already carries. **TCP management** (`management 127.0.0.1 7505`)
> is deliberately not supported: it is reachable by every local user with at
> best an optional password file, which is a worse posture than the socket. The
> agent never sends a management password, so an instance whose socket is
> password-protected is reported as unreadable rather than opened.

**What the readings mean.** A client that disappears from a successful reading
is genuinely disconnected. An instance whose socket cannot be read is still
listed, with the reason, and its existing data is frozen rather than cleared --
one broken instance never invalidates the others. A host where OpenVPN is
running but no instance exposes a socket reports a *collection failure*, never
"zero instances", so forgetting the two lines above can never look like every
tunnel having been torn down.

Two bounds matter if you run many instances on one box. The instance loop shares
a **25-second budget** and starts from a rotating position each tick, so a
wedged daemon costs the instances behind it on *that* tick (they are listed with
a timeout reason, frozen rather than cleared) but never permanently: over a few
ticks every instance gets its turn. And past **64** management sockets the whole
tick is reported as a collection failure rather than a truncated list, because a
short list is indistinguishable from a shrunken one and everything past the cut
would be pruned. Both are logged at error level.

Sessions sharing a common name (`duplicate-cn`, or a site reconnecting before
its old session times out) are reported as **one client with a session count**,
with bytes summed and the connect time taken from the oldest session. Otherwise
a roaming client would mint a brand-new row every time its link flapped.

Out of scope: **OpenVPN Access Server** (it has its own REST API and `sacli`)
and the **OpenVPN 3 client** (no management socket). Status *files*
(`status <path>`) are not read either -- three formats, a path only readable
out of a root-only config, and usually mode `0600`; the socket makes them
redundant.

### Tailscale

One `tailscale status --json` per tick reports:

- `backend_state` verbatim (`Running` / `Stopped` / `NeedsLogin` / ...)
- The node's **key expiry** instant, so the dashboard can alert days ahead
- Tailnet rollups: peers total and peers online

This half exists for one failure mode: an expired node key silently drops the
machine off the tailnet. tailscaled stays alive, flips to `NeedsLogin`, and
nothing on the box logs an error while every tailnet-only service stops
answering.

No extra privilege is needed, and it works identically on Linux and Windows
(the agent has no macOS build). Only the tailnet-wide rollups are sent, never per-peer rows: every node
sees every peer, so per-peer series would cost hosts x peers across a fleet.
A node whose key expiry is disabled in the admin console reports "no expiry"
rather than a fabricated countdown.

## Ubuntu Pro Entitlement

Requires agent version **1.16.1+**. On Linux hosts the agent reports whether the
machine is attached to an Ubuntu Pro subscription and **which Pro services are
actually enabled** on it. There is nothing to configure and nothing to turn on:
collection is unconditional and a host without the `pro` client simply reports
"could not determine".

This exists for the vulnerability scanner. When the only published patch for a
CVE lives in an Ubuntu Pro archive (ESM, FIPS), the finding is filed under
"fixable only with a subscription" instead of in the work queue. That is correct
for a machine that is not attached, and needlessly pessimistic for one that is --
an attached host can `apt install` the fix today. This signal is what lets the
dashboard tell the two apart.

The service list is the load-bearing half, not the attachment flag. A machine
can be attached with every service disabled (`pro disable esm-infra` is one
command), and each Ubuntu Pro archive pocket is opened by one specific service --
`esm-infra` does not unlock a FIPS-only fix. Only services reported as **enabled**
are sent.

Read from `pro api u.pro.status.is_attached.v1` and
`pro api u.pro.status.enabled_services.v1`, falling back to
`/var/lib/ubuntu-advantage/status.json` for clients too old to implement those
endpoints. **No extra privilege is needed** -- the agent reads the world-readable
machine token, not the root-only one. The reading is cached for 15 minutes, since
it changes about once in a machine's lifetime.

A `pro` that is missing, times out or errors reports "could not determine" and
the dashboard keeps whatever it last knew. It is never reported as "not
attached": a hiccup is not evidence that a machine detached, and treating it as
one would bounce that host's findings between the two buckets on every miss.

## Ceph Cluster Monitoring

Requires agent version **1.9.0+**. When Ceph monitoring is enabled for a host in the fivenines dashboard, the agent polls `ceph status`, `ceph df` and `ceph osd tree` and reports cluster health (status + active checks), monitor quorum, OSD up/in counts, PG states (degraded/inactive/undersized), raw capacity and per-host OSD counts. Multiple clusters per host are supported (each entry can carry its own `--cluster` name, config file and keyring).

Agent version **1.13.0+** adds a Datadog-parity second tier from the same targets (no extra config): client I/O throughput/IOPS and recovery/rebalance progress (curated out of `ceph status`), nearfull/full OSD counts (from the `OSD_NEARFULL`/`OSD_FULL` health checks), per-pool usage (from `ceph df`), and two additional read-only commands -- `ceph osd perf` (per-OSD commit/apply latency) and `ceph osd df` (per-OSD fullness). Each new command is independently isolated: a failure or timeout leaves its section absent without affecting the core metrics, and the server presence-guards every field, so older agents keep reporting unchanged.

### Requirements

The `ceph` CLI must be present on the host:

```bash
# Debian/Ubuntu
sudo apt install ceph-common

# RHEL/Rocky/CentOS
sudo yum install ceph-common
```

**Containerized Ceph (Kolla-Ansible, cephadm, Rook):** on these deployments the host often has no `ceph` binary -- the CLI lives inside a container. The agent detects this and skips Ceph collection gracefully, but to monitor the cluster you must install `ceph-common` on the host (plus a copy of `ceph.conf` and the keyring below, e.g. via `cephadm shell -- ceph auth get-or-create ...` or by copying them out of the container). A shell alias to `cephadm shell` is not enough: the agent needs a real `ceph` executable in `PATH`.

### Authentication (no sudo required)

The agent authenticates with a least-privilege cephx identity, `client.fivenines`, read-only on mon and mgr. Create it on any node with admin keys:

```bash
sudo ceph auth get-or-create client.fivenines mon 'allow r' mgr 'allow r' \
  -o /etc/ceph/ceph.client.fivenines.keyring
sudo chown fivenines /etc/ceph/ceph.client.fivenines.keyring
sudo chmod 600 /etc/ceph/ceph.client.fivenines.keyring
```

`/etc/ceph/ceph.client.fivenines.keyring` is on the standard keyring search path, so no extra agent configuration is needed -- the default target polls the local `ceph` cluster with `--name client.fivenines`. `/etc/ceph/ceph.conf` must be readable by the `fivenines` user (it is world-readable on standard installs; on Proxmox VE it is not, see [below](#proxmox-ve-ceph-managed-by-proxmox)). The server-side target also has fields for a cluster name, a config path, a keyring path and a client id, but no dashboard screen sets them yet: every host polls the default target described here.

### Proxmox VE (Ceph managed by Proxmox)

On a Proxmox VE node whose Ceph was set up by Proxmox (`pveceph`, or the Ceph panel of the web interface), the cluster's configuration is `/etc/pve/ceph.conf`, and `/etc/ceph/ceph.conf` is a link to it. The Proxmox cluster file system (pmxcfs) serves every file under `/etc/pve` as `root:www-data`, mode 0640, and its permissions cannot be changed: the `fivenines` account cannot read the cluster's configuration, so `ceph` cannot find the monitors.

Do not add `fivenines` to the `www-data` group to work around it: that group also reads the private keys of every node's web certificate (`/etc/pve/nodes/*/pve-ssl.key`, `pveproxy-ssl.key`) and `/etc/pve/pve-www.key`.

Instead, the [system installer](#standard-installation-linux), every [update](#standard-update-with-sudoroot) and the [automatic updater](#automatic-updates-linux-system-installation), at each release it switches the agent to or rolls it back to, all of which run as root, write `/etc/fivenines_agent/pve_ceph.conf` (owned by `fivenines`, mode 0600) with what a Ceph client reads from `/etc/pve/ceph.conf`: the `fsid`, the monitors (`mon_host`, or the `mon_addr` of each `[mon.<id>]` section on older nodes), and the `auth_*` and `ms_*` client settings. Nothing else is copied, in particular not the `keyring = /etc/pve/priv/$cluster.$name.keyring` line Proxmox writes, which would send `ceph` looking for the agent's key in `/etc/pve/priv` (root only). A `ceph.conf` holds no secret. When the dashboard sends no config path for the default `ceph` cluster, `CEPH_CONF` is not set in the agent's environment and `/etc/ceph/ceph.conf` cannot be read, the agent runs `ceph` with `--cluster ceph -c /etc/fivenines_agent/pve_ceph.conf` (`--cluster ceph` keeps the key at `/etc/ceph/ceph.client.fivenines.keyring`: `ceph` would otherwise name the cluster after the file, `pve_ceph`). There is nothing to configure: install or update the agent (the install creates the `fivenines` account the key is given to), then create the `client.fivenines` key with the commands [above](#authentication-no-sudo-required), which work on Proxmox VE as they are (`/etc/ceph` is a real directory there, only `ceph.conf` in it links to `/etc/pve`).

- **After a change of monitors** (one added, removed or given a new address), run the update again on each node with the agent: only an install, an update or a release switch of the automatic updater rewrites the copy (the updater rewrites it only while the agent is stopped, so never between two switches). Until then, a copy whose monitors no longer answer reports the cluster as unreachable, with an error message that names the copy and says to run the update.
- A node without `/etc/pve/ceph.conf` gets no copy, and an update removes the copy once the node no longer has one. While the Proxmox cluster file system is down (`pve-cluster` stopped), the copy is kept as it is, and so it is when `/etc/pve` does not answer within 10 seconds (the install or update goes on without it). A file of your own at that path (one whose first line is not the installer's) is never overwritten nor removed. If `/etc/fivenines_agent` is left owned by another account than `fivenines` (it is root's only while the copy is written), no agent can start: the updater gives a root-owned one back, otherwise it prints the `chown` and `chmod` to run, and puts the previous release back without counting the failure against the new one.
- A [user-level installation](#user-level-installation-no-sudoroot-access) runs without root and writes no copy. Move it to the system installation first (`sudo bash fivenines_setup.sh --from-user`, see [Switching Between User-Level and System Installation](#switching-between-user-level-and-system-installation)).

The `use_sudo` per-cluster option is accepted but **reserved**: this version always uses keyring auth (the agent logs a notice and proceeds). No sudoers entry is needed or honored for Ceph.

### Capability Detection

The capabilities banner reports Ceph as available when the `ceph` CLI is found in `PATH` (`requires ceph CLI + client keyring` otherwise). Cluster reachability and keyring validity are deliberately NOT part of the capability probe -- a cluster outage or auth failure is reported as data (an unreachable cluster with an error type), so monitoring does not go blind exactly when the cluster breaks.

## AI Inference Serving (vLLM and SGLang)

Requires agent version **1.17.0+** (vLLM) / **1.17.1+** (SGLang). Both are
enabled per host from the dashboard and are plain HTTP scrapes of the inference
server's own Prometheus endpoint -- no capability gate, no extra package, and
they work anywhere the agent runs. Configure `metrics_url`, plus optionally
`auth_header_name` / `auth_header_value` and `verify_ssl`.

This is the serving layer *above* the [NVIDIA GPU metrics](#permissions), and it
exists for one failure mode those cannot see: **the inference server crashed or
wedged while every GPU still reads green**. GPU utilisation, memory and
temperature all look healthy on a box whose vLLM process OOM-died -- only the
serving endpoint knows.

Both collectors report a reachability envelope and **never** a bare "no data", so
the dashboard can tell "the server is down" (the signal) apart from "the
collector is off". Per served model you get request counts and running/waiting
queue depth, token throughput, KV-cache utilisation, prefix-cache hit rate, and
the end-to-end / time-to-first-token / inter-token latency histograms. Counters
and histogram sums ship raw -- the dashboard derives every rate -- and a metric
the server does not publish simply omits its key rather than being reported as
zero.

Two edges that would otherwise read as outages:

- **vLLM** (default `http://127.0.0.1:8000/metrics`). A 2xx response with zero
  `vllm:*` metrics means `reachable`, not down: launching with
  `--disable-log-stats` is a supported configuration. vLLM has also renamed
  several metrics across versions and exposes both spellings during the
  deprecation window; the agent folds each pair onto one canonical key so a
  metric is never double-counted.
- **SGLang** (default `http://127.0.0.1:30000/metrics`). Metrics are **opt-in**:
  SGLang publishes `sglang:*` samples only when launched with
  `--enable-metrics`. A reachable server reporting no models is therefore the
  expected stock-launch state, and the dashboard prompts you to add the flag
  rather than raising an outage.

On multi-GPU deployments the two engines differ in a way that matters: vLLM's
data-parallel engines each serve a share of the traffic, so their counters add
up, while SGLang's tensor-parallel ranks each report the *same* scheduler
reading, so summing them would multiply throughput by the TP degree. The agent
reduces each accordingly.

## Application Integrations

The agent can collect metrics from various applications when configured.

### Apache

Collects metrics from Apache's `mod_status` machine-readable endpoint
(`server-status?auto`). Works with both `mpm_prefork` and `mpm_event`:
- Requests/sec and bytes/sec
- Busy/idle workers (the dashboard derives worker utilization %)
- Total accesses and kBytes served (cumulative counters)
- Scoreboard: per-state worker distribution (waiting, reading, sending,
  keepalive, closing, ...)

Requires the `mod_status` module enabled (`a2enmod status` on Debian/Ubuntu;
often on by default) and a `server-status` handler:
```apache
<Location "/server-status">
    SetHandler server-status
    Require local
</Location>
```
Scrapes `http://127.0.0.1/server-status?auto` by default; `?auto` is appended
automatically if the configured URL omits it. All derived values (worker
utilization %, request/byte rates) are computed server-side from these raw
fields.

### Caddy

Collects metrics from Caddy's admin API (default: `http://localhost:2019`):
- Reverse proxy upstreams: requests and failures per upstream, and their
  health where Caddy reports it. Caddy 2.5.2 and later no longer report an
  upstream's health on the admin API, so it reads unknown there.
- HTTP server configuration
- TLS automation policies
- The local certificate authority's names (PKI)

A part the agent cannot read (the endpoint fails or answers something else)
is reported as unknown, never as zero.

Caddy's admin API is enabled by default. No additional configuration required.

### Nginx

Collects metrics from Nginx's stub status module:
- Active connections
- Reading/writing/waiting connections
- The Nginx version, from the `Server` header (unknown when a proxy in front
  removes the header; the connection counts are still collected)

Requires the `stub_status` module enabled in Nginx config:
```nginx
location /nginx_status {
    stub_status;
    allow 127.0.0.1;
    deny all;
}
```

### HAProxy

Reads HAProxy's `show stat` output and reports one row per **frontend**,
**backend** and **server**:

- Verbatim `status` (`UP` / `DOWN` / `MAINT` / `DRAIN` / `no check` and the
  transitional `UP 1/3` forms)
- Current sessions and the session limit, and current queue depth
- Cumulative 4xx and 5xx responses, retries, and bytes in/out
- Health-check status and check duration

Available in agent version **1.14.3+**. All counters are raw cumulative values;
the dashboard derives the rates and drives a per-backend "backend down" alert --
with `MAINT`/`DRAIN` kept distinct from `DOWN`, so planned maintenance never
pages.

Two transports, and the **stats socket is preferred** because it needs no web
exposure of the stats page:

```
# haproxy.cfg -- stats socket (Linux only; the agent's default path is
# /run/haproxy/admin.sock). "level admin" is NOT required: the agent only
# ever issues "show stat".
global
    stats socket /run/haproxy/admin.sock mode 660 group fivenines level operator
```

The socket must be readable by the `fivenines` user -- the `mode`/`group`
settings above are what grant that. Otherwise, point the agent at the HTTP CSV
endpoint instead (cross-platform, and the only option on non-Linux hosts); the
agent appends HAProxy's `;csv` modifier itself, and HTTP basic auth is supported:

```
frontend stats
    bind 127.0.0.1:8404
    stats enable
    stats uri /stats
```

An unreachable socket or endpoint is reported as a collection failure rather than
"zero proxies", so a restarting HAProxy never resolves an open backend-down
incident. On very large deployments `server` rows are capped at 400, sorted
problems-first so `DOWN`/`MAINT`/`DRAIN` servers are kept ahead of healthy ones;
a capped tick is flagged so the dashboard knows not to prune the rows it did not
receive.

### PHP-FPM

Collects the FPM status page for every pool and reports per-pool saturation --
`max children reached`, listen queue depth and its high-water mark, active /
idle / total processes, slow requests, and accepted-connection counts. Available
in agent version **1.13.1+**. This is the usual root cause behind "the site is
slow": the pool is out of workers, not the database.

Three ways to point the agent at it:

- **HTTP** -- scrape the status page through your web server, like the Nginx and
  Apache integrations. One URL is one pool. Redirects are not followed (agent
  version **1.17.4+**) -- point the agent at the status page's final URL.
- **Direct FastCGI** -- `unix:///run/php/php8.2-fpm.sock/status` or
  `tcp://127.0.0.1:9000/status`. The agent speaks FastCGI itself (pure Python, no
  extra dependency), so `/status` never has to be exposed through the web server
  at all. This is the security-friendlier setup.
- **`auto`** -- discover every pool from the FPM `pool.d` configs
  (`/etc/php/*/fpm/pool.d/*.conf` and the equivalents on other distributions) and
  poll each over its own socket. Multi-pool hosts come for free.

Requires `pm.status_path` to be set in each pool's config (e.g.
`pm.status_path = /status`) and the socket to be readable by the `fivenines`
user for the direct-FastCGI and `auto` transports.

If **any** known pool fails to answer, the whole tick is reported as a collection
failure rather than as a shorter array. A pool silently missing from the array
would read as "the operator deleted that pool" and resolve its open saturation
incident -- unknown is not recovered. A pool you genuinely removed simply stops
being discovered and is pruned normally.

### PostgreSQL

Collects metrics via a direct connection (pure-Python `pg8000` driver, no `psql` binary required):
- Connection counts by state
- Database statistics (transactions, cache hit ratio)
- Database sizes
- Replication lag (for replicas)
- Lock counts

Requires appropriate database credentials. The password is the configured one,
else `PGPASSWORD`, else the first matching line of the pgpass file
(`PGPASSFILE`, or libpq's default for the user the agent runs as: `~/.pgpass`,
`%APPDATA%\postgresql\pgpass.conf` on Windows). The agent skips a pgpass file
it cannot read and, as libpq does outside Windows, one that group or others can
access: keep it owned by the agent's user, mode `0600`.

A failed connection is reported with its cause (connection refused, timeout,
unreachable, authentication failure), so the dashboard can tell an outage apart
from a credentials problem. A server that asks for a password the agent did not
find is an authentication failure, including over SCRAM-SHA-256, the default
since PostgreSQL 14 (agent **1.20.5+**).

### MySQL / MariaDB

Collects metrics over one connection per collection, with a driver built into
the agent: no `mysql` client is needed on the host (agents up to 1.24.0 ran the
`mysql`/`mariadb` client and reported nothing where it was not installed). Works
with MySQL 8+ and MariaDB. Reports a reachability status so the dashboard can tell
an outage apart from a credentials problem. Available in agent version
**1.11.4+**:

- Reachable / unreachable / config-error status with the underlying error
- Connections and `max_connections`; queries, slow queries, aborted connects
  (raw counters; the dashboard derives rates)
- Uptime and server version
- InnoDB buffer-pool hit ratio and usage (computed)
- Replication status and lag for replicas, per replication channel, so a
  multi-source replica reports every source (`SHOW REPLICA STATUS` on MySQL,
  `SHOW ALL REPLICAS STATUS` on MariaDB, with the older spellings as
  fallbacks). Agents up to 1.24.1 reported only the last channel listed (on
  MariaDB, only the default connection)
- Galera / wsrep cluster state on MariaDB/MySQL Galera nodes (cluster size and
  status, local state, ready/connected, flow-control pause and receive-queue
  averages), read only when the server's `wsrep_on` is `ON`: on any other
  server these keys are simply absent. Available in agent version **1.15.0+**;
  before the collector moved to its built-in driver, a MariaDB without Galera
  also reported a "Disconnected" cluster of size 0.

Requires a database account. It needs no privilege for the status, version,
connection and Galera metrics; replication status needs `REPLICATION CLIENT` on
MySQL and on MariaDB before 10.5, and `SLAVE MONITOR` on MariaDB 10.5.9+ (where
`REPLICATION CLIENT` became `BINLOG MONITOR`, which does not cover it). MariaDB
10.5.2 to 10.5.8 have no `SLAVE MONITOR` and need `REPLICATION SLAVE ADMIN`
instead. Without it the replication section is simply left out:

```sql
CREATE USER 'fivenines'@'localhost' IDENTIFIED BY 'a-strong-password';
GRANT REPLICATION CLIENT ON *.* TO 'fivenines'@'localhost';  -- MySQL, MariaDB < 10.5
GRANT SLAVE MONITOR ON *.* TO 'fivenines'@'localhost';       -- MariaDB 10.5.9+
```

Where it connects follows what the `mysql` and `mariadb` clients did:

- `localhost` (the default) means the local server's **unix socket** when one
  exists at the distributions' default paths (`/run/mysqld/mysqld.sock`,
  `/var/run/mysqld/mysqld.sock`, `/var/lib/mysql/mysql.sock`,
  `/run/mysql/mysql.sock`, `/var/run/mysql/mysql.sock`) and the port is 3306,
  and TCP to `127.0.0.1` on that port otherwise -- a MySQL running in Docker
  with its port published, or a second instance on another port. The agent
  does not read `my.cnf`: a socket moved elsewhere, or a server on another
  port that is only reachable through its socket (the `mysql` client used the
  socket for `localhost` whatever the port), must be configured as the socket
  path.
- Any other host is reached over TCP.
- TLS is used when the server offers it, without certificate verification,
  as the `mysql` client does by default. A server whose TLS the agent cannot
  negotiate (only TLS 1.0/1.1) is read without TLS.
- Accounts using an authentication plugin that sends the password in clear
  (`mysql_clear_password`, or `dialog` for PAM) only work through the unix
  socket. MariaDB accounts using `ed25519` are not supported.

### MongoDB

Monitors the `mongod` (or `mongos`) running on the agent's own machine, over
a direct, read-only connection (agent **1.22.0+**; MongoDB 4.4 to 8.x). No
client binary is needed: the driver (pymongo) ships inside the agent.

- Every process: uptime, connections, operation and document counters,
  network traffic, memory (resident and virtual), page faults, WiredTiger
  cache and read/write tickets, global lock queues, asserts, cursors and
  cumulative operation latencies (raw counters; the dashboard derives rates)
- On a replica set member: the member's whole view of its set -- set name and
  `replicaSetId`, term, and for every member its state, health, replication
  lag (to the millisecond from agent **1.24.0**; in whole seconds before, and
  on MongoDB 4.4.1, whose reply has no millisecond time), heartbeat ages, sync
  source and configuration (priority, votes, hidden, arbiter, delay) -- plus
  the oplog window
- Storage (agent **1.24.0+**), on a standalone, primary or secondary outside
  a sharded cluster: per database, the logical data size, the size on disk
  (compressed) and the index size, with MongoDB's own databases (`admin`,
  `config`, `local`, where the oplog lives) marked as such. `dbStats` walks
  every collection, so the sizes are read at most every 10 minutes, at most
  100 databases at a time (a larger host is read over several rounds), within
  5 seconds: a database whose `dbStats` takes longer is not read. Not
  in a sharded cluster (`mongos`, shard and config server members): MongoDB
  8.0 refuses `dbStats` on an application database over a direct connection
  to a shard, and logs an error each time
- Arbiters, uninitiated and removed nodes, config servers, shard members and
  `mongos` routers are recognised; a shard member, config server or `mongos`
  reports which config server set (which sharded cluster) it belongs to

**Install the agent on each member.** Each agent reads only its own `mongod`
and never connects to another member, yet each member's view describes the
whole set: the dashboard merges the views of every member (by the set's
`replicaSetId`), so the set stays monitored when any one member, its machine or
its agent goes down. Replication lag and heartbeat ages are computed from the
`mongod`'s own reply, never from the host clock.

**Create a dedicated user.** `clusterMonitor` covers every command the agent
sends but the oplog read (`listDatabases` and `dbStats` included); `read` on
`local` adds the oplog window. That second
role is optional and broad: it lets the account read the oplog's contents
(every recent write to every database), although the agent only asks for the
first and last entries' timestamps. Without it, only the oplog window reads as
not authorized. Everything the agent sends is read-only:

```javascript
db.getSiblingDB("admin").createUser({
  user: "fivenines",
  pwd: passwordPrompt(),
  roles: [{ role: "clusterMonitor", db: "admin" }, { role: "read", db: "local" }]
})
```

Run it on the primary of a replica set (the user replicates to every member).
On a sharded cluster, create it through a `mongos` for the routers, and on the
primary of each shard and of the config server set for their members. A user
that lacks a privilege does not break the collection: the agent stays
connected and reports the missing sections as not authorized.

**Connection.** The agent connects to `127.0.0.1:27017` by default. Set `host`
to a name the server certificate carries when TLS is on (a certificate issued
for `db1.internal` does not match `127.0.0.1`). With TLS, the certificate is
verified against the agent's bundled public CA set, not the OS trust store:
a certificate from an internal CA needs `tls_ca_file`. `MONGODB-X509`
authenticates with `tls_certificate_key_file`, whose key must not be encrypted.
A unix socket path ending in `.sock` works too (not on Windows), but `mongod`
creates its socket mode 0700, so the agent's `fivenines` user usually cannot
use it. An arbiter stores no users: the agent
on an arbiter reports it as such even when credentials are configured.

Each collection is bounded: 5s to connect and authenticate, 15s for the
commands, and a hard 20s limit, so an unresponsive `mongod` never stalls the
agent. Each collection opens two short connections (the driver's monitor and
one for the commands), which `mongod` logs at its default verbosity.
`--dry-run` tries the local `mongod` on port 27017 without credentials (5s more
when nothing listens there).

### Redis / Valkey

Collects metrics from a single `INFO` call over the Redis protocol. Works with
Redis and [Valkey](https://valkey.io) (the collector also reports
`valkey_version` when present). Deepened in agent version **1.11.0+**:

- Version and uptime (`valkey_version` on Valkey)
- Connected/blocked clients, commands processed, ops/sec
- Memory: used memory, `maxmemory` limit, fragmentation ratio
- Keyspace hits/misses (the dashboard derives the hit ratio)
- Evicted/expired keys, per-database key counts
- Replication: role, connected replicas, replication offset, per-replica
  state/offset/lag (master) and link status/lag (replica)
- Persistence: last RDB save time, last background-save status, AOF enabled

Connects to `localhost:6379` by default; an optional password is supported and
is sent with length-prefixed protocol framing (agent version **1.17.4+**), so a
password containing spaces or other special characters works verbatim. All
derived values (memory usage %, hit ratio, RDB age, replication lag) are
computed server-side from these raw fields.

### Memcached

Collects a snapshot from a single `stats` command over the Memcached text
protocol (one short-lived TCP connection, no extra dependency). Available in
agent version **1.14.4+**:

- Server version and uptime
- Current connections, stored bytes vs the `limit_maxbytes` ceiling
- Raw cumulative counters: get hits/misses, get/set commands, evictions,
  expired-unfetched items (the dashboard derives the hit ratio and rates)

Connects to `127.0.0.1:11211` by default; set `host`/`port` to point elsewhere.
A refused connection, timeout, or malformed reply reports as a collection
failure, so a transient outage is never mistaken for an empty cache.

### RabbitMQ

Polls the RabbitMQ **management API** over HTTP (default
`http://127.0.0.1:15672`) and reports broker health plus per-queue backlog.
Available in agent version **1.14.2+**:

- Broker version and reachability, with the failure reason (connection refused,
  timeout, authentication failure, HTTP error) when it is down
- Local node health: memory and disk **alarms**, file-descriptor and socket
  usage against their limits -- the headroom metrics that predict an outage
  before it lands
- Per queue: `messages`, `messages_unacknowledged`, consumer count, and raw
  cumulative publish/deliver counters

Enable the management plugin and create a least-privilege monitoring user -- the
`monitoring` tag grants read access to the API without any permission on the
queues themselves:

```bash
rabbitmq-plugins enable rabbitmq_management
rabbitmqctl add_user fivenines 'CHANGE_ME'
rabbitmqctl set_user_tags fivenines monitoring
rabbitmqctl set_permissions -p / fivenines "^$" "^$" "^$"
```

The three empty regexes deny configure, write and read on every resource: the
`monitoring` tag alone is what the API needs, so this user can observe the broker
but cannot publish, consume, or reconfigure anything.

The queue list is **bounded** on brokers with thousands of queues: the agent
sends the top queues by depth, the top by unacknowledged messages, and any queue
you explicitly name -- the unacknowledged dimension is not redundant, since a
small queue whose consumers are stuck is exactly the case an alert exists for. A
`queues_total` field always carries the broker's true count so the dashboard can
show that the list is a sample. A dead broker or a queue listing that came back
incomplete is reported as unreachable rather than as a shorter list, so queue
rows are never pruned and an open backlog incident cannot falsely resolve.

Management-API responses are read under a size cap and a wall-clock deadline,
and redirects are not followed (agent version **1.17.4+**) -- point `url` at
the management API's final address.

### Prometheus / VictoriaMetrics

Monitors the health of a **Prometheus or VictoriaMetrics server** itself
(default `http://127.0.0.1:9090`) -- who watches the watcher. Available in agent
version **1.14.1+**. When your TSDB dies, the whole observability stack goes dark
silently: nothing reports the outage, because the thing that reports outages is
the thing that is down.

- Reachability, flavor (Prometheus vs VictoriaMetrics) and version
- **Prometheus**: head series, storage bytes, WAL corruptions, rule-evaluation
  failures, dropped alert notifications, and -- from the targets API -- how many
  scrape targets exist and how many are down
- **VictoriaMetrics**: free disk space (the critical one -- VM refuses inserts
  once it drops below its threshold), data size, active series, new series
  created, slow inserts and ignored rows

Counters ship raw; the dashboard derives the rates. A metric the server does not
publish omits its key rather than being reported as zero, and no target or rule
keys are sent for a single-node VictoriaMetrics, which scrapes nothing.

Auth is optional -- a custom header (`auth_header_name` / `auth_header_value`) or
HTTP basic auth, with `verify_ssl` configurable.

Reachability means exactly one thing: the server answered `/metrics`. A 2xx
response yields "reachable" even if the flavor is unrecognised, no expected
metric is present, or the follow-up targets API is locked down -- an agent-mode
Prometheus is a normal deployment, and an agent-side parsing gap must never page
you with "your Prometheus is down". Only a connection-level failure -- refused,
timeout, TLS error, auth failure, non-2xx -- reports as unreachable. Redirects
count as non-2xx: the agent never follows them (agent version **1.17.4+**), so
the configured `url` must be the final address. Response bodies are read under a size
cap and a wall-clock deadline, so a misdirected URL can neither grow the
agent's memory without bound nor stall its collection loop.

## Contribute

Feel free to open a PR/issues if you encounter any bug or want to contribute.
[CONTRIBUTING.md](CONTRIBUTING.md) covers the development workflow, the test
policy and how security-check findings are handled. Report security issues
privately, as described in [SECURITY.md](SECURITY.md).

## Contact

You can shoot me an email at: [sebastien@fivenines.io](mailto:sebastien@fivenines.io)
