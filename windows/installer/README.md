# MSI installer

This directory builds the Windows MSI installer for the fivenines agent.

- Install location: `%ProgramFiles%\fivenines-agent\` (admin-write-only).
- Config dir: `%ProgramData%\fivenines_agent\` with a restrictive ACL, created
  (or secured) by the account step, not by Windows Installer.
- Service: registered as `fivenines-agent` (Automatic Delayed Start, restarted
  after a failure 10s, 30s then 60s later, the count reset after an hour) running
  as a dedicated low-privilege local account (a domain account on a domain
  controller, see "Domain controllers" below) in the Performance Monitor Users
  group (D12). WMI Storage-namespace read access is delegated to that account
  by `DelegateWmiStorageNamespace.ps1` (D19) so disk-health works. The
  service keeps only `SeChangeNotifyPrivilege` (its required-privileges list,
  `ConfigureServicePrivileges`).
- Token: passed via the **hidden** `TOKEN` MSI property (D21). Written to
  `%ProgramData%\fivenines_agent\TOKEN` by `CreateServiceAccount.ps1`, through
  the config directory's handle, so only the service account, Administrators,
  and SYSTEM have access (F1).

## Files

- `Product.wxs` - WiX 4 source. Components, service registration, ACL
  components, and the security custom-action hookups.
- `CreateServiceAccount.ps1` - deferred custom action: creates (or rotates)
  the service account, joins its groups, grants SeServiceLogonRight, creates
  or secures the config and log directories, writes TOKEN with a restrictive
  ACL, and flips the service to the account.
- `DelegateWmiStorageNamespace.ps1` - deferred custom action: grants the
  service account read access to `root\Microsoft\Windows\Storage` so the
  disk-health collector can query `MSFT_PhysicalDisk` without admin.
- `UpdateHelper.ps1` - the optional Windows Update helper (WIN.3), off unless
  asked: `UPDATEHELPER=1` installs it (`InstallUpdateHelper`, after
  `StartAgentService`, `Return="check"`: the operator asked, so a refusal
  fails a first install, while on an upgrade `InstallUpdateHelperOnUpgrade`,
  `Return="ignore"`, only logs it; `RegisterUpdaterTask` runs after the
  helper's actions, since a rollback removes no scheduled task), an install without the property re-applies the choice
  recorded under `HKLM\SOFTWARE\Five-Nines.io\fivenines-agent`
  (`UpdateHelper`; `KeepUpdateHelper`, `Return="ignore"`), `0` removes it, and
  a full uninstall removes it (`RemoveUpdateHelper`, before RemoveFiles, never
  under `UPGRADINGPRODUCTCODE`). It registers the SYSTEM task
  `\Fivenines\fivenines-agent-update-helper` (hourly,
  `fivenines-agent-windows-amd64.exe --windows-update-snapshot`, IgnoreNew,
  30 minutes, the install folder as working directory) only for an executable
  no account but SYSTEM, Administrators and TrustedInstaller can change, and
  makes `%ProgramData%\fivenines_update_helper` through handles:
  `O:BAG:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OI;0x1200a9;;;<agent SID>)`,
  created with that descriptor in the call; a directory already there is
  used only when it passes the reader's own trust check
  (`windows_update_common.trust_refusal`: no reparse point, owner SYSTEM or
  Administrators, no write right for anyone else, no ACE the check does not
  know), then given that descriptor; the C# check compiles in a private
  directory under `%SystemRoot%\Temp`. Also `-Enable`, `-Disable`, `-Status`
  for an installed agent. Tests: `tests/test_windows_update_helper_installer.py`
  (static), windows.yml's `smoke-msi-helper` job.

## Rules the custom actions keep

- **No principal by name.** Group and built-in account names are translated
  with the OS install language, so `Performance Monitor Users`, `Users`,
  `BUILTIN\Administrators` and `NT AUTHORITY\SYSTEM` are looked up by their
  well-known SID (S-1-5-32-558, -545, -544, S-1-5-18), errors are matched by
  HRESULT rather than message. A lookup by English name fails on a
  non-English Windows.
- **No LocalAccounts cmdlets for the account.** `Get-LocalUser`,
  `Get-LocalGroup`, `Set-LocalUser` and `Add-LocalGroupMember` enumerate SAM one
  entry at a time and drop any reply carrying more than one, which is what a
  domain controller's directory-backed SAM sends: on a DC they find nothing
  (only `New-LocalUser` works, so v1.22.0 created the account, then failed with
  "Group Performance Monitor Users was not found" on an English DC). The account
  and its groups go through the ADSI WinNT provider (`WinNT://<ComputerName>`,
  the NetUser*/NetLocalGroup* APIs), which is the local SAM on a member server
  and the domain on a DC.
- **No secret in the log.** TOKEN and SERVICEACCOUNTPASSWORD are hidden
  properties, and so is the CreateServiceAccount property the SetProperty
  action copies them into, with `HideTarget` on the custom action: otherwise
  the verbose log (which the bootstrap scripts always write) printed them
  three times each. The E2E and the DC runs search
  every log for the values.
- **Nor on a command line.** The bootstrap scripts write the token and the
  password in a file only SYSTEM and Administrators can read, in their work
  directory, name it in `SECRETSFILE`, and delete it once msiexec has ended
  (an update hands over no token to an MSI that keeps the installed one);
  the account step reads it, and sets the service's account through the SCM's
  own call (`Set-ServiceAccount`), so no `sc.exe` carries the password either.
  An MSI says it reads the file in its `SECRETSPROPERTY` property; one that
  does not gets `TOKEN` and `SERVICEACCOUNTPASSWORD`, as a deployment tool may
  pass them. The E2E records the command lines of an install and of an update
  and looks for the values.
- **Decide before msiexec.** `CreateServiceAccount.ps1 -PlanOnly` reads the
  account, checks a supplied password and prints the plan without changing
  anything. `fivenines_setup.ps1` and `fivenines_update.ps1` run it from the
  MSI they downloaded (an administrative install extracts it and runs no
  custom action) and stop on a refusal, because inside the MSI a refusal comes
  after Windows Installer has removed the running agent on an upgrade. With
  `-ServiceAccountPassword` and the same ProductCode installed, msiexec would
  only run a maintenance pass, which never reaches the account: the scripts
  run that account step themselves and restart the service, removing nothing,
  but only for a Rotate or UseProvided plan whose account (the plan's `sid`)
  is the one the service's StartName resolves to. Run alone, the step would
  otherwise move the service to another account, or create one without its
  WMI grant: they refuse and point to a reinstall. With a password and an
  agent installed, an unreadable ProductCode is a refusal too (it may be
  this very version). The decision is `Get-PreflightVerdict`, pure, tested
  case by case in `windows.yml`. A password is checked with a LogonUser
  network logon (no SMB session): wrong, locked, disabled, password expired,
  must-change and account expired are refused by name, and 1385 (the host
  denies the account network logon) counts as checked, since Windows checks
  the logon type only once the credentials were accepted. Anything else
  leaves it unchecked (`checked: false` in the plan): the scripts warn and
  use it as given, since the account step applies any password and a wrong
  one leaves a service that does not start, which a rerun with the right
  password repairs in place. The scripts run the step in their own process,
  for the plan and in place alike, with `TEMP` and `TMP` pointed at their
  private work directory: it compiles C# with Add-Type, which writes the
  source and the assembly it then loads in `%TEMP%`, and an administrator's
  own `%TEMP%` is writable by their unelevated processes.
- **The agent directories and TOKEN through handles.** The account step
  runs as SYSTEM in directories the service account can change (it has
  FullControl there), so it never writes, sets an ACL or resolves a name by
  path in them (`Grant-AgentDirectory` and `Write-AgentToken`, through the
  `FiveninesAgentDirectory` type it compiles with Add-Type):
  - every directory from the one below `%ProgramData%` down to the target is
    opened relative to its parent's handle (`NtCreateFile` with a root
    directory), without following a link at it, with the right to list it,
    and never shared for deletion, so none can be renamed, deleted or
    replaced meanwhile (Windows applies a share mode only to a handle
    holding a data right such as listing); while they are secured they are
    shared for reading only, so a directory another process still holds
    open for writing after two seconds of retries is refused; a junction, a symbolic link or anything that is not
    a directory (a hard link to a file) is refused, and so is a target whose
    last handle's final path is not its own under `%ProgramData%`, except a
    `logs` that is a link whose target already grants the account
    FullControl (moved elsewhere and granted by an operator), left as it is
    with nothing written through it;
  - Windows Installer creates neither directory (no `CreateFolder`, no
    `util:PermissionEx`): a missing one is created by that same open, owned
    by Administrators with its protected DACL (Administrators, SYSTEM and
    the account, FullControl, inherited by files and subdirectories) in the
    call, so it never exists with `%ProgramData%`'s permissions;
  - an existing one must be owned by SYSTEM, Administrators (or one of its
    direct members), TrustedInstaller, or the account, whose ownership is
    taken back. Another owner is refused, before the account is created or
    changed: whoever created the directory first keeps the owner's right to
    rewrite its DACL, which taking it back cannot revoke from a handle
    opened earlier. Remove the directory and install again. So is a
    directory that still inherits `%ProgramData%`'s permissions (any local
    user may create files in it) holding a `.env` such an owner owns, or a
    `.env` that is a link or has more than one name, since the service
    loads it into its environment: remove that `.env`. It is asked again
    once the DACL is protected; a `.env` created in between puts the DACL
    back and refuses the directory;
  - a DACL that still inherits is protected, and the account's grant added,
    through the checked handle with `SetKernelObjectSecurity`, which writes
    that one object: the propagation of `SetSecurityInfo`,
    `SetNamedSecurityInfo` and icacls rewrites every inheriting child, and a
    hard link shares its security descriptor with the file it names (the
    write carries `SE_DACL_AUTO_INHERIT_REQ`, as the Win32 functions do:
    without it the directory loses `SE_DACL_AUTO_INHERITED` and what is
    created in it later gets explicit ACEs). The existing files then get
    the directory's inheritable ACEs one by one, on every run (one cut short
    is finished by the next), each opened relative to the directory without
    following a link; a
    link, a subdirectory, a file with a DACL of its own or a file with more
    than one name is left as it is (and named in the log), except that any
    other file whose owner would be refused (another account, or the
    account an uninstall deleted, whose files a reinstall finds) is given
    to Administrators with the directory's ACEs alone;
  - TOKEN is written into a new file of a random name, created relative to
    the config directory's handle with its protected DACL in the call, then
    renamed over `TOKEN` relative to that handle, which replaces a hard link
    or a symbolic link there without writing through it. That runs last,
    once the service runs as the account, and is tried again for up to ten
    seconds while a reader holds the old TOKEN open.
  `-PlanOnly` refuses the same, before msiexec, and a directory it cannot
  read too (a check that cannot be compiled, Add-Type blocked, is left to
  the account step). `fivenines_update.ps1` reads TOKEN back the same way
  (`Read-AgentTokenFile`, the directory shared for writing so the running
  agent can still replace its state files there): a plain file with one
  name in a plain directory, else it changes nothing.
- **Only the privileges the agent needs.** `ConfigureServicePrivileges`
  (`sc.exe privs`) gives the service a required-privileges list holding only
  `SeChangeNotifyPrivilege`, so its token drops the privileges its account
  holds and the ones Windows gives every service (`SeImpersonatePrivilege`,
  `SeCreateGlobalPrivilege`). The Windows E2E runs every Windows collector
  with and without the list against a mock API and compares what they
  report; it prints the token of the service's processes in both runs.
- **Never an automatic LocalSystem service.** `ServiceInstall` registers the
  service demand-start with the LocalSystem placeholder (WiX sets no account
  there); `CreateServiceAccount.ps1` switches it to the service account with
  `Set-ServiceAccount` and reads the account back from the service's registry key
  (`ObjectName`, a local account stored as `.\name`, compared by SID) before it succeeds, and only then does
  `ConfigureServiceStart` make it Automatic (Delayed Start). An install or
  upgrade cut short in between leaves a service no boot starts. The
  bootstraps never start a service that is not registered to run as its own
  account (`Test-ServiceRunsAsAgentAccount`: LocalSystem, LocalService,
  NetworkService, or an account they cannot read, are not): before their
  final start, and before the in-place password step's restart, such a
  service is made demand-start and the run exits 1 (a run over the version
  already installed is a maintenance pass, which never reaches the account
  step); after a failed msiexec it is made demand-start whatever ran before,
  since a failed upgrade from a release up to 1.24.6 can leave that
  release's own registration, automatic and LocalSystem.
- **No repair.** A repair (`msiexec /f`, Repair in Apps & Features) runs
  `InstallServices` again, which registers the service with no account,
  while the account step, the delayed start, the recovery and the start run
  on a first install or an upgrade only (`NOT Installed`). The package
  refuses it with a launch condition on `REINSTALL`, which only a repair
  sets (a first install, an upgrade, an uninstall and the maintenance pass
  `msiexec /i` runs over the installed version leave it empty), before
  anything changes (1603 under `/qn`), and `ARPNOREPAIR` takes the Repair
  button out of Apps & Features. To install the agent again, run
  `fivenines_uninstall.ps1 -KeepAccount`, then `fivenines_setup.ps1` (with the
  same `-Server` for a server of your own: the uninstall forgets it). A
  repair runs the installed release's own package, so this covers the
  agents installed from this package on. The Windows E2E runs a refused
  `msiexec /fa` and checks the service's account, start type and process.
- **The MSI the bootstraps install is the release they were served.**
  `Confirm-ReleaseMsi` checks the downloaded MSI against the release's
  signed `SHA256SUMS` and requires the `VERSION` it lists (digest checked,
  `MAJOR.MINOR.PATCH`) to equal the MSI's ProductVersion (a missing fourth
  component read as 0), as `load_release_manifest` does on Linux: every
  earlier release's manifest is genuinely signed too. A ProductVersion that
  cannot be read is refused on every path, and an MSI older than the
  installed agent, or an installed agent whose DisplayVersion is not a
  version number, unless `FIVENINES_ALLOW_DOWNGRADE=1` (which then passes
  `ALLOWDOWNGRADE=1` to msiexec, and still refuses a downgrade to an MSI
  that does not name `DOWNGRADEPROPERTY`). `FIVENINES_AGENT_SHA256` (a pinned digest)
  and `FIVENINES_SKIP_VERIFY=1` read no manifest and no VERSION.
- **User rights through the LSA policy API.** `SeServiceLogonRight` is
  granted (`CreateServiceAccount.ps1`) and removed (`fivenines_uninstall.ps1`)
  with `LsaAddAccountRights`/`LsaRemoveAccountRights` on the account's SID
  (`Initialize-AccountRightsType`, identical in both): no secedit export or
  database on disk, and no other right or principal rewritten. The secedit
  round-trip re-encoded its UTF-16 export in ASCII (a localized principal name
  became `?`), matched the SID as a substring and never read its exit code
  (#261). The uninstall compiles the type with `TEMP` pointed at its private
  work directory.
- **The WMI namespace ACL in binary.** `DelegateWmiStorageNamespace.ps1` reads
  and writes `root\Microsoft\Windows\Storage`'s descriptor with
  `__SystemSecurity` `GetSD`/`SetSD` and `RawSecurityDescriptor`, never
  `GetSecurityDescriptor`: that one resolves every ACE's trustee to a name and
  fails ("unexpected error") once an ACE names a deleted account, which failed
  a reinstall after `fivenines_uninstall.ps1` (or a hand-deleted account) with
  1603. A grant already present is not added again (only an allow ACE that
  applies to the namespace itself counts: not an inherit-only one), and the
  uninstall script removes the account's allow ACEs, keeping deny ACEs. Two
  Windows PowerShell 5.1 traps met on the way: `-band` on a byte-based enum
  such as `AceFlags` raises "Specified cast is not valid" (use `IsInherited`,
  or cast to `[int]` first), and `InvokeMethod` cannot take `New-Object`'s
  PSObject-wrapped `byte[]` (use `[byte[]]::new`).
- **Domain controllers.** On a DC the account is a domain account, the BUILTIN
  groups are the domain's, and the account's qualified name is `<DOMAIN>\name`,
  not the `[ComputerName]\name` the MSI defaults to, so every script resolves it
  by SID (`Resolve-ServiceAccountSid`) and the SCM gets the name the SID
  translates back to. Whether a DC may rotate the password is `Get-AccountPlan`
  in `CreateServiceAccount.ps1`, tracked by the account's Description (the
  user-facing rules are in the main README, "Domain controllers"). No GitHub
  runner can become a DC (promotion needs a reboot), so `windows.yml` tests
  `Get-AccountPlan` case by case on every run, and its
  `smoke-msi-domain-controller` job (about 25 minutes) installs Windows Server 2019
  in English and German in QEMU/KVM, promotes it, reproduces v1.22.0's failure
  and plays every account scenario (`ci/windows-dc/`). It runs on a pull request
  that is not a draft, and on a push to main, a `release/**` or a `feature/**`
  branch, when `windows/installer/` or `windows/winsw/`, a `fivenines_*.ps1`
  bootstrap script, `ci/windows-dc/` or `windows.yml` changed (Markdown aside) since a
  cumulative base: main's latest v* tag, the branch a pull request goes into,
  or where any other branch left main. So once a branch changes one of them,
  every such run of the branch includes it, and on main every push does until
  the next v* tag; a head that is its own base (a branch at main's tip, a main commit that already carries
  the latest tag) is compared with its parent only. A run a newer push
  cancelled is covered by the newer push's run, except on main once the
  cancelled commit carries a v* tag: the next main push compares with that
  tag. It also runs on request (`gh workflow run windows.yml --ref <branch>
  -f domain_controller=true`), never on a tag push: a release waits for the
  member-server E2E only, since the DC job depends on Microsoft's evaluation
  ISOs.

## Build prerequisites

- Windows Server 2019+ or Windows 10/11 build host.
- WiX Toolset v4.0+ (`dotnet tool install --global wix`).
- `WixToolset.UI.wixext` and `WixToolset.Util.wixext` extensions
  (`wix extension add -g WixToolset.Util.wixext`).
- The agent binary built by `py2exe_windows.ps1` (T10).
- The WinSW exe (pinned at v2.12.0; downloaded by the build script).

## Build (manual)

```powershell
# Assume the agent binary and WinSW exe are staged.
$AgentBinarySource  = "..\..\dist\windows\fivenines-agent-windows-amd64\fivenines-agent-windows-amd64.exe"
$WinSwSource        = "..\..\dist\windows\WinSW.NET4.exe"
$WinSwConfigSource  = "..\winsw\fivenines-agent.xml"

wix build .\Product.wxs `
    -ext WixToolset.Util.wixext `
    -d AgentBinarySource="$AgentBinarySource" `
    -d WinSwSource="$WinSwSource" `
    -d WinSwConfigSource="$WinSwConfigSource" `
    -arch x64 `
    -o fivenines-agent.msi
```

The Windows CI runner (T14) automates this end-to-end.

## Silent install (for GPO / Intune)

The MSI accepts `TOKEN` and (optionally) `SERVICEACCOUNT`/`SERVICEACCOUNTPASSWORD`
as properties, or the token and the password in the file `SECRETSFILE` names
(the token on its first line, the password after it):

```cmd
msiexec /i fivenines-agent.msi TOKEN=xxxxx /qn /norestart
```

`TOKEN` is in `MsiHiddenProperties`, so it does **not** appear in the
installer log. Given as a property, process command lines and deployment-tool
history still see it briefly - acceptable for an enrollment-only secret since the backend
swaps it for a per-host token on first sync via `synchronizer._swap_token`.
Cross-platform enrollment hardening is tracked separately (declined as a
TODO in the eng review).

### A Fivenines server of your own

`SERVER=HOST[:PORT]` (what `fivenines_setup.ps1 -Server` passes) installs the
agent for that server: the account step (`CreateServiceAccount.ps1`) records
its address in the value `Server` of
`HKLM\SOFTWARE\Five-Nines.io\fivenines-agent`, where the updater and the
update script read where releases come from, then writes `API_URL` as the first
line of the config directory's `.env`, keeping its other lines, then `TOKEN`:
the service starts after all three. An IPv6 address goes in parentheses,
`SERVER=(2001:db8::5):8443`, since Windows Installer reads brackets as the name
of a property. Without `SERVER` a host keeps the server it has: the record is
not touched, and a `.env` that sets `API_URL` still decides where the agent
reports, which the MSI's log says. An uninstall leaves that `.env` and may
delete the account it was written for, whom alone it grants besides SYSTEM and
Administrators: the next install, with or without `SERVER`, writes it again for
its own account, with the same content, and fails when it cannot. A `.env` with any other permissions of
its own is an administrator's choice: it is left as it is, and the log says when
they do not name the agent's account. An agent that may not read its `.env`
stops and names the file and the account in its own log, rather than report to
fivenines.io. The authority of its certificate goes in
the machine's trusted roots first. The MSI itself asks that server for nothing;
`fivenines_setup.ps1` checks it before `msiexec` runs. An MSI that reads
`SERVER` says so in its property `SERVERPROPERTY`; for a server of your own the
bootstraps refuse one that does not, which would install an agent that reports
to fivenines.io. They also stop when the config directory's `.env` does not
name the recorded server.
`ci/windows-own-server.ps1` (windows.yml's `smoke-msi-own-server` job) plays an
install, updates, rollbacks and a removal against such a server.

### Another install folder

`INSTALLFOLDER` names another folder than `%ProgramFiles%\fivenines-agent`:
a new or an empty one, of the agent's own. The installer keeps the agent's
folder writable by administrators only, wherever it is installed. The default
folder inherits that; for a named one, two inline actions of `Product.wxs` do
it, and neither runs for the default folder:

- `CheckInstallFolder` reads the folder before an upgrade stops the installed
  release. It refuses, with nothing changed and the reason in the log, a
  folder that holds other files (on an upgrade over the same folder, names no
  release installed), a junction or a symbolic link, a folder below one or
  below a mounted volume, the agent's data folders under `%ProgramData%`, a
  file or a folder below one, the root of a volume, a network share, a volume
  without permissions, a name that holds a percent sign, and whatever it
  cannot read.
- `SecureInstallFolder` makes the folder anew right before `InstallFiles`,
  with the missing folders above it: owner Administrators, nothing inherited,
  full control for SYSTEM and Administrators, read and execute for Users.
  Files the previous release's removal left there are kept beside it, in
  `<folder>.previous-<guid>`. A folder a process works in is used as it is
  when only SYSTEM and Administrators can write in it; else the install
  fails, and the log says what to do.

The installer's own steps run from a folder only administrators can write in,
wherever the agent is installed: the four scripts, and the `MIN_VERSION` the
updater reads beside itself, are in `%ProgramFiles%\fivenines-agent`
(`ScriptsFolder`), whatever `INSTALLFOLDER` says. The updater and
`UpdateHelper.ps1` read the agent's folder from the service
(`Get-AgentInstallDir`).

Folders that already exist above the agent's are left as they are: below one
that other accounts can change, neither scheduled task is registered. An update
that does not name `INSTALLFOLDER`, an automatic one included, installs into the
default folder. `ci/windows-install-folder.ps1` (windows.yml's `smoke-msi-folder` job)
installs, upgrades and removes the package in such folders.

## Uninstall

```cmd
msiexec /x {ProductCode} /qn
```

Or via Programs and Features. Uninstall stops + deregisters the service,
removes the install dir, and the Windows Update helper's task, directory, event
source and recorded choice. A folder named in `INSTALLFOLDER` stays, empty; the
scripts' folder goes. The config directory stays with all that it holds (`TOKEN`,
`MACHINE_ID`, `.env`, the logs), and so do the service account and a recorded
`SERVER`: `fivenines_uninstall.ps1` removes the account, the record and the
address, never the config directory, which this removes, from cmd or PowerShell:

```cmd
cmd /c "cd /d %ProgramData% && rmdir /s /q fivenines_agent"
```

## What's verified vs what needs Windows-side polish

This MSI is built blind on macOS (the eng review acknowledged Windows code
is CI-verified, not locally-verified). What's solid:

- The two PowerShell custom-action scripts (real, runnable on any Windows
  host - they're standard PowerShell against WMI/ACL APIs).
- The component layout, file installation, and uninstall removal.
- The TOKEN-as-hidden-property pattern.
- The MajorUpgrade element for in-place upgrades. On an upgrade the installed service is stopped,
  and its processes waited for, before the earlier release is removed
  (`StopAgentServiceForUpgrade`; the bootstraps start it again if msiexec fails after that stop,
  once it runs as its own account), and
  the package does not use the Restart Manager (`MSIRESTARTMANAGERCONTROL`):
  its end-of-install exclusive open of the files it registered killed the
  upgraded agent's first start (#293). From 1.24.8 it carries
  `AllowDowngrades="yes"`: the package also replaces a newer release, the
  same way (stop, removal, then the account step), which the Windows
  updater's rollback needs, but only when `ALLOWDOWNGRADE=1` is passed: a
  launch condition on `NEWERPRODUCTDETECTED` (an OnlyDetect Upgrade row
  above the package's own version) refuses otherwise, before anything
  changes, so a deployment tool that installs its assigned MSI again
  whenever its ProductCode is missing (Intune, GPO, an RMM policy) cannot
  take back a host an update moved forward. `DOWNGRADEPROPERTY` names that
  property, so the bootstraps can tell such an MSI from an earlier one. An
  older MSI decides with its own Upgrade table, so only a release built
  with the attribute can be rolled back to; the Windows E2E checks that
  v1.24.7's MSI still refuses, that this build refuses without the property
  and leaves the newer release running, and downgrades with it.

What needs verification on the windows-latest runner (T14):

- Exact WiX 4 + Util extension property syntax for the deferred
  CustomAction CustomActionData passing (the `[#FileId]` token resolution
  inside a `SetProperty` value is the typical bind-time wrinkle).
- The service-account creation pre-install (currently the MSI assumes
  `SERVICEACCOUNT` already exists; the e2e smoke job should add a step
  that creates it via `net user` + adds to `Performance Monitor Users` if
  not present, then passes credentials to the MSI).
- WinSW v2.12.0 SHA256 pin in the build script.

These are not blockers for landing the scaffold - they're the verification
list for the first windows-latest build.
