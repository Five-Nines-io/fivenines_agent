# The one check that the installed agent runs, for windows.yml's steps,
# ci/windows-install-folder.ps1 and the domain controller's stage2.ps1.
# Dot-source it first: it notes when the step began.
#
# "The service is Running" proves nothing: the service manager restarts an
# agent that crashed after 10 seconds, so one that crashes at every start reads
# Running for a moment each time. Here the service is Running on one agent
# process that has lived 10 seconds, and the service manager wrote no
# unexpected end of the service (7031, 7034) since the step began.
#
# Every caller says which process it means:
#   -Same $agent           after a refusal: the one from before it (what
#                          Get-AgentProcess gave), or the refusal stopped it;
#   -StartedAfter $began   after an install or a start: one that began after
#                          that moment, or the agent was never replaced.
#
# The 10 seconds count from the process's own start, so an agent that has been
# running costs no wait. Nothing here starts the service.

$AgentChecksSince = Get-Date
$AgentHoldSeconds = 10
$AgentStartSeconds = 60

# The unexpected ends of the service, whose first parameter names it. A log that
# cannot be read throws: it is not a log without any.
function Get-UnexpectedStops([datetime]$Since = $script:AgentChecksSince) {
    try {
        $events = @(Get-WinEvent -FilterHashtable @{ LogName = "System"; ProviderName = "Service Control Manager"; Id = 7031, 7034; StartTime = $Since } -ErrorAction Stop)
    } catch {
        if ($_.FullyQualifiedErrorId -notlike "NoMatchingEventsFound,*") { throw }
        return
    }
    $events | Where-Object { @("Fivenines Monitoring Agent", "fivenines-agent") -contains $_.Properties[0].Value }
}

# The agent the service runs, as its process ID and its start: the wrapper's
# child. An ID alone can be given again. Null when there is none.
function Get-AgentProcess {
    $service = Get-CimInstance Win32_Service -Filter "Name = 'fivenines-agent'"
    if (-not $service -or $service.State -ne "Running" -or -not $service.ProcessId) { return $null }
    $agent = @(Get-CimInstance Win32_Process -Filter "ParentProcessId = $($service.ProcessId) AND Name = 'fivenines-agent-windows-amd64.exe'")
    if ($agent.Count -ne 1) { return $null }
    return "{0} {1}" -f $agent[0].ProcessId, $agent[0].CreationDate.Ticks
}

function Get-AgentStart([string]$Agent) { return [datetime][long]($Agent -split " ")[1] }

# Why the agent does not run as described above, or null when it does. It
# waits for a process to appear, never for another one.
function Get-AgentFault([string]$Same, [Nullable[datetime]]$StartedAfter, [datetime]$Since = $script:AgentChecksSince) {
    if ($PSBoundParameters.ContainsKey("Same") -eq ($null -ne $StartedAfter)) { throw "give -Same or -StartedAfter" }
    if ($null -eq $StartedAfter -and -not $Same) { return "no agent process was running before" }
    $seen = $Same
    $watch = [System.Diagnostics.Stopwatch]::StartNew()
    while ($true) {
        # Before the look: a process seen after this moment was alive at it. The
        # event log can take a second to read, and the process can end meanwhile.
        $looked = Get-Date
        $agent = Get-AgentProcess
        $stops = @(Get-UnexpectedStops $Since)
        if ($stops.Count -gt 0) {
            $times = @($stops | Sort-Object TimeCreated | ForEach-Object { "{0:HH:mm:ss} ({1})" -f $_.TimeCreated, $_.Id }) -join ", "
            return "the service ended unexpectedly at $times"
        }
        if ($seen -and -not $agent) { return "the agent process $(($seen -split ' ')[0]) is gone" }
        if ($seen -and $agent -ne $seen) { return "the agent is another process: $(($seen -split ' ')[0]) -> $(($agent -split ' ')[0])" }
        if ($agent) {
            $seen = $agent
            $start = Get-AgentStart $agent
            if ($null -ne $StartedAfter -and $start -lt $StartedAfter) { return "the agent process $(($agent -split ' ')[0]) is from before" }
            if (($looked - $start).TotalSeconds -ge $script:AgentHoldSeconds) { return $null }
        } elseif ($watch.Elapsed.TotalSeconds -ge $script:AgentStartSeconds) {
            return "no agent process after $($script:AgentStartSeconds) seconds, the service is $((Get-Service -Name 'fivenines-agent' -ErrorAction SilentlyContinue).Status)"
        }
        Start-Sleep -Milliseconds 500
    }
}

# What the service manager and the agent wrote, for a failure. A link in the log
# directory is not followed: it can lead to any file.
function Get-AgentHistory([datetime]$Since = $script:AgentChecksSince) {
    Get-WinEvent -FilterHashtable @{ LogName = "System"; ProviderName = "Service Control Manager"; StartTime = $Since } -ErrorAction SilentlyContinue |
        Where-Object { $_.Message -match "Fivenines Monitoring Agent|fivenines-agent" } | Sort-Object TimeCreated |
        ForEach-Object { "{0:HH:mm:ss.fff} {1} {2}" -f $_.TimeCreated, $_.Id, ($_.Message -replace "\s+", " ") }
    Get-ChildItem (Join-Path $env:ProgramData "fivenines_agent\logs") -File -ErrorAction SilentlyContinue | Where-Object { -not ($_.Attributes -band [System.IO.FileAttributes]::ReparsePoint) } | ForEach-Object {
        "===== $($_.Name) (last 40 lines)"
        Get-Content -LiteralPath $_.FullName -Tail 40 -ErrorAction SilentlyContinue
    }
}

# Throws unless the agent runs as described above, and says how long it waited.
function Assert-AgentRunning([string]$When, [string]$Same, [Nullable[datetime]]$StartedAfter, [datetime]$Since = $script:AgentChecksSince) {
    $read = @{ Since = $Since; StartedAfter = $StartedAfter }
    if ($PSBoundParameters.ContainsKey("Same")) { $read.Same = $Same }
    $watch = [System.Diagnostics.Stopwatch]::StartNew()
    $fault = Get-AgentFault @read
    if ($fault) {
        Get-AgentHistory $Since | ForEach-Object { Write-Host $_ }
        throw "the agent does not keep running $($When): $fault"
    }
    Write-Host ("The agent keeps running {0} (waited {1:N1} s)" -f $When, $watch.Elapsed.TotalSeconds)
}
