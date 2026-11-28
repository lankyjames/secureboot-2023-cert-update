#Requires -Version 5.1
<#
.SYNOPSIS
    Assesses, deploys and verifies the Microsoft Secure Boot 2023 certificate update on Windows.

.DESCRIPTION
    Uses the registry-and-scheduled-task mechanism that Microsoft documents for IT-managed
    Secure Boot certificate updates (KB5068202, "Registry key updates for Secure Boot: Windows
    devices with IT-managed updates"):

      * Assess  (default, read-only): reports UEFI / Secure Boot state, which 2023 certificates
                are present in the KEK and DB variables, the servicing registry values, policy
                values, the scheduled task state, BitLocker protection of the OS volume, and recent
                Secure Boot servicing events (KB5016061), and says whether action is needed.
      * Deploy  : after safety checks, sets AvailableUpdates = 0x5944 under
                HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot and starts the built-in
                \Microsoft\Windows\PI\Secure-Boot-Update scheduled task. Never restarts the device.
      * Verify  : read-only check intended for after one or more restarts.

    Deploy refuses to act, and changes nothing, when:
      * the device is Blocked: Microsoft paused the update for a known firmware issue (event 1802),
        no PK-signed KEK exists for the device (1803), or the firmware rejected the update
        repeatedly (two or more 1795 events since the last success);
      * Windows recorded an update error (UEFICA2023Error non-zero, or 1795/1796): Windows retries
        on its own after a restart;
      * a Group Policy / MDM value (AvailableUpdatesPolicy) is present, unless -OverridePolicy;
      * the Secure-Boot-Update task is disabled, unless -EnableUpdateTask;
      * BitLocker protects the OS volume, unless -SuspendBitLocker (suspends protection for two
        restarts, as Microsoft advises for event 1032) or -Force (proceed without suspending).
    There is deliberately no switch that overrides a Blocked or Error state.

    Devices without UEFI, or with Secure Boot disabled, get their own status and exit code so they
    are not counted as compliant.

.PARAMETER Mode
    Assess (default), Deploy or Verify.

.PARAMETER OverwritePending
    Deploy only. Write 0x5944 even though AvailableUpdates still holds a partially processed
    request. Without it, an existing request is left in place and only the task is started.

.PARAMETER OverridePolicy
    Deploy only. Proceed even though AvailableUpdatesPolicy (set by Group Policy or MDM) exists.

.PARAMETER EnableUpdateTask
    Deploy only. Re-enable the Secure-Boot-Update task if it is disabled.

.PARAMETER SuspendBitLocker
    Deploy only. Suspend BitLocker on the OS volume for two restarts before requesting the update.

.PARAMETER Force
    Deploy only. Proceed while BitLocker protects the OS volume without suspending it. Use only when
    recovery keys are escrowed and you accept possible recovery prompts.

.PARAMETER TaskWaitSeconds
    Deploy only. How long to wait for the scheduled task before reading the status again. Default 30.

.PARAMETER EventLookbackDays
    Days of System log to search for Secure Boot servicing events. Default 30. 0 skips the query.

.PARAMETER LogPath
    Optional CSV file. One row per run is appended.

.EXAMPLE
    .\Update-SecureBootCertificate.ps1
    Read-only assessment.

.EXAMPLE
    .\Update-SecureBootCertificate.ps1 -Mode Deploy -SuspendBitLocker -WhatIf
    Shows what Deploy would change, including the BitLocker suspension.

.EXAMPLE
    .\Update-SecureBootCertificate.ps1 -Mode Verify
    Checks completion after the device has restarted.

.NOTES
    Exit codes
      0  Updated, or (Deploy) the request was submitted / is already being processed
      1  Unexpected error or missing prerequisite (for example, not running elevated)
      2  Update required (Assess / Verify): no request has been made yet
      3  Update in progress (Assess / Verify): a request is pending or a restart is needed
      4  Deploy could not initiate the update (registry write, task start or BitLocker suspend failed)
      5  Windows recorded a Secure Boot update error
      6  Blocked by firmware / a Microsoft known-issue pause (1802, 1803, repeated 1795) or BitLocker (1032)
      7  Secure Boot is disabled
      8  UEFI Secure Boot is not supported or not available
      9  Deploy refused by a safety check (policy value, disabled task, BitLocker)

    Deploy runs without a confirmation prompt (ConfirmImpact Medium) so deployment tools can use it;
    choosing -Mode Deploy is the opt-in. Use -WhatIf to preview.
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium')]
param(
    [ValidateSet('Assess', 'Deploy', 'Verify')]
    [string]$Mode = 'Assess',

    [switch]$OverwritePending,

    [switch]$OverridePolicy,

    [switch]$EnableUpdateTask,

    [switch]$SuspendBitLocker,

    [switch]$Force,

    [ValidateRange(0, 600)]
    [int]$TaskWaitSeconds = 30,

    [ValidateRange(0, 365)]
    [int]$EventLookbackDays = 30,

    [string]$LogPath
)

Set-StrictMode -Version Latest

$script:SecureBootKeyPath = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot'
$script:ServicingKeyPath = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\Servicing'
$script:TaskPath = '\Microsoft\Windows\PI\'
$script:TaskName = 'Secure-Boot-Update'
$script:DeployValue = 0x5944

# Certificate subject names searched for in the raw UEFI variable contents.
$script:CertificateNames = [ordered]@{
    Kek2023             = @{ Store = 'KEK'; Name = 'Microsoft Corporation KEK 2K CA 2023' }
    WindowsUefiCa2023   = @{ Store = 'db'; Name = 'Windows UEFI CA 2023' }
    MicrosoftUefiCa2023 = @{ Store = 'db'; Name = 'Microsoft UEFI CA 2023' }
    OptionRomUefiCa2023 = @{ Store = 'db'; Name = 'Microsoft Option ROM UEFI CA 2023' }
    MicrosoftUefiCa2011 = @{ Store = 'db'; Name = 'Microsoft Corporation UEFI CA 2011' }
}

# Secure Boot servicing events (System log, source TPM-WMI), as described in KB5016061.
$script:ServicingEvents = @{
    1032 = @{ Meaning = 'Update not applied because of the current BitLocker configuration (suspend BitLocker for two restarts)'; Kind = 'BitLocker' }
    1036 = @{ Meaning = 'Secure Boot DB update applied'; Kind = 'Progress' }
    1043 = @{ Meaning = 'Secure Boot KEK update applied'; Kind = 'Progress' }
    1044 = @{ Meaning = 'Microsoft Option ROM UEFI CA 2023 added to DB'; Kind = 'Progress' }
    1045 = @{ Meaning = 'Microsoft UEFI CA 2023 added to DB'; Kind = 'Progress' }
    1795 = @{ Meaning = 'Firmware returned an error while a Secure Boot variable was updated (Windows retries after a restart)'; Kind = 'Failure' }
    1796 = @{ Meaning = 'Secure Boot update failed with an unexpected error (Windows retries after a restart)'; Kind = 'Failure' }
    1799 = @{ Meaning = 'Boot manager signed with Windows UEFI CA 2023 installed'; Kind = 'Progress' }
    1800 = @{ Meaning = 'A restart is required before the Secure Boot update can be installed'; Kind = 'Progress' }
    1801 = @{ Meaning = 'Certificates updated but not yet applied to the device firmware'; Kind = 'Progress' }
    1802 = @{ Meaning = 'Update intentionally blocked because of a known firmware issue'; Kind = 'Blocking' }
    1803 = @{ Meaning = 'No PK-signed KEK is available for this device'; Kind = 'Blocking' }
    1808 = @{ Meaning = 'Device has the updated Secure Boot certificates and boot manager'; Kind = 'Success' }
}

function Test-ByteArrayContainsText {
    <#
    .SYNOPSIS
        Returns $true when the ASCII rendering of a byte array contains the given text.
    .DESCRIPTION
        Certificate subject names in X.509 DER encoding are stored as single-byte strings, so a
        literal search of the UEFI variable bytes detects whether a named certificate is present.
    .PARAMETER Bytes
        Raw bytes, typically the Bytes property returned by Get-SecureBootUEFI.
    .PARAMETER Text
        Text to look for (case-sensitive).
    .EXAMPLE
        Test-ByteArrayContainsText -Bytes $db.Bytes -Text 'Windows UEFI CA 2023'
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [AllowNull()]
        [AllowEmptyCollection()]
        [byte[]]$Bytes,

        [Parameter(Mandatory)]
        [string]$Text
    )

    if ($null -eq $Bytes -or $Bytes.Length -eq 0) { return $false }
    return [System.Text.Encoding]::ASCII.GetString($Bytes).Contains($Text)
}

function Get-SecureBootPlatformState {
    <#
    .SYNOPSIS
        Reports whether the device boots with UEFI and whether Secure Boot is enabled.
    .DESCRIPTION
        Confirm-SecureBootUEFI throws on legacy BIOS devices or when the cmdlet is not supported,
        returns $false when Secure Boot is disabled, and $true when it is enabled.
    .EXAMPLE
        Get-SecureBootPlatformState
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    $state = [ordered]@{ UefiSupported = $false; SecureBootEnabled = $false; Detail = $null }
    try {
        $enabled = Confirm-SecureBootUEFI -ErrorAction Stop
        $state.UefiSupported = $true
        $state.SecureBootEnabled = [bool]$enabled
        $state.Detail = if ($enabled) { 'Secure Boot is enabled.' } else { 'Secure Boot is disabled in firmware.' }
    }
    catch {
        $state.Detail = "UEFI Secure Boot is not available: $($_.Exception.Message)"
    }
    [pscustomobject]$state
}

function Get-SecureBootCertificateInventory {
    <#
    .SYNOPSIS
        Detects which Microsoft 2011 / 2023 certificates are present in the KEK and DB variables.
    .EXAMPLE
        Get-SecureBootCertificateInventory
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    $variables = @{}
    foreach ($store in @('KEK', 'db')) {
        try { $variables[$store] = (Get-SecureBootUEFI -Name $store -ErrorAction Stop).Bytes }
        catch {
            Write-Verbose "Unable to read UEFI variable '$store': $($_.Exception.Message)"
            $variables[$store] = $null
        }
    }
    $inventory = [ordered]@{}
    foreach ($key in $script:CertificateNames.Keys) {
        $entry = $script:CertificateNames[$key]
        $inventory[$key] = Test-ByteArrayContainsText -Bytes $variables[$entry.Store] -Text $entry.Name
    }
    $inventory['KekReadable'] = $null -ne $variables['KEK']
    $inventory['DbReadable'] = $null -ne $variables['db']
    [pscustomobject]$inventory
}

function Get-RegistryValueOrNull {
    <#
    .SYNOPSIS
        Returns a single registry value, or $null when the key or value does not exist.
    .PARAMETER Path
        Registry provider path.
    .PARAMETER Name
        Value name.
    .EXAMPLE
        Get-RegistryValueOrNull -Path 'HKLM:\SOFTWARE\Example' -Name 'Setting'
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$Name
    )

    try { return (Get-ItemProperty -Path $Path -Name $Name -ErrorAction Stop).$Name }
    catch { return $null }
}

function Get-SecureBootServicingState {
    <#
    .SYNOPSIS
        Reads the Secure Boot servicing and policy registry values documented in KB5068202.
    .DESCRIPTION
        SecureBoot key: AvailableUpdates, AvailableUpdatesPolicy (written by Group Policy / MDM),
        HighConfidenceOptOut, MicrosoftUpdateManagedOptIn.
        SecureBoot\Servicing key: UEFICA2023Status, UEFICA2023Error, UEFICA2023ErrorEvent,
        ConfidenceLevel. Missing values are returned as $null.
    .EXAMPLE
        Get-SecureBootServicingState
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    $status = Get-RegistryValueOrNull -Path $script:ServicingKeyPath -Name 'UEFICA2023Status'
    if ($null -eq $status) {
        # One Microsoft Learn troubleshooting page shows the value under the parent key.
        $status = Get-RegistryValueOrNull -Path $script:SecureBootKeyPath -Name 'UEFICA2023Status'
    }
    [pscustomobject][ordered]@{
        AvailableUpdates            = Get-RegistryValueOrNull -Path $script:SecureBootKeyPath -Name 'AvailableUpdates'
        AvailableUpdatesPolicy      = Get-RegistryValueOrNull -Path $script:SecureBootKeyPath -Name 'AvailableUpdatesPolicy'
        HighConfidenceOptOut        = Get-RegistryValueOrNull -Path $script:SecureBootKeyPath -Name 'HighConfidenceOptOut'
        MicrosoftUpdateManagedOptIn = Get-RegistryValueOrNull -Path $script:SecureBootKeyPath -Name 'MicrosoftUpdateManagedOptIn'
        UEFICA2023Status            = $status
        UEFICA2023Error             = Get-RegistryValueOrNull -Path $script:ServicingKeyPath -Name 'UEFICA2023Error'
        UEFICA2023ErrorEvent        = Get-RegistryValueOrNull -Path $script:ServicingKeyPath -Name 'UEFICA2023ErrorEvent'
        ConfidenceLevel             = Get-RegistryValueOrNull -Path $script:ServicingKeyPath -Name 'ConfidenceLevel'
    }
}

function Get-SecureBootServicingEvent {
    <#
    .SYNOPSIS
        Returns recent Secure Boot servicing events (source TPM-WMI) from the System log, newest first.
    .PARAMETER LookbackDays
        Number of days to search.
    .EXAMPLE
        Get-SecureBootServicingEvent -LookbackDays 30
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param([ValidateRange(1, 365)][int]$LookbackDays = 30)

    $filter = @{
        LogName   = 'System'
        Id        = [int[]]@($script:ServicingEvents.Keys)
        StartTime = (Get-Date).AddDays(-$LookbackDays)
    }
    try {
        Get-WinEvent -FilterHashtable $filter -ErrorAction Stop |
            Where-Object { [string]$_.ProviderName -like '*TPM-WMI*' } |
            Sort-Object -Property TimeCreated -Descending |
            ForEach-Object {
                [pscustomobject]@{
                    TimeCreated = $_.TimeCreated
                    Id          = [int]$_.Id
                    Meaning     = $script:ServicingEvents[[int]$_.Id].Meaning
                    Kind        = $script:ServicingEvents[[int]$_.Id].Kind
                }
            }
    }
    catch {
        # Get-WinEvent throws when no events match; that is not an error here.
        Write-Verbose "No Secure Boot servicing events returned: $($_.Exception.Message)"
    }
}

function Get-UpdateTaskState {
    <#
    .SYNOPSIS
        Returns the Secure-Boot-Update task state: Ready, Running, Disabled, Missing or another state name.
    .EXAMPLE
        Get-UpdateTaskState
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    try { return [string](Get-ScheduledTask -TaskPath $script:TaskPath -TaskName $script:TaskName -ErrorAction Stop).State }
    catch { return 'Missing' }
}

function Get-OsVolumeBitLockerState {
    <#
    .SYNOPSIS
        Reports whether BitLocker protects the OS volume and whether it has a recovery password protector.
    .EXAMPLE
        Get-OsVolumeBitLockerState
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    $state = [ordered]@{ Available = $false; ProtectionOn = $false; HasRecoveryPassword = $false; MountPoint = $env:SystemDrive }
    try {
        $volume = Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop
        $state.Available = $true
        $state.ProtectionOn = [string]$volume.ProtectionStatus -eq 'On'
        $state.HasRecoveryPassword = @($volume.KeyProtector | Where-Object { [string]$_.KeyProtectorType -eq 'RecoveryPassword' }).Count -gt 0
    }
    catch {
        Write-Verbose "BitLocker state not available: $($_.Exception.Message)"
    }
    [pscustomobject]$state
}

function Format-HexValue {
    <#
    .SYNOPSIS
        Formats a numeric registry value as hexadecimal, or returns 'not set'.
    .PARAMETER Value
        Numeric value or $null.
    .EXAMPLE
        Format-HexValue -Value 22852
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()][object]$Value)

    if ($null -eq $Value) { return 'not set' }
    return ('0x{0:X}' -f [uint32]$Value)
}

function Get-AvailableUpdatesMeaning {
    <#
    .SYNOPSIS
        Describes an AvailableUpdates value using only the states Microsoft documents in KB5068202.
    .DESCRIPTION
        Microsoft documents 0x5944 (deploy everything), the transition to 0x4100 (restart needed
        before the boot manager update) and 0x4000 after the boot manager update. Individual bit
        meanings are not documented, so other values are reported as partially processed.
    .PARAMETER Value
        The AvailableUpdates DWORD value.
    .EXAMPLE
        Get-AvailableUpdatesMeaning -Value 0x4100
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][AllowNull()][object]$Value)

    if ($null -eq $Value -or [int64]$Value -eq 0) { return 'No update requested.' }
    switch ([int64]$Value) {
        0x5944 { return 'Full deployment requested; not yet processed by the scheduled task.' }
        0x4100 { return 'Certificates processed; restart, then the task updates the boot manager.' }
        0x4000 { return 'Boot manager step processed; no further steps pending.' }
        default { return ('Partially processed request ({0}). Microsoft does not document individual bits; use UEFICA2023Status and events.' -f (Format-HexValue $Value)) }
    }
}

function Test-UpdatePending {
    <#
    .SYNOPSIS
        Returns $true when AvailableUpdates still holds unprocessed work (not 0, not null, not 0x4000).
    .PARAMETER Value
        AvailableUpdates value.
    .EXAMPLE
        Test-UpdatePending -Value 0x4100
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([AllowNull()][object]$Value)

    if ($null -eq $Value) { return $false }
    return ([int64]$Value -notin @(0, 0x4000))
}

function Get-SecureBootAssessment {
    <#
    .SYNOPSIS
        Classifies the Secure Boot 2023 update state from collected facts. Pure function.
    .DESCRIPTION
        Status values, checked in this order:
          UefiNotSupported    No UEFI Secure Boot support.
          SecureBootDisabled  UEFI, but Secure Boot is off.
          Updated             UEFICA2023Status is "Updated".
          Blocked             Since the last 1808 success: an 1802 (known-issue pause) or 1803 (no PK-signed
                              KEK) event, two or more 1795 firmware errors, or an 1032 BitLocker event.
          Error               UEFICA2023Error is non-zero, or a single 1795 / 1796 since the last success.
          InProgress          UEFICA2023Status is "InProgress", or AvailableUpdates still has work pending.
          UpdateRequired      None of the above.
    .PARAMETER Platform
        Output of Get-SecureBootPlatformState.
    .PARAMETER Certificates
        Output of Get-SecureBootCertificateInventory.
    .PARAMETER Servicing
        Output of Get-SecureBootServicingState.
    .PARAMETER ServicingEvent
        Output of Get-SecureBootServicingEvent. Optional.
    .EXAMPLE
        Get-SecureBootAssessment -Platform $p -Certificates $c -Servicing $s -ServicingEvent $e
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)][pscustomobject]$Platform,
        [AllowNull()][pscustomobject]$Certificates,
        [AllowNull()][pscustomobject]$Servicing,
        [AllowNull()][AllowEmptyCollection()][object[]]$ServicingEvent = @()
    )

    $reasons = New-Object System.Collections.Generic.List[string]
    $result = { param($Status, $Restart = $false, $BitLockerOnly = $false)
        [pscustomobject]@{ Status = $Status; RestartLikelyRequired = [bool]$Restart; BlockedByBitLockerOnly = [bool]$BitLockerOnly; Reasons = [string[]]$reasons }
    }

    if (-not $Platform.UefiSupported) {
        $reasons.Add([string]$Platform.Detail)
        return (& $result 'UefiNotSupported')
    }
    if (-not $Platform.SecureBootEnabled) {
        $reasons.Add([string]$Platform.Detail)
        $reasons.Add('The device is not protected by Secure Boot. Enable Secure Boot through your normal change process; the certificate update can be assessed afterwards.')
        return (& $result 'SecureBootDisabled')
    }

    $events = @($ServicingEvent | Where-Object { $null -ne $_ } | Sort-Object -Property TimeCreated -Descending)
    $latestSuccess = $events | Where-Object { $_.Kind -eq 'Success' } | Select-Object -First 1
    $sinceSuccess = @($events | Where-Object { -not $latestSuccess -or $_.TimeCreated -gt $latestSuccess.TimeCreated })
    $latest = $events | Select-Object -First 1

    $errorCode = 0
    if ($Servicing -and $null -ne $Servicing.UEFICA2023Error) { $errorCode = [int64]$Servicing.UEFICA2023Error }
    $statusText = if ($Servicing) { [string]$Servicing.UEFICA2023Status } else { '' }
    $pendingValue = if ($Servicing) { $Servicing.AvailableUpdates } else { $null }
    $restart = ($null -ne $pendingValue -and [int64]$pendingValue -eq 0x4100) -or ($latest -and $latest.Id -eq 1800)

    if ($statusText -eq 'Updated') {
        $reasons.Add('UEFICA2023Status is Updated.')
        if ($errorCode -ne 0) { $reasons.Add(('A stale UEFICA2023Error value (0x{0:X8}) is still recorded.' -f $errorCode)) }
        return (& $result 'Updated')
    }

    $blocking = @($sinceSuccess | Where-Object { $_.Kind -eq 'Blocking' })
    $firmwareErrors = @($sinceSuccess | Where-Object { $_.Id -eq 1795 })
    $bitLocker = @($sinceSuccess | Where-Object { $_.Kind -eq 'BitLocker' })
    if ($blocking.Count -gt 0 -or $firmwareErrors.Count -ge 2 -or $bitLocker.Count -gt 0) {
        foreach ($e in @($blocking | Select-Object -First 1) + @($bitLocker | Select-Object -First 1)) {
            if ($e) { $reasons.Add("Event $($e.Id) at $($e.TimeCreated): $($e.Meaning).") }
        }
        if ($firmwareErrors.Count -ge 2) { $reasons.Add("Firmware rejected the update $($firmwareErrors.Count) times (event 1795) since the last success.") }
        if ($blocking.Count -gt 0) { $reasons.Add('Microsoft guidance: do not deploy to these devices; check for an OEM firmware update.') }
        $bitLockerOnly = ($bitLocker.Count -gt 0 -and $blocking.Count -eq 0 -and $firmwareErrors.Count -lt 2)
        return (& $result 'Blocked' $restart $bitLockerOnly)
    }

    $failures = @($sinceSuccess | Where-Object { $_.Kind -eq 'Failure' })
    if ($errorCode -ne 0 -or $failures.Count -gt 0) {
        if ($errorCode -ne 0) { $reasons.Add(('UEFICA2023Error is 0x{0:X8}.' -f $errorCode)) }
        if ($Servicing -and $Servicing.UEFICA2023ErrorEvent) { $reasons.Add("Related System event ID: $($Servicing.UEFICA2023ErrorEvent).") }
        if ($failures.Count -gt 0) { $reasons.Add("Latest failure event $($failures[0].Id): $($failures[0].Meaning).") }
        $reasons.Add('Windows retries failed steps after a restart; investigate the event before taking action.')
        return (& $result 'Error' $restart)
    }

    if ($statusText -eq 'InProgress' -or (Test-UpdatePending -Value $pendingValue)) {
        if ($statusText) { $reasons.Add("UEFICA2023Status is $statusText.") }
        $reasons.Add("AvailableUpdates $(Format-HexValue $pendingValue): $(Get-AvailableUpdatesMeaning -Value $pendingValue)")
        if ($restart) { $reasons.Add('A restart is likely required to continue.') }
        return (& $result 'InProgress' $restart)
    }

    if ($Certificates) {
        $missing = @()
        if (-not $Certificates.Kek2023) { $missing += 'KEK 2K CA 2023' }
        if (-not $Certificates.WindowsUefiCa2023) { $missing += 'Windows UEFI CA 2023' }
        if ($Certificates.MicrosoftUefiCa2011 -and -not $Certificates.MicrosoftUefiCa2023) { $missing += 'Microsoft UEFI CA 2023' }
        if ($missing.Count -gt 0) { $reasons.Add("Missing certificates: $($missing -join ', ').") }
        else { $reasons.Add('Required 2023 certificates are present, but servicing has not recorded Updated (the boot manager step may be outstanding).') }
    }
    $reasons.Add('No update request is pending.')
    & $result 'UpdateRequired'
}

function Get-SecureBootExitCode {
    <#
    .SYNOPSIS
        Maps a status and mode to the documented exit code. Pure function.
    .PARAMETER Status
        Status name.
    .PARAMETER Mode
        Assess, Deploy or Verify.
    .EXAMPLE
        Get-SecureBootExitCode -Status InProgress -Mode Verify
    #>
    [CmdletBinding()]
    [OutputType([int])]
    param(
        [Parameter(Mandatory)][string]$Status,
        [Parameter(Mandatory)][ValidateSet('Assess', 'Deploy', 'Verify')][string]$Mode
    )

    switch ($Status) {
        'Updated' { return 0 }
        'Submitted' { return 0 }
        'WhatIf' { return 0 }
        'InProgress' { if ($Mode -eq 'Deploy') { return 0 } else { return 3 } }
        'UpdateRequired' { if ($Mode -eq 'Deploy') { return 4 } else { return 2 } }
        'DeployFailed' { return 4 }
        'Error' { return 5 }
        'Blocked' { return 6 }
        'SecureBootDisabled' { return 7 }
        'UefiNotSupported' { return 8 }
        'DeployRefused' { return 9 }
        default { return 1 }
    }
}

function Get-DeployPlan {
    <#
    .SYNOPSIS
        Decides what Deploy may do, given the assessment and the safety facts. Pure function.
    .PARAMETER Assessment
        Output of Get-SecureBootAssessment.
    .PARAMETER Servicing
        Output of Get-SecureBootServicingState.
    .PARAMETER TaskState
        Output of Get-UpdateTaskState.
    .PARAMETER BitLocker
        Output of Get-OsVolumeBitLockerState.
    .PARAMETER OverwritePending
        Allow overwriting a partially processed AvailableUpdates value.
    .PARAMETER OverridePolicy
        Allow deploying while AvailableUpdatesPolicy exists.
    .PARAMETER EnableUpdateTask
        Allow re-enabling a disabled task.
    .PARAMETER SuspendBitLocker
        Suspend BitLocker for two restarts first.
    .PARAMETER Force
        Proceed with BitLocker protection on, without suspending.
    .EXAMPLE
        Get-DeployPlan -Assessment $a -Servicing $s -TaskState Ready -BitLocker $b
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)][pscustomobject]$Assessment,
        [Parameter(Mandatory)][pscustomobject]$Servicing,
        [Parameter(Mandatory)][string]$TaskState,
        [Parameter(Mandatory)][pscustomobject]$BitLocker,
        [switch]$OverwritePending,
        [switch]$OverridePolicy,
        [switch]$EnableUpdateTask,
        [switch]$SuspendBitLocker,
        [switch]$Force
    )

    $refusals = New-Object System.Collections.Generic.List[string]
    $notes = New-Object System.Collections.Generic.List[string]
    $plan = [ordered]@{ Allowed = $false; RefusalStatus = $null; SuspendBitLocker = $false; EnableTask = $false; WriteRegistry = $false; StartTask = $false }

    switch ($Assessment.Status) {
        'Blocked' {
            if (-not ($Assessment.BlockedByBitLockerOnly -and $SuspendBitLocker)) {
                $refusals.Add('The device is blocked (known firmware issue, missing PK-signed KEK, repeated firmware errors, or BitLocker). Deploy does not override this; install the OEM firmware update or follow the event guidance.')
                if ($Assessment.BlockedByBitLockerOnly) { $refusals.Add('Only a BitLocker event (1032) blocks the update: rerun with -SuspendBitLocker.') }
                $plan.RefusalStatus = 'Blocked'
            }
        }
        'Error' {
            $refusals.Add('Windows recorded a Secure Boot update error. It retries after a restart; requesting the update again does not fix the cause. Investigate UEFICA2023ErrorEvent first.')
            $plan.RefusalStatus = 'Error'
        }
    }

    if ($null -ne $Servicing.AvailableUpdatesPolicy -and -not $OverridePolicy) {
        $refusals.Add("AvailableUpdatesPolicy is $(Format-HexValue $Servicing.AvailableUpdatesPolicy): Group Policy or MDM manages this setting. Use the policy, or rerun with -OverridePolicy.")
    }
    if ($TaskState -eq 'Missing') {
        $refusals.Add('The Secure-Boot-Update scheduled task does not exist. Install current cumulative updates.')
    }
    elseif ($TaskState -eq 'Disabled') {
        if ($EnableUpdateTask) { $plan.EnableTask = $true }
        else { $refusals.Add('The Secure-Boot-Update task is disabled (possibly on purpose). Rerun with -EnableUpdateTask to re-enable it.') }
    }
    if ($BitLocker.ProtectionOn) {
        if (-not $BitLocker.HasRecoveryPassword) { $notes.Add('The OS volume has no recovery password protector; make sure a recovery method is escrowed.') }
        if ($SuspendBitLocker) { $plan.SuspendBitLocker = $true }
        elseif ($Force) { $notes.Add('BitLocker protection stays on (-Force). A recovery prompt is possible on some firmware.') }
        else { $refusals.Add('BitLocker protects the OS volume. Rerun with -SuspendBitLocker (suspends protection for two restarts) or -Force (accept possible recovery prompts).') }
    }

    if ($refusals.Count -eq 0) {
        $plan.Allowed = $true
        $plan.StartTask = $true
        if (-not (Test-UpdatePending -Value $Servicing.AvailableUpdates) -or $OverwritePending) { $plan.WriteRegistry = $true }
        else { $notes.Add("AvailableUpdates is $(Format-HexValue $Servicing.AvailableUpdates); leaving the pending request in place and only starting the task (use -OverwritePending to rewrite it).") }
    }
    elseif (-not $plan.RefusalStatus) {
        $plan.RefusalStatus = 'DeployRefused'
    }
    $plan['Refusals'] = [string[]]$refusals
    $plan['Notes'] = [string[]]$notes
    [pscustomobject]$plan
}

function Invoke-SecureBootUpdateRequest {
    <#
    .SYNOPSIS
        Carries out an allowed deploy plan: optional BitLocker suspension and task enable, registry write, task start.
    .PARAMETER Plan
        Output of Get-DeployPlan with Allowed = $true.
    .PARAMETER CurrentValue
        The AvailableUpdates value before the change (for logging).
    .EXAMPLE
        Invoke-SecureBootUpdateRequest -Plan $plan -CurrentValue 0
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium')]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)][pscustomobject]$Plan,
        [AllowNull()][object]$CurrentValue
    )

    $result = [ordered]@{ WhatIf = $false; Messages = @() }
    $taskTarget = "$($script:TaskPath)$($script:TaskName)"

    if ($Plan.SuspendBitLocker) {
        if ($PSCmdlet.ShouldProcess($env:SystemDrive, 'Suspend BitLocker protection for 2 restarts')) {
            Suspend-BitLocker -MountPoint $env:SystemDrive -RebootCount 2 -ErrorAction Stop | Out-Null
            $result.Messages += "BitLocker suspended on $($env:SystemDrive) for 2 restarts."
        }
        else { $result.WhatIf = $true }
    }
    if ($Plan.EnableTask) {
        if ($PSCmdlet.ShouldProcess($taskTarget, 'Enable scheduled task (was Disabled)')) {
            Enable-ScheduledTask -TaskPath $script:TaskPath -TaskName $script:TaskName -ErrorAction Stop | Out-Null
            $result.Messages += 'Secure-Boot-Update task changed from Disabled to Ready.'
        }
        else { $result.WhatIf = $true }
    }
    if ($Plan.WriteRegistry) {
        if ($PSCmdlet.ShouldProcess($script:SecureBootKeyPath, "Set AvailableUpdates from $(Format-HexValue $CurrentValue) to $(Format-HexValue $script:DeployValue)")) {
            if (-not (Test-Path -Path $script:SecureBootKeyPath)) {
                throw "Registry key $($script:SecureBootKeyPath) does not exist. Is this a UEFI device with current updates?"
            }
            New-ItemProperty -Path $script:SecureBootKeyPath -Name 'AvailableUpdates' -PropertyType DWord -Value $script:DeployValue -Force | Out-Null
            $after = Get-RegistryValueOrNull -Path $script:SecureBootKeyPath -Name 'AvailableUpdates'
            $result.Messages += "AvailableUpdates changed from $(Format-HexValue $CurrentValue) to $(Format-HexValue $after)."
        }
        else { $result.WhatIf = $true }
    }
    if ($Plan.StartTask) {
        if ($PSCmdlet.ShouldProcess($taskTarget, 'Start scheduled task')) {
            Start-ScheduledTask -TaskPath $script:TaskPath -TaskName $script:TaskName -ErrorAction Stop
            $result.Messages += 'Started the Secure-Boot-Update scheduled task.'
        }
        else { $result.WhatIf = $true }
    }
    [pscustomobject]$result
}

function Wait-SecureBootUpdateTask {
    <#
    .SYNOPSIS
        Waits while the Secure-Boot-Update task is running, up to a timeout, and returns its last result.
    .PARAMETER TimeoutSeconds
        Maximum wait in seconds.
    .EXAMPLE
        Wait-SecureBootUpdateTask -TimeoutSeconds 30
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param([ValidateRange(0, 600)][int]$TimeoutSeconds = 30)

    $elapsed = 0
    do {
        if ($TimeoutSeconds -gt 0) { Start-Sleep -Seconds 2; $elapsed += 2 }
        $state = Get-UpdateTaskState
    } while ($state -eq 'Running' -and $elapsed -lt $TimeoutSeconds)

    $lastResult = $null
    try {
        $info = Get-ScheduledTaskInfo -TaskPath $script:TaskPath -TaskName $script:TaskName -ErrorAction Stop
        $lastResult = '0x{0:X8}' -f [uint32]$info.LastTaskResult
    }
    catch { Write-Verbose "Unable to read scheduled task info: $($_.Exception.Message)" }
    [pscustomobject]@{ State = $state; LastTaskResult = $lastResult }
}

function Test-IsAdministrator {
    <#
    .SYNOPSIS
        Returns $true when the current Windows session is elevated.
    .EXAMPLE
        Test-IsAdministrator
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Write-RunLog {
    <#
    .SYNOPSIS
        Appends one result row to a CSV log file.
    .PARAMETER Path
        CSV path.
    .PARAMETER Result
        Result object produced by Invoke-SecureBootCertificateUpdate.
    .EXAMPLE
        Write-RunLog -Path C:\ProgramData\SecureBootUpdate\runs.csv -Result $result
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][pscustomobject]$Result
    )

    $folder = Split-Path -Path $Path -Parent
    if ($folder -and -not (Test-Path -Path $folder)) { New-Item -Path $folder -ItemType Directory -Force | Out-Null }
    [pscustomobject]@{
        Timestamp        = (Get-Date).ToString('s')
        ComputerName     = $Result.ComputerName
        Mode             = $Result.Mode
        Status           = $Result.Status
        ExitCode         = $Result.ExitCode
        AvailableUpdates = $Result.AvailableUpdates
        UEFICA2023Status = $Result.UEFICA2023Status
        Summary          = ($Result.Reasons -join ' ')
    } | Export-Csv -Path $Path -Append -NoTypeInformation -Encoding UTF8
}

function Invoke-SecureBootCertificateUpdate {
    <#
    .SYNOPSIS
        Runs the selected mode and returns a result object that includes the exit code.
    .PARAMETER Mode
        Assess, Deploy or Verify.
    .PARAMETER OverwritePending
        See the script parameter.
    .PARAMETER OverridePolicy
        See the script parameter.
    .PARAMETER EnableUpdateTask
        See the script parameter.
    .PARAMETER SuspendBitLocker
        See the script parameter.
    .PARAMETER Force
        See the script parameter.
    .PARAMETER TaskWaitSeconds
        Seconds to wait for the scheduled task in Deploy mode.
    .PARAMETER EventLookbackDays
        Days of System log to search; 0 skips the event query.
    .EXAMPLE
        Invoke-SecureBootCertificateUpdate -Mode Assess
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium')]
    [OutputType([pscustomobject])]
    param(
        [ValidateSet('Assess', 'Deploy', 'Verify')][string]$Mode = 'Assess',
        [switch]$OverwritePending,
        [switch]$OverridePolicy,
        [switch]$EnableUpdateTask,
        [switch]$SuspendBitLocker,
        [switch]$Force,
        [int]$TaskWaitSeconds = 30,
        [int]$EventLookbackDays = 30
    )

    $platform = Get-SecureBootPlatformState
    $certificates = $null
    $servicing = $null
    $events = @()
    $taskState = $null
    $bitLocker = $null
    if ($platform.UefiSupported -and $platform.SecureBootEnabled) {
        $certificates = Get-SecureBootCertificateInventory
        $servicing = Get-SecureBootServicingState
        $taskState = Get-UpdateTaskState
        $bitLocker = Get-OsVolumeBitLockerState
        if ($EventLookbackDays -gt 0) { $events = @(Get-SecureBootServicingEvent -LookbackDays $EventLookbackDays) }
    }
    $assessment = Get-SecureBootAssessment -Platform $platform -Certificates $certificates -Servicing $servicing -ServicingEvent $events
    $status = $assessment.Status
    $reasons = @($assessment.Reasons)
    $actions = @()

    if ($servicing) {
        if ($null -ne $servicing.AvailableUpdatesPolicy) { $reasons += "AvailableUpdatesPolicy is $(Format-HexValue $servicing.AvailableUpdatesPolicy) (Group Policy / MDM)." }
        if ($servicing.HighConfidenceOptOut) { $reasons += 'HighConfidenceOptOut is set: automatic high-confidence deployment through cumulative updates is disabled.' }
        if ($taskState -and $taskState -notin @('Ready', 'Running')) { $reasons += "Secure-Boot-Update task state: $taskState (updates do not progress while it is disabled or missing)." }
        if ($bitLocker -and $bitLocker.ProtectionOn) { $reasons += "BitLocker protects $($bitLocker.MountPoint); recovery password protector present: $($bitLocker.HasRecoveryPassword)." }
    }

    if ($Mode -eq 'Deploy' -and $status -in @('UpdateRequired', 'InProgress', 'Error', 'Blocked')) {
        $plan = Get-DeployPlan -Assessment $assessment -Servicing $servicing -TaskState $taskState -BitLocker $bitLocker `
            -OverwritePending:$OverwritePending -OverridePolicy:$OverridePolicy -EnableUpdateTask:$EnableUpdateTask -SuspendBitLocker:$SuspendBitLocker -Force:$Force
        $reasons += $plan.Notes
        if (-not $plan.Allowed) {
            $status = $plan.RefusalStatus
            $reasons += $plan.Refusals
            $actions += 'No changes were made.'
        }
        else {
            try {
                $request = Invoke-SecureBootUpdateRequest -Plan $plan -CurrentValue $servicing.AvailableUpdates
                $actions += $request.Messages
                if ($request.WhatIf) {
                    $status = 'WhatIf'
                }
                else {
                    $taskResult = Wait-SecureBootUpdateTask -TimeoutSeconds $TaskWaitSeconds
                    $actions += "Scheduled task state: $($taskResult.State); last result: $($taskResult.LastTaskResult)."
                    $servicing = Get-SecureBootServicingState
                    if ($EventLookbackDays -gt 0) { $events = @(Get-SecureBootServicingEvent -LookbackDays $EventLookbackDays) }
                    $after = Get-SecureBootAssessment -Platform $platform -Certificates (Get-SecureBootCertificateInventory) -Servicing $servicing -ServicingEvent $events
                    $reasons = @($after.Reasons) + @($plan.Notes)
                    $status = if ($after.Status -in @('Updated', 'Error', 'Blocked')) { $after.Status } else { 'Submitted' }
                    if ($status -eq 'Submitted') {
                        $reasons += 'The request was submitted. The task also runs every 12 hours; completion needs normal restarts. Run -Mode Verify afterwards.'
                    }
                }
            }
            catch {
                $status = 'DeployFailed'
                $reasons += "Could not initiate the update: $($_.Exception.Message)"
            }
        }
    }

    [pscustomobject][ordered]@{
        ComputerName          = $env:COMPUTERNAME
        Mode                  = $Mode
        Status                = $status
        ExitCode              = Get-SecureBootExitCode -Status $status -Mode $Mode
        UefiSupported         = $platform.UefiSupported
        SecureBootEnabled     = $platform.SecureBootEnabled
        Kek2023               = if ($certificates) { $certificates.Kek2023 } else { $null }
        WindowsUefiCa2023     = if ($certificates) { $certificates.WindowsUefiCa2023 } else { $null }
        MicrosoftUefiCa2023   = if ($certificates) { $certificates.MicrosoftUefiCa2023 } else { $null }
        OptionRomUefiCa2023   = if ($certificates) { $certificates.OptionRomUefiCa2023 } else { $null }
        MicrosoftUefiCa2011   = if ($certificates) { $certificates.MicrosoftUefiCa2011 } else { $null }
        AvailableUpdates      = if ($servicing) { Format-HexValue $servicing.AvailableUpdates } else { $null }
        AvailableUpdatesState = if ($servicing) { Get-AvailableUpdatesMeaning -Value $servicing.AvailableUpdates } else { $null }
        UEFICA2023Status      = if ($servicing) { $servicing.UEFICA2023Status } else { $null }
        UEFICA2023Error       = if ($servicing -and $null -ne $servicing.UEFICA2023Error) { '0x{0:X8}' -f [uint32]$servicing.UEFICA2023Error } else { $null }
        ConfidenceLevel       = if ($servicing) { $servicing.ConfidenceLevel } else { $null }
        UpdateTaskState       = $taskState
        BitLockerProtected    = if ($bitLocker) { $bitLocker.ProtectionOn } else { $null }
        RestartLikelyRequired = $assessment.RestartLikelyRequired
        RecentEvents          = @($events | Select-Object -First 10 | ForEach-Object { '{0:s} {1} {2}' -f $_.TimeCreated, $_.Id, $_.Meaning })
        Actions               = $actions
        Reasons               = $reasons
    }
}

if ($MyInvocation.InvocationName -ne '.') {
    $ErrorActionPreference = 'Stop'
    $exitCode = 1
    try {
        if ($PSVersionTable.PSEdition -eq 'Core' -and -not $IsWindows) { throw 'This script runs on Windows only.' }
        if (-not (Test-IsAdministrator)) { throw 'Run this script from an elevated session (or as SYSTEM through a deployment tool).' }
        if (-not (Get-Command -Name Confirm-SecureBootUEFI -ErrorAction SilentlyContinue)) {
            throw 'The SecureBoot PowerShell module (Confirm-SecureBootUEFI) is not available.'
        }
        $result = Invoke-SecureBootCertificateUpdate -Mode $Mode -OverwritePending:$OverwritePending -OverridePolicy:$OverridePolicy `
            -EnableUpdateTask:$EnableUpdateTask -SuspendBitLocker:$SuspendBitLocker -Force:$Force `
            -TaskWaitSeconds $TaskWaitSeconds -EventLookbackDays $EventLookbackDays
        $exitCode = $result.ExitCode
        if ($LogPath) {
            try { Write-RunLog -Path $LogPath -Result $result }
            catch { Write-Warning "Unable to write log '$LogPath': $($_.Exception.Message)" }
        }
        $result
    }
    catch {
        Write-Error -Message "Secure Boot certificate update ($Mode) failed: $($_.Exception.Message)" -ErrorAction Continue
        $exitCode = 1
    }
    exit $exitCode
}
