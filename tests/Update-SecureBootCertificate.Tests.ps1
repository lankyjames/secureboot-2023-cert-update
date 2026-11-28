#Requires -Modules Pester
# Pester 5+ tests. Windows-only cmdlets are replaced with stubs so the logic can run on any platform.

BeforeAll {
    function Add-CommandStub([string]$Name, [scriptblock]$Definition) {
        $existing = Get-Command -Name $Name -ErrorAction SilentlyContinue
        if (-not $existing -or $existing.CommandType -eq 'Function') {
            $null = New-Item -Path "Function:\global:$Name" -Value $Definition -Force
        }
    }
    Add-CommandStub Confirm-SecureBootUEFI { [CmdletBinding()] param() }
    Add-CommandStub Get-SecureBootUEFI { [CmdletBinding()] param([string]$Name) $null = $Name }
    Add-CommandStub Get-ScheduledTask { [CmdletBinding()] param([string]$TaskPath, [string]$TaskName) $null = $TaskPath, $TaskName }
    Add-CommandStub Enable-ScheduledTask { [CmdletBinding()] param([string]$TaskPath, [string]$TaskName) $null = $TaskPath, $TaskName }
    Add-CommandStub Start-ScheduledTask { [CmdletBinding()] param([string]$TaskPath, [string]$TaskName) $null = $TaskPath, $TaskName }
    Add-CommandStub Get-ScheduledTaskInfo { [CmdletBinding()] param([string]$TaskPath, [string]$TaskName) $null = $TaskPath, $TaskName }
    Add-CommandStub Get-WinEvent { [CmdletBinding()] param([hashtable]$FilterHashtable) $null = $FilterHashtable }
    Add-CommandStub Get-BitLockerVolume { [CmdletBinding()] param([string]$MountPoint) $null = $MountPoint }
    Add-CommandStub Suspend-BitLocker { [CmdletBinding()] param([string]$MountPoint, [int]$RebootCount) $null = $MountPoint, $RebootCount }

    $script:ScriptPath = Join-Path -Path $PSScriptRoot -ChildPath '../scripts/Update-SecureBootCertificate.ps1'
    . $script:ScriptPath

    function Get-TestPlatform([bool]$Uefi = $true, [bool]$Enabled = $true) {
        [pscustomobject]@{ UefiSupported = $Uefi; SecureBootEnabled = $Enabled; Detail = 'test platform' }
    }
    function Get-TestCertificate([bool]$Kek = $false, [bool]$WinDb = $false, [bool]$MsDb = $false, [bool]$Ms2011 = $true) {
        [pscustomobject]@{
            Kek2023 = $Kek; WindowsUefiCa2023 = $WinDb; MicrosoftUefiCa2023 = $MsDb
            OptionRomUefiCa2023 = $false; MicrosoftUefiCa2011 = $Ms2011; KekReadable = $true; DbReadable = $true
        }
    }
    function Get-TestServicing($Available = $null, $Status = $null, $ErrorCode = $null, $ErrorEvent = $null, $Policy = $null, $OptOut = $null) {
        [pscustomobject]@{
            AvailableUpdates = $Available; AvailableUpdatesPolicy = $Policy; HighConfidenceOptOut = $OptOut
            MicrosoftUpdateManagedOptIn = $null; UEFICA2023Status = $Status; UEFICA2023Error = $ErrorCode
            UEFICA2023ErrorEvent = $ErrorEvent; ConfidenceLevel = $null
        }
    }
    function Get-TestEvent([int]$Id, [datetime]$Time) {
        [pscustomobject]@{ Id = $Id; TimeCreated = $Time; Meaning = "event $Id"; Kind = $script:ServicingEvents[$Id].Kind }
    }
    function Get-TestBitLocker([bool]$On = $false, [bool]$Recovery = $true) {
        [pscustomobject]@{ Available = $true; ProtectionOn = $On; HasRecoveryPassword = $Recovery; MountPoint = 'C:' }
    }
    function Get-TestAssessment([string]$Status = 'UpdateRequired', [bool]$BitLockerOnly = $false) {
        [pscustomobject]@{ Status = $Status; RestartLikelyRequired = $false; BlockedByBitLockerOnly = $BitLockerOnly; Reasons = @() }
    }
}

Describe 'Test-ByteArrayContainsText' {
    It 'finds a certificate name embedded in binary data' {
        $bytes = [byte[]](0, 1, 2) + [System.Text.Encoding]::ASCII.GetBytes('xxWindows UEFI CA 2023yy') + [byte[]](255)
        Test-ByteArrayContainsText -Bytes $bytes -Text 'Windows UEFI CA 2023' | Should -BeTrue
    }
    It 'returns false when the name is absent, or for null input' {
        Test-ByteArrayContainsText -Bytes ([System.Text.Encoding]::ASCII.GetBytes('Microsoft Windows Production PCA 2011')) -Text 'Windows UEFI CA 2023' | Should -BeFalse
        Test-ByteArrayContainsText -Bytes $null -Text 'x' | Should -BeFalse
    }
    It 'does not confuse the Option ROM CA with the third-party UEFI CA' {
        Test-ByteArrayContainsText -Bytes ([System.Text.Encoding]::ASCII.GetBytes('Microsoft Option ROM UEFI CA 2023')) -Text 'Microsoft UEFI CA 2023' | Should -BeFalse
    }
}

Describe 'AvailableUpdates interpretation (KB5068202 states only)' {
    It 'describes <Value>' -ForEach @(
        @{ Value = $null; Pattern = 'No update requested' }
        @{ Value = 0; Pattern = 'No update requested' }
        @{ Value = 0x5944; Pattern = 'Full deployment requested' }
        @{ Value = 0x4100; Pattern = 'restart' }
        @{ Value = 0x4000; Pattern = 'no further steps' }
        @{ Value = 0x4004; Pattern = 'does not document individual bits' }
    ) {
        Get-AvailableUpdatesMeaning -Value $Value | Should -Match $Pattern
    }
    It 'treats 0 and 0x4000 as nothing pending' {
        Test-UpdatePending -Value 0 | Should -BeFalse
        Test-UpdatePending -Value 0x4000 | Should -BeFalse
        Test-UpdatePending -Value $null | Should -BeFalse
        Test-UpdatePending -Value 0x4100 | Should -BeTrue
    }
}

Describe 'Get-SecureBootAssessment' {
    It 'reports UefiNotSupported without UEFI' {
        (Get-SecureBootAssessment -Platform (Get-TestPlatform -Uefi $false -Enabled $false) -Certificates $null -Servicing $null).Status | Should -Be 'UefiNotSupported'
    }
    It 'reports SecureBootDisabled when Secure Boot is off' {
        (Get-SecureBootAssessment -Platform (Get-TestPlatform -Enabled $false) -Certificates $null -Servicing $null).Status | Should -Be 'SecureBootDisabled'
    }
    It 'reports Updated when servicing status is Updated, noting a stale error' {
        $a = Get-SecureBootAssessment -Platform (Get-TestPlatform) -Certificates (Get-TestCertificate $true $true $true) -Servicing (Get-TestServicing -Available 0x4000 -Status 'Updated' -ErrorCode 5)
        $a.Status | Should -Be 'Updated'
        ($a.Reasons -join ' ') | Should -Match 'stale'
    }
    It 'reports Blocked for a known-issue pause (1802)' {
        $events = @((Get-TestEvent -Id 1802 -Time (Get-Date).AddHours(-1)))
        $a = Get-SecureBootAssessment -Platform (Get-TestPlatform) -Certificates (Get-TestCertificate) -Servicing (Get-TestServicing -Available 0x5944 -Status 'InProgress') -ServicingEvent $events
        $a.Status | Should -Be 'Blocked'
        $a.BlockedByBitLockerOnly | Should -BeFalse
        ($a.Reasons -join ' ') | Should -Match 'do not deploy'
    }
    It 'reports Blocked for a missing PK-signed KEK (1803)' {
        $a = Get-SecureBootAssessment -Platform (Get-TestPlatform) -Certificates (Get-TestCertificate) -Servicing (Get-TestServicing) -ServicingEvent @((Get-TestEvent -Id 1803 -Time (Get-Date)))
        $a.Status | Should -Be 'Blocked'
    }
    It 'reports Blocked for repeated firmware errors (two 1795 events)' {
        $events = @((Get-TestEvent -Id 1795 -Time (Get-Date).AddHours(-1)), (Get-TestEvent -Id 1795 -Time (Get-Date).AddHours(-13)))
        (Get-SecureBootAssessment -Platform (Get-TestPlatform) -Certificates (Get-TestCertificate) -Servicing (Get-TestServicing -Available 0x4004) -ServicingEvent $events).Status | Should -Be 'Blocked'
    }
    It 'reports Error, not Blocked, for a single 1795' {
        $events = @((Get-TestEvent -Id 1795 -Time (Get-Date).AddHours(-1)))
        (Get-SecureBootAssessment -Platform (Get-TestPlatform) -Certificates (Get-TestCertificate) -Servicing (Get-TestServicing -Available 0x4004) -ServicingEvent $events).Status | Should -Be 'Error'
    }
    It 'reports Blocked by BitLocker only for event 1032' {
        $a = Get-SecureBootAssessment -Platform (Get-TestPlatform) -Certificates (Get-TestCertificate) -Servicing (Get-TestServicing -Available 0x5944) -ServicingEvent @((Get-TestEvent -Id 1032 -Time (Get-Date)))
        $a.Status | Should -Be 'Blocked'
        $a.BlockedByBitLockerOnly | Should -BeTrue
    }
    It 'ignores failures older than the last success event' {
        $events = @((Get-TestEvent -Id 1808 -Time (Get-Date).AddHours(-1)), (Get-TestEvent -Id 1802 -Time (Get-Date).AddDays(-3)), (Get-TestEvent -Id 1795 -Time (Get-Date).AddDays(-4)))
        (Get-SecureBootAssessment -Platform (Get-TestPlatform) -Certificates (Get-TestCertificate $true $true $true) -Servicing (Get-TestServicing -Available 0x4100 -Status 'InProgress') -ServicingEvent $events).Status | Should -Be 'InProgress'
    }
    It 'reports Error when UEFICA2023Error is non-zero' {
        $a = Get-SecureBootAssessment -Platform (Get-TestPlatform) -Certificates (Get-TestCertificate) -Servicing (Get-TestServicing -Available 0x4004 -Status 'InProgress' -ErrorCode 0x80070013 -ErrorEvent 1796)
        $a.Status | Should -Be 'Error'
        ($a.Reasons -join ' ') | Should -Match '1796'
    }
    It 'reports InProgress and a likely restart at 0x4100' {
        $a = Get-SecureBootAssessment -Platform (Get-TestPlatform) -Certificates (Get-TestCertificate $true $true $true) -Servicing (Get-TestServicing -Available 0x4100)
        $a.Status | Should -Be 'InProgress'
        $a.RestartLikelyRequired | Should -BeTrue
    }
    It 'does not treat the residual 0x4000 value as pending' {
        (Get-SecureBootAssessment -Platform (Get-TestPlatform) -Certificates (Get-TestCertificate $true $true $true) -Servicing (Get-TestServicing -Available 0x4000)).Status | Should -Be 'UpdateRequired'
    }
    It 'reports UpdateRequired and lists missing certificates' {
        $a = Get-SecureBootAssessment -Platform (Get-TestPlatform) -Certificates (Get-TestCertificate -WinDb $true) -Servicing (Get-TestServicing -Available 0)
        $a.Status | Should -Be 'UpdateRequired'
        ($a.Reasons -join ' ') | Should -Match 'KEK 2K CA 2023'
        ($a.Reasons -join ' ') | Should -Match 'Microsoft UEFI CA 2023'
    }
    It 'does not require the third-party 2023 CA when the 2011 third-party CA is absent' {
        $a = Get-SecureBootAssessment -Platform (Get-TestPlatform) -Certificates (Get-TestCertificate -Kek $true -WinDb $true -Ms2011 $false) -Servicing (Get-TestServicing)
        ($a.Reasons -join ' ') | Should -Match 'boot manager step may be outstanding'
    }
}

Describe 'Get-SecureBootExitCode' {
    It 'maps <Status> in <Mode> mode to <Code>' -ForEach @(
        @{ Status = 'Updated'; Mode = 'Verify'; Code = 0 }
        @{ Status = 'Submitted'; Mode = 'Deploy'; Code = 0 }
        @{ Status = 'InProgress'; Mode = 'Deploy'; Code = 0 }
        @{ Status = 'UpdateRequired'; Mode = 'Assess'; Code = 2 }
        @{ Status = 'InProgress'; Mode = 'Verify'; Code = 3 }
        @{ Status = 'DeployFailed'; Mode = 'Deploy'; Code = 4 }
        @{ Status = 'Error'; Mode = 'Assess'; Code = 5 }
        @{ Status = 'Blocked'; Mode = 'Deploy'; Code = 6 }
        @{ Status = 'SecureBootDisabled'; Mode = 'Assess'; Code = 7 }
        @{ Status = 'UefiNotSupported'; Mode = 'Verify'; Code = 8 }
        @{ Status = 'DeployRefused'; Mode = 'Deploy'; Code = 9 }
        @{ Status = 'Nonsense'; Mode = 'Assess'; Code = 1 }
    ) {
        Get-SecureBootExitCode -Status $Status -Mode $Mode | Should -Be $Code
    }
}

Describe 'Get-DeployPlan (safety checks)' {
    It 'allows a clean UpdateRequired device and writes the registry' {
        $p = Get-DeployPlan -Assessment (Get-TestAssessment) -Servicing (Get-TestServicing -Available 0) -TaskState 'Ready' -BitLocker (Get-TestBitLocker)
        $p.Allowed | Should -BeTrue
        $p.WriteRegistry | Should -BeTrue
        $p.StartTask | Should -BeTrue
    }
    It 'refuses a Blocked device, even with every override switch' {
        $p = Get-DeployPlan -Assessment (Get-TestAssessment -Status 'Blocked') -Servicing (Get-TestServicing) -TaskState 'Ready' -BitLocker (Get-TestBitLocker -On $true) `
            -OverwritePending -OverridePolicy -EnableUpdateTask -SuspendBitLocker -Force
        $p.Allowed | Should -BeFalse
        $p.RefusalStatus | Should -Be 'Blocked'
    }
    It 'allows a BitLocker-only block when -SuspendBitLocker is given' {
        $p = Get-DeployPlan -Assessment (Get-TestAssessment -Status 'Blocked' -BitLockerOnly $true) -Servicing (Get-TestServicing) -TaskState 'Ready' -BitLocker (Get-TestBitLocker -On $true) -SuspendBitLocker
        $p.Allowed | Should -BeTrue
        $p.SuspendBitLocker | Should -BeTrue
    }
    It 'refuses an Error device' {
        (Get-DeployPlan -Assessment (Get-TestAssessment -Status 'Error') -Servicing (Get-TestServicing) -TaskState 'Ready' -BitLocker (Get-TestBitLocker)).RefusalStatus | Should -Be 'Error'
    }
    It 'refuses when a policy value exists unless -OverridePolicy' {
        $p = Get-DeployPlan -Assessment (Get-TestAssessment) -Servicing (Get-TestServicing -Policy 0) -TaskState 'Ready' -BitLocker (Get-TestBitLocker)
        $p.RefusalStatus | Should -Be 'DeployRefused'
        ($p.Refusals -join ' ') | Should -Match 'OverridePolicy'
        (Get-DeployPlan -Assessment (Get-TestAssessment) -Servicing (Get-TestServicing -Policy 0) -TaskState 'Ready' -BitLocker (Get-TestBitLocker) -OverridePolicy).Allowed | Should -BeTrue
    }
    It 'refuses a disabled task unless -EnableUpdateTask, and refuses a missing task' {
        (Get-DeployPlan -Assessment (Get-TestAssessment) -Servicing (Get-TestServicing) -TaskState 'Disabled' -BitLocker (Get-TestBitLocker)).Allowed | Should -BeFalse
        $p = Get-DeployPlan -Assessment (Get-TestAssessment) -Servicing (Get-TestServicing) -TaskState 'Disabled' -BitLocker (Get-TestBitLocker) -EnableUpdateTask
        $p.Allowed | Should -BeTrue
        $p.EnableTask | Should -BeTrue
        (Get-DeployPlan -Assessment (Get-TestAssessment) -Servicing (Get-TestServicing) -TaskState 'Missing' -BitLocker (Get-TestBitLocker) -EnableUpdateTask).Allowed | Should -BeFalse
    }
    It 'refuses with BitLocker on unless -SuspendBitLocker or -Force' {
        (Get-DeployPlan -Assessment (Get-TestAssessment) -Servicing (Get-TestServicing) -TaskState 'Ready' -BitLocker (Get-TestBitLocker -On $true)).Allowed | Should -BeFalse
        (Get-DeployPlan -Assessment (Get-TestAssessment) -Servicing (Get-TestServicing) -TaskState 'Ready' -BitLocker (Get-TestBitLocker -On $true) -SuspendBitLocker).SuspendBitLocker | Should -BeTrue
        $p = Get-DeployPlan -Assessment (Get-TestAssessment) -Servicing (Get-TestServicing) -TaskState 'Ready' -BitLocker (Get-TestBitLocker -On $true -Recovery $false) -Force
        $p.Allowed | Should -BeTrue
        $p.SuspendBitLocker | Should -BeFalse
        ($p.Notes -join ' ') | Should -Match 'no recovery password'
    }
    It 'keeps a pending request unless -OverwritePending' {
        (Get-DeployPlan -Assessment (Get-TestAssessment -Status 'InProgress') -Servicing (Get-TestServicing -Available 0x4100) -TaskState 'Ready' -BitLocker (Get-TestBitLocker)).WriteRegistry | Should -BeFalse
        (Get-DeployPlan -Assessment (Get-TestAssessment -Status 'InProgress') -Servicing (Get-TestServicing -Available 0x4100) -TaskState 'Ready' -BitLocker (Get-TestBitLocker) -OverwritePending).WriteRegistry | Should -BeTrue
    }
}

Describe 'Get-SecureBootPlatformState' {
    It 'treats a Confirm-SecureBootUEFI exception as no UEFI support' {
        Mock Confirm-SecureBootUEFI { throw 'Cmdlet not supported on this platform' }
        (Get-SecureBootPlatformState).UefiSupported | Should -BeFalse
    }
    It 'reports UEFI with Secure Boot disabled or enabled' {
        Mock Confirm-SecureBootUEFI { $false }
        (Get-SecureBootPlatformState).SecureBootEnabled | Should -BeFalse
        Mock Confirm-SecureBootUEFI { $true }
        (Get-SecureBootPlatformState).SecureBootEnabled | Should -BeTrue
    }
}

Describe 'Get-SecureBootCertificateInventory' {
    It 'detects certificates from mocked firmware variables' {
        Mock Get-SecureBootUEFI -ParameterFilter { $Name -eq 'KEK' } { [pscustomobject]@{ Bytes = [System.Text.Encoding]::ASCII.GetBytes('..Microsoft Corporation KEK 2K CA 2023..') } }
        Mock Get-SecureBootUEFI -ParameterFilter { $Name -eq 'db' } { [pscustomobject]@{ Bytes = [System.Text.Encoding]::ASCII.GetBytes('..Microsoft Corporation UEFI CA 2011..Windows UEFI CA 2023..') } }
        $inv = Get-SecureBootCertificateInventory
        $inv.Kek2023 | Should -BeTrue
        $inv.WindowsUefiCa2023 | Should -BeTrue
        $inv.MicrosoftUefiCa2023 | Should -BeFalse
        $inv.MicrosoftUefiCa2011 | Should -BeTrue
    }
    It 'returns false values when the variables cannot be read' {
        Mock Get-SecureBootUEFI { throw 'access denied' }
        (Get-SecureBootCertificateInventory).KekReadable | Should -BeFalse
    }
}

Describe 'Registry, task, BitLocker and event readers' {
    It 'reads servicing values from the Servicing key (KB5068202)' {
        Mock Get-ItemProperty -ParameterFilter { $Name -eq 'AvailableUpdates' } { [pscustomobject]@{ AvailableUpdates = 0x4100 } }
        Mock Get-ItemProperty -ParameterFilter { $Name -eq 'UEFICA2023Status' -and $Path -like '*Servicing' } { [pscustomobject]@{ UEFICA2023Status = 'InProgress' } }
        Mock Get-ItemProperty -ParameterFilter { $Name -eq 'HighConfidenceOptOut' } { [pscustomobject]@{ HighConfidenceOptOut = 1 } }
        Mock Get-ItemProperty { throw 'value not found' }
        $s = Get-SecureBootServicingState
        $s.AvailableUpdates | Should -Be 0x4100
        $s.UEFICA2023Status | Should -Be 'InProgress'
        $s.HighConfidenceOptOut | Should -Be 1
        $s.AvailableUpdatesPolicy | Should -BeNullOrEmpty
    }
    It 'falls back to the parent key for UEFICA2023Status' {
        Mock Get-ItemProperty -ParameterFilter { $Name -eq 'UEFICA2023Status' -and $Path -notlike '*Servicing' } { [pscustomobject]@{ UEFICA2023Status = 'Updated' } }
        Mock Get-ItemProperty { throw 'value not found' }
        (Get-SecureBootServicingState).UEFICA2023Status | Should -Be 'Updated'
    }
    It 'reports task states, including a missing task' {
        Mock Get-ScheduledTask { [pscustomobject]@{ State = 'Disabled' } }
        Get-UpdateTaskState | Should -Be 'Disabled'
        Mock Get-ScheduledTask { throw 'not found' }
        Get-UpdateTaskState | Should -Be 'Missing'
    }
    It 'reads BitLocker protection and recovery password presence' {
        Mock Get-BitLockerVolume { [pscustomobject]@{ ProtectionStatus = 'On'; KeyProtector = @([pscustomobject]@{ KeyProtectorType = 'Tpm' }, [pscustomobject]@{ KeyProtectorType = 'RecoveryPassword' }) } }
        $b = Get-OsVolumeBitLockerState
        $b.ProtectionOn | Should -BeTrue
        $b.HasRecoveryPassword | Should -BeTrue
        Mock Get-BitLockerVolume { throw 'BitLocker not installed' }
        (Get-OsVolumeBitLockerState).ProtectionOn | Should -BeFalse
    }
    It 'maps TPM-WMI events newest first and ignores other providers' {
        Mock Get-WinEvent {
            @(
                [pscustomobject]@{ Id = 1801; TimeCreated = (Get-Date).AddHours(-5); ProviderName = 'Microsoft-Windows-TPM-WMI' },
                [pscustomobject]@{ Id = 1802; TimeCreated = (Get-Date).AddHours(-1); ProviderName = 'Microsoft-Windows-TPM-WMI' },
                [pscustomobject]@{ Id = 1036; TimeCreated = (Get-Date); ProviderName = 'SomeOtherProvider' }
            )
        }
        $events = @(Get-SecureBootServicingEvent -LookbackDays 7)
        $events.Count | Should -Be 2
        $events[0].Id | Should -Be 1802
        $events[0].Kind | Should -Be 'Blocking'
    }
    It 'returns nothing when no events match' {
        Mock Get-WinEvent { throw 'No events were found that match the specified selection criteria.' }
        @(Get-SecureBootServicingEvent).Count | Should -Be 0
    }
}

Describe 'Invoke-SecureBootUpdateRequest' {
    BeforeEach {
        Mock Test-Path { $true }
        Mock New-ItemProperty { }
        Mock Get-ItemProperty { [pscustomobject]@{ AvailableUpdates = 0x5944 } }
        Mock Enable-ScheduledTask { }
        Mock Start-ScheduledTask { }
        Mock Suspend-BitLocker { }
        $script:FullPlan = [pscustomobject]@{ Allowed = $true; SuspendBitLocker = $true; EnableTask = $true; WriteRegistry = $true; StartTask = $true }
    }
    It 'makes no changes with -WhatIf' {
        $r = Invoke-SecureBootUpdateRequest -Plan $script:FullPlan -CurrentValue 0 -WhatIf
        $r.WhatIf | Should -BeTrue
        Should -Invoke Suspend-BitLocker -Times 0
        Should -Invoke Enable-ScheduledTask -Times 0
        Should -Invoke New-ItemProperty -Times 0
        Should -Invoke Start-ScheduledTask -Times 0
    }
    It 'performs every planned step with logged before/after values' {
        $r = Invoke-SecureBootUpdateRequest -Plan $script:FullPlan -CurrentValue 0 -Confirm:$false
        Should -Invoke Suspend-BitLocker -Times 1 -ParameterFilter { $RebootCount -eq 2 }
        Should -Invoke Enable-ScheduledTask -Times 1
        Should -Invoke New-ItemProperty -Times 1 -ParameterFilter { $Name -eq 'AvailableUpdates' -and $Value -eq 0x5944 -and $PropertyType -eq 'DWord' }
        ($r.Messages -join ' ') | Should -Match 'from 0x0 to 0x5944'
    }
    It 'skips steps the plan does not include' {
        $plan = [pscustomobject]@{ Allowed = $true; SuspendBitLocker = $false; EnableTask = $false; WriteRegistry = $false; StartTask = $true }
        $null = Invoke-SecureBootUpdateRequest -Plan $plan -CurrentValue 0x4100 -Confirm:$false
        Should -Invoke New-ItemProperty -Times 0
        Should -Invoke Enable-ScheduledTask -Times 0
        Should -Invoke Start-ScheduledTask -Times 1
    }
}

Describe 'Invoke-SecureBootCertificateUpdate' {
    BeforeEach {
        Mock Get-SecureBootServicingEvent { }
        Mock Get-SecureBootCertificateInventory { Get-TestCertificate -WinDb $true }
        Mock Get-UpdateTaskState { 'Ready' }
        Mock Get-OsVolumeBitLockerState { Get-TestBitLocker }
        Mock Wait-SecureBootUpdateTask { [pscustomobject]@{ State = 'Ready'; LastTaskResult = '0x00000000' } }
        Mock Invoke-SecureBootUpdateRequest { [pscustomobject]@{ WhatIf = $false; Messages = @('ok') } }
        Mock Get-SecureBootPlatformState { Get-TestPlatform }
        Mock Get-SecureBootServicingState { Get-TestServicing -Available 0 }
    }
    It 'returns exit code 7 for a device with Secure Boot disabled, and changes nothing' {
        Mock Get-SecureBootPlatformState { Get-TestPlatform -Enabled $false }
        $r = Invoke-SecureBootCertificateUpdate -Mode Deploy
        $r.ExitCode | Should -Be 7
        Should -Invoke Invoke-SecureBootUpdateRequest -Times 0
    }
    It 'returns exit code 8 without UEFI support' {
        Mock Get-SecureBootPlatformState { Get-TestPlatform -Uefi $false -Enabled $false }
        (Invoke-SecureBootCertificateUpdate -Mode Assess).ExitCode | Should -Be 8
    }
    It 'returns exit code 2 in Assess mode when an update is required' {
        (Invoke-SecureBootCertificateUpdate -Mode Assess).ExitCode | Should -Be 2
    }
    It 'submits the request in Deploy mode and returns exit code 0' {
        $r = Invoke-SecureBootCertificateUpdate -Mode Deploy -Confirm:$false
        Should -Invoke Invoke-SecureBootUpdateRequest -Times 1
        $r.Status | Should -Be 'Submitted'
        $r.ExitCode | Should -Be 0
    }
    It 'does not write anything for a Blocked device (1802) and returns exit code 6' {
        Mock Get-SecureBootServicingEvent { Get-TestEvent -Id 1802 -Time (Get-Date) }
        $r = Invoke-SecureBootCertificateUpdate -Mode Deploy -OverwritePending -OverridePolicy -EnableUpdateTask -Force -Confirm:$false
        Should -Invoke Invoke-SecureBootUpdateRequest -Times 0
        $r.Status | Should -Be 'Blocked'
        $r.ExitCode | Should -Be 6
        ($r.Actions -join ' ') | Should -Match 'No changes'
    }
    It 'does not write anything for an Error device and returns exit code 5' {
        Mock Get-SecureBootServicingState { Get-TestServicing -Available 0x4004 -ErrorCode 1 }
        $r = Invoke-SecureBootCertificateUpdate -Mode Deploy -Confirm:$false
        Should -Invoke Invoke-SecureBootUpdateRequest -Times 0
        $r.ExitCode | Should -Be 5
    }
    It 'refuses with exit code 9 when BitLocker is on and no BitLocker switch is given' {
        Mock Get-OsVolumeBitLockerState { Get-TestBitLocker -On $true }
        $r = Invoke-SecureBootCertificateUpdate -Mode Deploy -Confirm:$false
        $r.ExitCode | Should -Be 9
        Should -Invoke Invoke-SecureBootUpdateRequest -Times 0
    }
    It 'refuses with exit code 9 when the task is disabled' {
        Mock Get-UpdateTaskState { 'Disabled' }
        (Invoke-SecureBootCertificateUpdate -Mode Deploy -Confirm:$false).ExitCode | Should -Be 9
    }
    It 'reports WhatIf at the top level without waiting for the task' {
        Mock Invoke-SecureBootUpdateRequest { [pscustomobject]@{ WhatIf = $true; Messages = @() } }
        $r = Invoke-SecureBootCertificateUpdate -Mode Deploy -WhatIf
        $r.Status | Should -Be 'WhatIf'
        Should -Invoke Wait-SecureBootUpdateTask -Times 0
    }
    It 'returns exit code 4 when the update cannot be initiated' {
        Mock Invoke-SecureBootUpdateRequest { throw 'The system cannot find the file specified' }
        $r = Invoke-SecureBootCertificateUpdate -Mode Deploy -Confirm:$false
        $r.Status | Should -Be 'DeployFailed'
        $r.ExitCode | Should -Be 4
    }
    It 'does not deploy when the device is already updated' {
        Mock Get-SecureBootServicingState { Get-TestServicing -Available 0x4000 -Status 'Updated' }
        $r = Invoke-SecureBootCertificateUpdate -Mode Deploy -Confirm:$false
        Should -Invoke Invoke-SecureBootUpdateRequest -Times 0
        $r.ExitCode | Should -Be 0
    }
    It 'returns exit code 3 in Verify mode while the update is in progress' {
        Mock Get-SecureBootServicingState { Get-TestServicing -Available 0x4100 -Status 'InProgress' }
        $r = Invoke-SecureBootCertificateUpdate -Mode Verify
        $r.ExitCode | Should -Be 3
        $r.AvailableUpdatesState | Should -Match 'restart'
    }
}

Describe 'Parameter definitions' {
    BeforeAll { $script:Command = Get-Command -Name $script:ScriptPath }
    It 'restricts Mode to Assess, Deploy and Verify' {
        $set = $script:Command.Parameters['Mode'].Attributes | Where-Object { $_ -is [System.Management.Automation.ValidateSetAttribute] }
        $set.ValidValues | Should -Be @('Assess', 'Deploy', 'Verify')
    }
    It 'has no parameter that overrides a Blocked or Error state' {
        $script:Command.Parameters.Keys | Should -Not -Contain 'AllowBlocked'
        $script:Command.Parameters.Keys | Should -Not -Contain 'UpdateValue'
    }
    It 'supports -WhatIf' {
        $script:Command.Parameters.Keys | Should -Contain 'WhatIf'
    }
}
