# secureboot-2023-cert-update

A PowerShell script that assesses, deploys and verifies Microsoft's Secure Boot 2023 certificate
update on Windows devices. It uses the registry key and scheduled task that Microsoft documents
for IT-managed updates.

## Overview

`scripts/Update-SecureBootCertificate.ps1` has three modes:

| Mode | Changes the device? | Purpose |
|---|---|---|
| `Assess` (default) | No | Reports UEFI and Secure Boot state, 2023 certificates in KEK and DB, servicing registry values and recent servicing events, and says whether action is needed |
| `Deploy` | Yes (registry value, task start, optional BitLocker suspension) | After safety checks, sets `AvailableUpdates = 0x5944` and starts the built-in `Secure-Boot-Update` scheduled task. Never restarts the device |
| `Verify` | No | Checks after restarts whether the update finished, is still in progress, or is blocked |

Each run returns a result object and a deployment-tool-friendly exit code. Devices without UEFI
support or with Secure Boot disabled get their own exit codes (8 and 7), so they do not count as
compliant.

Deploy refuses to change anything when:

* the device is **Blocked**: Microsoft's known-issue pause (event 1802), no PK-signed KEK (1803),
  repeated firmware errors (1795), or a BitLocker incompatibility (1032);
* Windows recorded an update **error**.

No switch overrides either of these. Deploy also stops and asks for an explicit opt-in when Group
Policy or MDM manages the setting (`-OverridePolicy`), when the update task is disabled
(`-EnableUpdateTask`), or when BitLocker protects the OS volume (`-SuspendBitLocker` or `-Force`).

## Problem

The Microsoft Secure Boot certificates issued in 2011 expire during 2026. Devices that do not get
the 2023 certificates still boot, but they stop receiving boot-level security updates. Microsoft
provides the servicing mechanism. What fleet administrators lack is a predictable script for
deployment tools that:

* reports devices where the update does not apply under their own status, instead of failing or
  hiding them;
* refuses to push the update to devices that Microsoft has paused or whose firmware rejects it;
* respects Group Policy, a disabled update task and BitLocker instead of silently overriding them;
* does not overwrite a request that is already in progress;
* tells "waiting for a restart" apart from "firmware rejected the update";
* returns exit codes that RMM and software-deployment tools can act on.

## Audience

Windows and Windows Server administrators who manage fleets with RMM, Configuration Manager,
Intune scripts or similar tools, and who want to control the timing of the Secure Boot
certificate update rather than wait for automatic rollout.

## Contents

| Path | Purpose | Testing status |
|---|---|---|
| `scripts/Update-SecureBootCertificate.ps1` | Assess / Deploy / Verify the 2023 certificate update | **Tested (unit tests, mocked)**: 72 Pester tests with mocked firmware, registry, task, BitLocker and event cmdlets. Not run against real firmware |
| `docs/background.md` | How the AvailableUpdates / scheduled task / event mechanism works, with Microsoft links | n/a |
| `docs/rollout.md` | Pilot and wave rollout guide, failure handling | n/a |
| `tests/` | Pester tests | n/a |

## Requirements

* A Windows version that supports Secure Boot. Microsoft's registry method applies to Windows
  Server 2012 and later, and to supported Windows 10 and 11 versions, with updates released on or
  after November 11, 2025 (KB5068202)
* Windows PowerShell 5.1 or PowerShell 7 on Windows
* The built-in `SecureBoot` module (`Confirm-SecureBootUEFI`, `Get-SecureBootUEFI`)
* An elevated session, or SYSTEM through a deployment tool

## Installation

Copy `scripts/Update-SecureBootCertificate.ps1` to the device or into your deployment tool's
package. The script needs no modules beyond those built into Windows.

## Configuration

Everything is set through parameters:

| Parameter | Default | Notes |
|---|---|---|
| `-Mode` | `Assess` | `Assess`, `Deploy` or `Verify` |
| `-SuspendBitLocker` | off | Deploy only: suspend BitLocker on the OS volume for two restarts first |
| `-Force` | off | Deploy only: proceed while BitLocker stays on (possible recovery prompts) |
| `-OverridePolicy` | off | Deploy only: proceed although `AvailableUpdatesPolicy` (Group Policy / MDM) exists |
| `-EnableUpdateTask` | off | Deploy only: re-enable a disabled `Secure-Boot-Update` task |
| `-OverwritePending` | off | Deploy only: rewrite a partially processed `AvailableUpdates` value |
| `-TaskWaitSeconds` | `30` | Deploy only: how long to wait for the task before re-reading status |
| `-EventLookbackDays` | `30` | Days of System log to search. `0` skips the event query |
| `-LogPath` | none | Appends one CSV row per run |

## Usage

```powershell
# Read-only assessment
.\Update-SecureBootCertificate.ps1

# Preview what Deploy would change
.\Update-SecureBootCertificate.ps1 -Mode Deploy -SuspendBitLocker -WhatIf

# Request the update (suspending BitLocker for two restarts) and log the result
.\Update-SecureBootCertificate.ps1 -Mode Deploy -SuspendBitLocker -LogPath C:\ProgramData\SecureBootUpdate\runs.csv

# After one or two restarts
.\Update-SecureBootCertificate.ps1 -Mode Verify
```

## Examples

Example (synthetic) `Assess` result on a device that still needs the update:

```text
ComputerName          : WS-EXAMPLE-01
Mode                  : Assess
Status                : UpdateRequired
ExitCode              : 2
SecureBootEnabled     : True
Kek2023               : False
WindowsUefiCa2023     : True
MicrosoftUefiCa2023   : False
AvailableUpdates      : 0x0
AvailableUpdatesState : No update requested.
UEFICA2023Status      :
UpdateTaskState       : Ready
BitLockerProtected    : True
Reasons               : {Missing certificates: KEK 2K CA 2023, Microsoft UEFI CA 2023., No update request is pending.}
```

Exit codes:

| Code | Meaning |
|---|---|
| 0 | Updated, or (Deploy) request submitted or already being processed |
| 1 | Unexpected error or missing prerequisite (for example, not elevated) |
| 2 | Update required (Assess / Verify) |
| 3 | Update in progress or restart pending (Assess / Verify) |
| 4 | Deploy could not initiate the update |
| 5 | Windows recorded a Secure Boot update error |
| 6 | Blocked: known-issue pause (1802), no PK-signed KEK (1803), repeated firmware errors (1795) or BitLocker (1032) |
| 7 | Secure Boot is disabled |
| 8 | UEFI Secure Boot is not supported or not available |
| 9 | Deploy refused by a safety check (policy value, disabled task, BitLocker) |

## Safety

* **Deploy changes firmware-related state.** It writes `AvailableUpdates` and starts a task that
  writes UEFI variables. Treat this as a one-way change. Test on every hardware model first (see
  [docs/rollout.md](docs/rollout.md)).
* **Deploy does not prompt.** It uses ConfirmImpact Medium so deployment tools can run it
  unattended; choosing `-Mode Deploy` is the opt-in. `-WhatIf` previews every step, and
  `-Confirm` forces prompts. Before/after values are logged.
* Deploy never acts on Blocked or Error devices, and there is no override for that.
* The script never restarts the device and never removes 2011 certificates or applies DBX
  revocations.
* The script never modifies `AvailableUpdatesPolicy` (the Group Policy / MDM value). When the
  value exists, Deploy stops unless you pass `-OverridePolicy`. A disabled update task is only
  re-enabled with `-EnableUpdateTask`.
* **BitLocker:** Deploy stops when BitLocker protects the OS volume. `-SuspendBitLocker` suspends
  protection for two restarts, which is what Microsoft advises for event 1032. `-Force` proceeds
  without suspending. Escrow recovery keys first in either case.
* Requires administrative rights.

## Limitations

* Certificate detection searches for the certificate subject names in the raw KEK and DB bytes.
  This is reliable for Microsoft's certificates but does not validate signatures.
* The script cannot fix firmware that rejects variable writes (events 1795, 1802 and 1803). Those
  need vendor firmware updates or host-side fixes.
* Microsoft does not document the individual `AvailableUpdates` bits. The script uses only the
  documented values (0x5944, 0x4100, 0x4000).
* Microsoft may change event IDs or registry values. [docs/background.md](docs/background.md)
  cites the pages that were checked on 2026-11-27.
* Platform-managed virtual firmware (for example, cloud VMs with trusted launch) may not accept
  guest writes. Exclude such VMs and follow the platform vendor's guidance.
* It runs locally on one device. Fleet orchestration is up to your deployment tool.
* Nothing in this repository is production-ready. Review and pilot it before use.

## Testing status

`Update-SecureBootCertificate.ps1` is **Tested (unit tests, mocked)**. 72 Pester tests cover:

* certificate detection from mocked UEFI variable bytes;
* registry, task, BitLocker and event readers;
* the classification rules (including Blocked for 1802, 1803, repeated 1795 and 1032);
* every Deploy safety check and refusal;
* `-WhatIf` at each level, and exit-code mapping.

All Windows-only cmdlets are stubbed. The script has not been run against real UEFI firmware.
PSScriptAnalyzer (repository settings) reports no findings in the maintainer's isolated test
container. The CI workflow repeats both checks on every push.

Run the tests locally:

```powershell
Invoke-ScriptAnalyzer -Path . -Recurse -Settings ./PSScriptAnalyzerSettings.psd1
Invoke-Pester -Path ./tests -Output Detailed
```

## AI-assisted development

These tools were developed with AI assistance. An AI assistant generated the initial
implementations iteratively from the maintainer's requirements. The maintainer then consolidated,
refactored, sanitized and tested them. Review every script before you use it in your environment.

## License

[MIT](LICENSE)
