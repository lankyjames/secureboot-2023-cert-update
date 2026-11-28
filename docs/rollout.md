# Rollout guide

A suggested way to take the script from a lab to a fleet. Adapt it to your change-management
process. Sources are listed in [background.md](background.md).

## 1. Prepare

* Install current cumulative updates on every target. The registry support ships in updates
  released on or after November 11, 2025 (KB5068202).
* Install current firmware (BIOS/UEFI) from the hardware vendor. Microsoft recommends this before
  piloting (Learn: Update Secure Boot certificates for Windows devices).
* Confirm that BitLocker recovery keys are escrowed for every encrypted device. Decide whether
  you will suspend BitLocker for the update (`-SuspendBitLocker`) or accept possible recovery
  prompts (`-Force`).
* Decide who owns the setting. If Group Policy or Intune already manages it
  (`AvailableUpdatesPolicy`), use the policy instead of this script.
* For Hyper-V guests, patch and restart the hosts first.
* Exclude VMs whose virtual firmware the platform manages (cloud VMs with trusted launch and
  similar). Follow the platform vendor's guidance for those.

## 2. Inventory (read-only)

```powershell
.\Update-SecureBootCertificate.ps1 -Mode Assess -LogPath C:\ProgramData\SecureBootUpdate\runs.csv
```

| Status | Exit | Next step |
|---|---|---|
| Updated | 0 | Nothing to do |
| UpdateRequired | 2 | Candidate for deployment |
| InProgress | 3 | A request is pending. Let normal restarts happen |
| Error | 5 | Windows recorded an error. Read `UEFICA2023ErrorEvent` and the event, then let Windows retry after a restart |
| Blocked | 6 | Do not deploy. Wait for the OEM firmware update (1802, 1803, repeated 1795), or suspend BitLocker (1032) |
| SecureBootDisabled | 7 | A security-baseline gap. Turn Secure Boot on through your change process |
| UefiNotSupported | 8 | Legacy BIOS or unsupported platform. Track it as an exception |

## 3. Pilot

Cover every hardware model, firmware version and virtualization platform, including
BitLocker-protected devices.

```powershell
.\Update-SecureBootCertificate.ps1 -Mode Deploy -SuspendBitLocker -WhatIf
.\Update-SecureBootCertificate.ps1 -Mode Deploy -SuspendBitLocker -LogPath C:\ProgramData\SecureBootUpdate\runs.csv
```

Let the devices restart during your normal maintenance window. Microsoft's device-testing
procedure restarts once the value reaches 0x4100, then runs the task again. Then:

```powershell
.\Update-SecureBootCertificate.ps1 -Mode Verify
```

Confirm `Updated`, normal boots, and no unexpected BitLocker recovery prompts.

## 4. Broad deployment

Deploy in waves, grouped by hardware model:

* **Install command:** `powershell.exe -NoProfile -ExecutionPolicy Bypass -File Update-SecureBootCertificate.ps1 -Mode Deploy -SuspendBitLocker`
  (0 = submitted, 4 = could not start, 5 = error, 6 = blocked, 9 = refused by a safety check)
* **Detection / compliance:** `-Mode Verify` (0 = compliant, 3 = pending restart,
  2 = not requested, 5/6 = needs investigation, 7/8 = Secure Boot off or unsupported)

Deploy does not prompt for confirmation. Choosing `-Mode Deploy` is the opt-in. The script never
restarts the device.

## 5. Handle failures

| Symptom | Action |
|---|---|
| Event 1802 (Blocked) | Microsoft paused the update for a known firmware issue. Do not deploy. Check for an OEM firmware update |
| Event 1803 (Blocked) | No PK-signed KEK for this model. Ask the hardware vendor |
| Repeated 1795 (Blocked) | Firmware keeps rejecting the write. Update firmware. On Hyper-V, see the notes in background.md |
| Event 1032 (Blocked, BitLocker) | Rerun Deploy with `-SuspendBitLocker`, or suspend BitLocker for two restarts manually |
| `AvailableUpdates` at `0x4100` | Restart the device. The task then updates the boot manager |
| Exit 9 (refused) | Read the reasons: policy value present, task disabled, or BitLocker on |

## 6. Rollback considerations

Treat the change as one-way. This script never removes 2011 certificates and never applies DBX
revocations.
