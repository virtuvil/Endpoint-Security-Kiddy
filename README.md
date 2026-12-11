# Endpoint Security Assessment (`EndpointSecurityAssessment_V1.10.ps1`)

A PowerShell endpoint posture and triage script designed to audit Windows security configurations and flag suspicious artifacts (including indicators associated with LockBit-style ransomware activity).

## Checks Performed

| Category | What It Inspects |
| :--- | :--- |
| **Accounts & Auth** | Local user accounts, password last-set timestamps, Administrator AutoLogon registry check, local password policy |
| **Network & Boundary** | Windows Firewall state, Remote Desktop Protocol (RDP) status, USB storage policy |
| **Persistence & Tasks** | All scheduled tasks and ready-to-run scheduled tasks |
| **Artifact Triage** | User `Temp` path checks and `C:\` drive search for suspicious/LockBit-related filenames |
| **EDR Presence** | Checks whether Palo Alto Cortex service is present on the host |

All findings are written to `EndpointSecurityAssessment_output.txt` in the working directory.

## Requirements

- Windows 10 / 11 or Windows Server
- PowerShell run **as Administrator**

## Usage

```powershell
# Allow execution in the current PowerShell session only
Set-ExecutionPolicy -Scope Process Bypass -Force

# Run the assessment
.\EndpointSecurityAssessment_V1.10.ps1
```

Review the generated `EndpointSecurityAssessment_output.txt` alongside your incident response or hardening team.

## Disclaimer

Run only on systems you own or have explicit authorization to assess.

## License

[MIT](LICENSE)
