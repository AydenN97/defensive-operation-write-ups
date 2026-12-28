# Report-Derived Indicators and Observable Artifacts

These are indicators and observables documented in the report and observed during the investigation, not all confirmed malicious IOCs. 

## File names and paths

| Observable | Context | Assessment |
|---|---|---|
| `VPNSetup_v2.1.exe` | `C:\Users\daniel.avery\Downloads\VPNSetup_v2.1.exe` | Potential initial-access lead; file unavailable for direct analysis in the report. |
| `svchosts.exe` | `C:\Users\daniel.avery\AppData\Local\Temp\svchosts.exe` | Suspicious lookalike filename and location; Prefetch and task evidence support execution/use. |
| `data_backup.zip` | Temp directory | Potential staging archive; contents and exfiltration unknown. |

## Hash

| Algorithm | Value | Associated file | Source |
|---|---|---|---|
| SHA-1 | `d3c83599d21508c14ffe67d87abf5a83ddc4d157` | `VPNSetup_v2.1.exe` | AmcacheParser result described on report page 4 |

## Accounts and resources

- User account: `daniel.avery`
- Account created during activity: `helpdesk$`
- Domain account used in share-mapping command: `VFG\\svc.backup`
- Network share: `\\\\VFG-FS01\\Finance`

## Scheduled task

- Name: `MicrosoftEdgeUpdateCore`
- Action: `C:\\Users\\daniel.avery\\AppData\\Local\\Temp\\svchosts.exe`
- Reported registration: June 5, 2026, approximately 6:01 AM

## Prefetch artifacts

- `SVCHOSTS.EXE-06BC913F.pf`
- `CERTUTIL.EXE-CB7805D7.pf`

## Sensitive file names reported as accessed

- `Finance Reports`
- `Q1_Revenue`
- `week1_Notes`
- `Infrastructure Overview`
- `Q1_2026_Revenue_Summary`

## Not available in the report- Outside the scope of the investigation
No external IP address, domain name, confirmed exfiltration destination, or verified network-transfer volume is identified in the report. Do not invent or label these as known IOCs.
