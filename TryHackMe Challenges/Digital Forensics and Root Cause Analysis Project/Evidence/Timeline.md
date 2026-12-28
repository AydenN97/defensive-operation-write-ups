# Investigative Timeline — The Vantara Leak

This timeline consolidates timestamps and sequencing explicitly described in the report. Entries without an exact time are marked accordingly. Validate all times against the original artifact exports before relying on them operationally.

| Date / time (as reported) | Event | Evidence | Interpretation / caveat |
|---|---|---|---|
| June 5, 2026; creation date shown, exact time not stated in narrative | `VPNSetup_v2.1.exe` appears in `C:\Users\daniel.avery\Downloads` | EV-01 | Potential initial-access lead; exact vector not established. |
| June 5, 2026; approximately 6:01 AM | Prefetch artifacts shown for `CERTUTIL.EXE-CB7805D7.pf` and `SVCHOSTS.EXE-06BC913F.pf`; report says CertUtil ran immediately before SVCHOSTS | EV-05 | Supports execution; CertUtil delivery theory remains unconfirmed. |
| June 5, 2026; approximately 6:01 AM | `MicrosoftEdgeUpdateCore` scheduled task registered by `daniel.avery`, configured to run Temp `svchosts.exe` | EV-06 | Evidence consistent with persistence. |
| After initial compromise; exact times not specified | Command history shows user/domain/privilege/network discovery and mapping of `\\VFG-FS01\Finance` using `VFG\svc.backup` | EV-03, EV-07 | Consistent with reconnaissance and attempted/accessed share activity; command history alone does not prove success. |
| After initial compromise; exact times not specified | `helpdesk$` account identified as created by `daniel.avery` | EV-08 | Suspicious account creation; intent and subsequent use not established. |
| After initial compromise; exact times not specified | Five finance/infrastructure-related files identified as accessed through Recent Items and `$J` correlation | EV-09 | Access supported by report; exfiltration not confirmed. |
| Shortly after initial compromise; exact time not specified | `data_backup.zip` identified in Temp directory | EV-10 | Consistent with potential staging; contents and transfer not established. |

