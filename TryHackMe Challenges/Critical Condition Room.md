TryHackMe Room Link: https://tryhackme.com/room/criticalcondition

**Purpose**: Document completed Sigma Rules needed to complete the critical condition room in TryHackMe.


## Completed Sigma Rule for PR #1

```yaml
title: VPN Appliance Worker Process Spawns Suspicious Child Process
id: 4eb5804a-4827-4309-9e31-21ce8f52e873
status: experimental
description: Detects the NetGate Secure Access VPN appliance worker process launching a command interpreter or living off the land binary, consistent with post exploitation following an authentication bypass and remote code execution chain.
author: jordan-blake
logsource:
    product: windows
    category: process_creation

detection:
    selection_parent:
        ParentImage|endswith:
            - '\NetGateWorker.exe'
            - '\NetGateAgent.exe'

    selection_cmd:
        Image|endswith: '\cmd.exe'
        CommandLine|contains|all:
            - 'whoami'
            - '/all'

    selection_recon:
        Image|endswith: '\cmd.exe'
        CommandLine|contains:
            - 'ipconfig'
            - 'net view'
            - 'nltest'
            - 'certutil'

    selection_powershell:
        Image|endswith: '\powershell.exe'
        CommandLine|contains:
            - ' -enc '
            - ' -encodedcommand '

    selection_suspicious_tools:
        Image|endswith:
            - '\certutil.exe'
            - '\msiexec.exe'

    condition: selection_parent and (selection_cmd or selection_recon or selection_suspicious_tools or selection_powershell)

falsepositives:
    - Legitimate VPN appliance maintenance
    - Authorized administrative activity
    - Approved software installation

level: high
```

## Sigma Rule for PR #2
title: Directory Replication Rights Abused for DCSync Credential Theft
id: 14b2e79e-8b34-4e36-a097-900fef85f839
status: experimental
description: Detects a non-domain controller principal invoking the Directory Replication Service Remote Protocol with both replication extended rights, consistent with a DCSync credential theft attack.
author: jordan-blake

logsource:
    product: windows
    service: security

detection:
    selection:
        EventID: 4662
        AccessMask: '0x100'
        ObjectType: 'domainDNS'

    selection_replication_changes:
        Properties|contains: '1131f6aa-9c07-11d1-f79f-00c04fc2dcd2'

    selection_replication_changes_all:
        Properties|contains: '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2'

    filter_dc01:
        SubjectUserName: 'DC-CHHN01$'
        SubjectDomainName: 'CHHN'

    filter_dc02:
        SubjectUserName: 'DC-CHHN02$'
        SubjectDomainName: 'CHHN'

    filter_dirsync:
        SubjectUserName: 'svc_dirsync'
        SubjectDomainName: 'CHHN'

    condition: >
        selection and
        selection_replication_changes and
        selection_replication_changes_all and
        not 1 of filter_*
