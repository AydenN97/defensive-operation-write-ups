# Digital Forensics Evidence

## Overview

This directory contains the forensic evidence and supporting artifacts identified during the investigation of the compromised Windows workstation in The Vantara Leak scenario.

The evidence was examined and correlated to reconstruct system activity, identify suspicious behavior, investigate potential persistence mechanisms, and determine the root cause and scope of the compromise.

Each evidence record documents the relevant artifact, investigative observations, significance, and supporting report references.

### Evidence Categories

| Evidence ID | Category | Description |
| ---- | ---- | ---- |
| EV-01 | File System Analysis | Identification of VPNSetup_v2.1.exe in the user's Downloads directory |
| EV-02 | Registry Analysis | Amcache artifact containing a SHA-1 hash associated with the suspicious executable |
| EV-03 | Command History | Analysis of PowerShell/Command Prompt history and system reconnaissance activity |
| EV-04 | File System Analysis | Identification of svchosts.exe within the user's Temp directory |
| EV-05 | Execution Artifacts | Prefetch analysis supporting execution of suspicious executables |
| EV-06 | Persistence Analysis | Examination of a suspicious Windows scheduled task |
| EV-07 | Host and Domain Reconnaissance | Analysis of commands used to enumerate the environment and access network resources |
| EV-08 | Account Analysis | Investigation of the helpdesk$ account creation. |
| EV-09 |File Access Analysis | Correlation of Recent Items artifacts and $J records to identify accessed files |
EV-10 | Potential Data Staging | Identification of data_backup.zip within the Temp directory. |
