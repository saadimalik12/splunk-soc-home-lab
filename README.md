# SOC Home Lab: Threat Simulation, Splunk Ingestion & MITRE ATT&CK Detection

Hands-on Security Operations Center (SOC) home lab demonstrating threat simulation, XML Windows log forwarding into Splunk (`index="soc_lab"`), `rex`/`xmlkv` field extraction, and detection queries mapped to **MITRE ATT&CK**.

## Lab Architecture
* **Splunk Enterprise Host:** Log indexing (`soc_lab`), SPL detection engineering, and query tuning
* **Windows 10 Endpoint (`192.168.133.131` / `DESKTOP-LA2GE63`):** Monitored host forwarding XML Windows events via Splunk Universal Forwarder
* **Kali Linux VM (`192.168.133.135`):** Attack simulation host for credential guessing, encoded PowerShell execution, and outbound connection testing

## Detection Coverage Matrix

| Scenario | MITRE ATT&CK | Log Source / Event ID | Extracted Fields | SPL File |
| :--- | :--- | :--- | :--- | :--- |
| Brute Force | **T1110** | Windows Security (`4625`) | `TargetUserName`, `IpAddress`, `WorkstationName`, `LogonType` | `detections/t1110_brute_force_4625.spl` |
| PowerShell Abuse | **T1059.001** | Process Creation (`4688` / Sysmon `1`) | `ParentProcessName`, `NewProcessName`, `CommandLine` | `detections/t1059_001_powershell_abuse.spl` |
| Reverse Shell / C2 | **T1059** / **T1571** | Process/Script + Outbound Indicators | Process image, command/script payload, destination IP & port | `detections/t1059_t1571_reverse_shell_outbound.spl` |

## Scenarios & Key Findings

### 1. Brute Force (`MITRE T1110`)
Simulated failed network/SMB authentication attempts (`LogonType=3`) from Kali (`192.168.133.135`) targeting `Administrator` on `DESKTOP-LA2GE63`, observed in `EventID 4625` with time-windowed aggregation to separate automated guessing from isolated typos.

![Brute Force Stats](screenshots/10_splunk_t1110_brute_force_stats.png)

### 2. Encoded / Hidden PowerShell Execution (`MITRE T1059.001`)
Executed `powershell.exe -NoP -NonI -W Hidden -EncodedCommand ...` spawned from `cmd.exe` on `DESKTOP-LA2GE63`, extracted XML `<Data>` fields via `rex`, and filtered for obfuscation/evasion flags.

![PowerShell Extracted](screenshots/06_splunk_t1059_001_powershell_extracted.png)

### 3. Reverse Shell / Outbound Connection (`MITRE T1059` / `T1571`)
Tested outbound connection telemetry and hunting queries targeting `192.168.133.135` / port `4444` and socket/command patterns (`TCPClient`, `System.Net.Sockets`), alongside investigation steps for correlating process and network logs.

![Outbound Events](screenshots/07_splunk_t1059_t1571_outbound_events.png)
