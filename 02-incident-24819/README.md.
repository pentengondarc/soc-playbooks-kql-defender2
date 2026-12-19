02-incident-24819-macro-powershell

# Incident 24819 - macro Word et PowerShell

Verdict : `True positive`. Statut laisse a `In progress` pendant l'escalade N2 (le poste n'est pas encore isole).

Contexte du scenario : sur `PC-COMPTA-04` (compte `j.dupont@entreprise.fr`), `outlook.exe` (PID `8420`) ouvre `winword.exe` (PID `11048`, fichier `invoice_draft.docm`), qui lance `powershell.exe` (PID `14220`, `-WindowStyle Hidden -ExecutionPolicy Bypass -enc SQB...`), suivi d'une connexion `TCP 443` vers `185.220.101.42`.

## 1. Prise en charge (Defender XDR)

- `Incidents & alerts` -> `Incidents`, filtre `Severity: High, Critical` sur `Last 24 hours`.
- Ouvrir le panneau `Manage incident`, cliquer sur `Assign to me`, passer `Status` a `In progress`.
- Laisser `Classification` sur `Unclassified` tant que le triage n'est pas fini, puis `Save` et `Open incident page`.

## 2. Verification dans Attack story et KQL

Dans `Attack story` puis `Evidence and Response`, `powershell_script.ps1` (SHA256 `4f8b9e...`) ressort en `Malicious` ; `winword.exe` et `conhost.exe` restent des binaires Windows legitimes detournes comme parents/hotes.

~~~kql
DeviceProcessEvents
| where DeviceName =~ "PC-COMPTA-04"
| where InitiatingProcessFileName =~ "winword.exe"
    or FileName =~ "powershell.exe"
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, InitiatingProcessId, FileName, ProcessId, ProcessCommandLine
| order by Timestamp asc
~~~

~~~kql
DeviceNetworkEvents
| where DeviceName =~ "PC-COMPTA-04"
| where RemoteIP == "185.220.101.42" and RemotePort == 443
| project Timestamp, DeviceName, InitiatingProcessFileName, InitiatingProcessId, RemoteIP, RemotePort, ActionType
| order by Timestamp asc
~~~

## 3. Escalade N2

Dans `Manage incident` : garder `Status` sur `In progress`, passer `Classification` a `True positive`, changer `Assigned to` vers `Tier 2 / SOC 2 (Escalation Queue)`, coller la note puis `Save`.

~~~text
Incident #24819 - True positive - In progress
Poste : PC-COMPTA-04 (non isole) / Utilisateur : j.dupont@entreprise.fr
Chaine : outlook.exe (8420) -> winword.exe (11048, invoice_draft.docm) -> powershell.exe (14220, -enc SQB...) -> TCP 443 vers 185.220.101.42
Fichier signale : powershell_script.ps1 (SHA256 4f8b9e...)
A faire cote N2 : decoder le Base64, isoler PC-COMPTA-04 si actif, bloquer 185.220.101.42 et chercher invoice_draft.docm sur le reste de la messagerie.
~~~
