# Mission 6 - Living Off The Land (OUTLOOK.EXE -> powershell.exe)

Verdict : compromission fortement suspectee. Poste PC-HR-019 isole selon procedure, courriel et piece jointe conserves pour DFIR.

Sur PC-HR-019 (compte marie.kone), une alerte remonte powershell.exe -ExecutionPolicy Bypass lance avec OUTLOOK.EXE comme processus parent (Event ID 4688), apres reception d'une archive ZIP de CV. Suivent une resolution DNS vers storage-sync-service.net, une connexion HTTPS (port 443) vers 185.xxx.xxx.xxx et un acces au partage \\FILE01\RH (4624 Logon Type 3 et 5140).

## Points d'attention

- 4688 confirme la creation du processus ; 4104 (journal PowerShell Operational, souvent dans WindowsEvent cote Sentinel) donne le contenu des blocs de script si Script Block Logging est active.
- 5140 indique un acces au partage \\FILE01\RH, pas le telechargement d'un fichier (et reste coherent avec un poste RH tant qu'il n'est pas correle au reste).
- Ne pas melanger les tables Sentinel (SecurityEvent, WindowsEvent) et celles de Defender XDR Advanced Hunting (DeviceProcessEvents, DeviceNetworkEvents, DeviceFileEvents).

## Verification KQL

~~~kql
DeviceProcessEvents
| where Timestamp > ago(7d)
| where FileName =~ "powershell.exe"
| where InitiatingProcessFileName =~ "OUTLOOK.EXE"
| summarize Events = count(), FirstSeen = min(Timestamp), LastSeen = max(Timestamp), Accounts = make_set(AccountName)
    by DeviceName
| order by Events desc
~~~

~~~kql
WindowsEvent
| where TimeGenerated > ago(24h)
| where EventID == 4104
| where Computer has "PC-HR-019"
| project TimeGenerated, Computer, Provider, EventData
| order by TimeGenerated asc
~~~

~~~kql
DeviceNetworkEvents
| where Timestamp > ago(30d)
| where RemoteUrl has "storage-sync-service.net"
| summarize Connections = count(), FirstSeen = min(Timestamp), LastSeen = max(Timestamp), Accounts = make_set(InitiatingProcessAccountName), Processes = make_set(InitiatingProcessFileName)
    by DeviceName, RemoteIP
| order by FirstSeen asc
~~~

## Suite SOC 2, SOC 3 et DFIR

- Verifier le courriel initial dans Email & collaboration -> Explorer (expediteur, autres destinataires, piece jointe ZIP) et mettre en quarantaine si diffuse ailleurs.
- Isoler PC-HR-019 (Assets -> Devices -> PC-HR-019 -> Device page -> Isolate device) et fournir un poste de remplacement.
- Chasser sur 30 jours par SHA256 du fichier extrait (plutot que par nom seul) et conserver les journaux 4688, 4104, 4624, 5140, DNS et firewall.
