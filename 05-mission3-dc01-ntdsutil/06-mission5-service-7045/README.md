# Mission 5 - persistance par service Windows (Event ID 7045)

Verdict : forte suspicion de compromission. Poste PC-FIN-044 isole selon procedure, preuves conservees pour DFIR.

Un service nomme Windows Security Update est installe sur PC-FIN-044 (C:\ProgramData\WinUpdate\update.exe, non signe, prevalence rare) apres ouverture d'un ZIP recu par mail (facture.pdf.exe -> PowerShell -> service -> connexion sortante sur le port 443 vers 91.xxx.xxx.xxx).

## Points d'attention

- Event ID 7045 vient du journal Windows System (Service Control Manager) et peut remonter dans WindowsEvent selon la collecte ; 4697 est son equivalent cote journal Security si l'audit est active.
- Le champ User SYSTEM / LocalSystem designe le compte d'execution du service, pas forcement l'auteur de l'installation.
- Ne pas supprimer le fichier ni le service au niveau SOC 1 pour preserver les preuves.

## Verification KQL

~~~kql
DeviceProcessEvents
| where Timestamp > ago(24h)
| where DeviceName has "PC-FIN-044"
| where FileName in~ ("update.exe", "powershell.exe", "cmd.exe", "facture.pdf.exe")
| project Timestamp, DeviceName, AccountName, FileName, FolderPath, ProcessCommandLine, InitiatingProcessFileName, SHA256
| order by Timestamp asc
~~~

~~~kql
DeviceFileEvents
| where Timestamp > ago(24h)
| where DeviceName has "PC-FIN-044"
| where FolderPath contains @"\ProgramData\WinUpdate" or FileName =~ "update.exe"
| project Timestamp, DeviceName, ActionType, FileName, FolderPath, SHA256, InitiatingProcessFileName, InitiatingProcessAccountName
| order by Timestamp asc
~~~

~~~kql
DeviceProcessEvents
| where Timestamp > ago(30d)
| where SHA256 == "REMPLACER_PAR_LE_SHA256"
| summarize Executions = count(), FirstSeen = min(Timestamp), LastSeen = max(Timestamp), Accounts = make_set(AccountName)
    by DeviceName, FileName
| order by Executions desc
~~~

## Suite SOC 3 et DFIR

- Isoler PC-FIN-044 (Assets -> Devices -> PC-FIN-044 -> Device page -> Isolate device) et fournir un poste de remplacement.
- Chasser sur 30 jours par SHA256 et par IP externe complete dans DeviceNetworkEvents (un nom de fichier seul ne suffit pas comme IOC).
- Conserver les journaux System (7045), Security (4697, 4688, 4104), DNS, firewall, mail ainsi que le ZIP et update.exe.
