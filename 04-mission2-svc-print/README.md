# Mission 2 - compte de service svc-print sur postes utilisateurs

Verdict : compromission fortement suspectee. Statut laisse a In progress pendant l'escalade N2/N3 et DFIR.

Le compte de service svc-print est attendu uniquement sur PRINT-SRV01. Il apparait sur PC-HR-017 (Event ID 4624 a 14:01:42), suivi d'acces \\DC01\SYSVOL et \\DC01\NETLOGON puis d'une execution powershell.exe / cmd.exe. La chasse sur 7 jours fait ressortir deux autres postes (PC-IT-022 et PC-FIN-004) ainsi qu'un mot de passe vieux de 4 ans partage entre plusieurs comptes de service.

## Triage et correlation

- SOC 1 : ouvrir Incidents & alerts -> Incidents -> View alert details -> Affected assets (PC-HR-017) et verifier DeviceLogonEvents.
- SOC 2 : ouvrir Assets -> Devices -> PC-HR-017 -> Device timeline et Process tree, puis correler 4624, 5140/5145 et DeviceProcessEvents.
- SOC 3 : elargir la recherche sur 7 jours dans Advanced hunting pour lister tous les postes utilisant svc-print.

~~~kql
DeviceLogonEvents
| where Timestamp > ago(7d)
| where AccountName =~ "svc-print"
| summarize TotalEvents = count(), FirstSeen = min(Timestamp), LastSeen = max(Timestamp)
    by DeviceName, AccountName
| order by TotalEvents desc
~~~

~~~kql
SecurityEvent
| where TimeGenerated > ago(24h)
| where EventID in (5140, 5145)
| where SubjectUserName =~ "svc-print"
| where ShareName has_any ("SYSVOL", "NETLOGON")
| project TimeGenerated, Computer, SubjectUserName, ShareName, RelativeTargetName, IpAddress
| order by TimeGenerated asc
~~~

~~~kql
DeviceProcessEvents
| where Timestamp > ago(7d)
| where DeviceName in~ ("PC-HR-017", "PC-IT-022", "PC-FIN-004")
| where FileName in~ ("powershell.exe", "cmd.exe")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
| order by Timestamp asc
~~~

## Confinement et suite

- Isoler les postes confirmes (Assets -> Devices -> Device page -> Isolate device) selon la procedure interne.
- Ne pas desactiver svc-print sans coordination avec l'equipe systeme (risque d'arret du service d'impression) ; preparer la rotation du mot de passe et des comptes partageant le meme secret.
- Verifier DC01 (authentifications, SYSVOL, NETLOGON, modifications AD) et conserver les journaux pour l'equipe DFIR.
