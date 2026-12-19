# Notes et requetes SOC (Defender XDR / Sentinel)

Fiches de triage et requetes KQL travaillees sur des scenarios Microsoft 365, Windows et Active Directory. Chaque fiche suit trois temps : prise en charge de l'alerte, verification dans les logs en KQL, puis confinement ou passage au N2/N3.

Les noms, IP, domaines et maquettes d'ecrans sont fictifs : ils me servent de memo pour l'ordre des menus dans Defender XDR, Sentinel et Entra ID, pas comme captures de prod.

## Dossiers

- 01-black-falcon-bec-oauth : phishing M365 avec validation MFA, regle de boite, export et consentement OAuth (OfficeActivity, AuditLogs, SigninLogs).
- 02-incident-24819 : macro Word qui lance un PowerShell encode puis sort en TCP 443 (DeviceProcessEvents, DeviceNetworkEvents).
- 03-hunting-smb-5140 : acces aux partages Windows (EventID 5140 dans SecurityEvent), avec extraction regex sur EventData quand ShareName ne remonte pas en colonne directe.
- 04-mission2-svc-print : compte de service svc-print utilise hors PRINT-SRV01, acces SYSVOL/NETLOGON et chasse sur 7 jours (DeviceLogonEvents, SecurityEvent, DeviceProcessEvents).
- 05-mission3-dc01-ntdsutil : changement non planifie du mot de passe Administrator, ntdsutil.exe (4688) et 45 GB sortants sur DC01.
- 06-mission5-service-7045 : persistance par service Windows non signe dans ProgramData (Event ID 7045 / 4697).
- 07-mission6-lotl-powershell : OUTLOOK.EXE -> powershell.exe -ExecutionPolicy Bypass, Script Block Logging (4104), domaine inconnu et acces partage RH (4624, 5140).
