# Mission 3 - activite suspecte sur DC01 (ntdsutil et trafic sortant)

Verdict : en cours d'investigation (critique). Statut laisse a In progress pendant la coordination SOC N3 / Incident Response.

Trois signaux ressortent au milieu de 86 alertes sur DC01 : changement non planifie du mot de passe Administrator, lancement de ntdsutil.exe (Event ID 4688) et trafic sortant de 45 GB vers un stockage cloud inconnu.

## Triage initial

- Ne pas traiter les 86 alertes une par une : regrouper par hote critique (DC01) et fenetre temporelle.
- Dans Defender XDR : Incidents & alerts -> Incidents -> Open incident, verifier severite, statut, Affected assets et Evidence and Response.
- Ne pas isoler brutalement DC01 sans accord Incident Response et equipe systeme (risque de coupure d'authentification sur tout le domaine).

## Verification KQL

~~~kql
SecurityEvent
| where TimeGenerated > ago(24h)
| where Computer =~ "DC01"
| where EventID == 4688
| where NewProcessName has "ntdsutil.exe" or CommandLine has "ntdsutil"
| project TimeGenerated, Computer, SubjectUserName, SubjectLogonId, ParentProcessName, NewProcessName, CommandLine
| order by TimeGenerated asc
~~~

~~~kql
SecurityEvent
| where TimeGenerated > ago(24h)
| where Computer =~ "DC01"
| where EventID in (4624, 4723, 4724, 4738)
| project TimeGenerated, EventID, Computer, SubjectUserName, SubjectLogonId, TargetUserName, TargetLogonId, LogonType, IpAddress
| order by TimeGenerated asc
~~~

## Points a confirmer avant conclusion

- Verifier la ligne de commande complete de ntdsutil.exe et le SubjectLogonId associe pour savoir si une copie de la base AD a ete lancee.
- Confirmer avec l'equipe systeme qu'aucune maintenance ni sauvegarde n'etait prevue sur DC01.
- Identifier la destination exacte, le protocole et le processus a l'origine des 45 GB sortants, et limiter ce flux sortant selon la procedure de crise.
