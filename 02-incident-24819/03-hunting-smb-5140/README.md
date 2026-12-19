# Acces partages Windows (EventID 5140)

Objectif : reperer une enumeration de partages reseau (IPC\$, RH, FINANCE) ou un pivot lateral depuis une IP interne.

Selon la collecte (AMA ou ancien agent), ShareName n'est pas toujours rempli en colonne directe dans SecurityEvent. La requete lit d'abord la colonne native si elle existe, puis extrait la valeur dans le XML EventData.

~~~kql
SecurityEvent
| where TimeGenerated > ago(24h)
| where EventID == 5140
| extend ParsedShare = extract(@"<Data Name=['""]ShareName['""]>([^<]+)</Data>", 1, EventData)
| extend ParsedSubjectUser = extract(@"<Data Name=['""]SubjectUserName['""]>([^<]+)</Data>", 1, EventData)
| extend ParsedSubjectDomain = extract(@"<Data Name=['""]SubjectDomainName['""]>([^<]+)</Data>", 1, EventData)
| extend ParsedIp = extract(@"<Data Name=['""]IpAddress['""]>([^<]+)</Data>", 1, EventData)
| extend ShareFinal = coalesce(column_ifexists("ShareName", ""), ParsedShare)
| extend UserFinal = coalesce(
    iff(isnotempty(ParsedSubjectUser), strcat(ParsedSubjectDomain, "\\", ParsedSubjectUser), ""),
    Account
)
| extend IpFinal = coalesce(IpAddress, ParsedIp)
| summarize
    AccessCount = count(),
    Users = make_set(UserFinal, 20),
    Shares = make_set(ShareFinal, 20),
    Devices = make_set(Computer, 20)
    by IpFinal
| order by AccessCount desc
~~~

## Tri des resultats

- Isoler les IP qui touchent plusieurs partages sensibles (RH, FINANCE, IPC\$) sur une fenetre courte.
- Ecarter les faux positifs habituels (scans internes, sauvegardes, scripts d'admin) avant d'escalader.
- Si l'IP correspond a un poste utilisateur standard, pivoter sur DeviceProcessEvents et SigninLogs autour de l'heure observee.
