# Black Falcon - phishing M365 et persistance OAuth

Verdict : True positive. Statut laisse a In progress pendant l'escalade N2/N3.

Cinq employes recoivent un faux mail Microsoft (support@microsoft-security365.com). Pierre Dubois (pierre.dubois@techsolutions.local) clique, saisit ses identifiants et valide la notification MFA. Une connexion depuis le Nigeria suit, avec creation de regle Inbox, demande d'export de boite, consentement OAuth et telechargement OneDrive en un peu plus de cinq minutes.

## Prise en charge et identite

- Correler l'alerte de phishing et l'alerte High Risk User dans Defender XDR.
- Verifier Authentication methods dans Entra ID pour reperer une methode MFA ajoutee.
- Lister les applications tierces recentes dans Enterprise applications et les consentements delegues du compte.

## Verification KQL

~~~kql
OfficeActivity
| where UserId =~ "pierre.dubois@techsolutions.local"
| where Operation has_any ("New-InboxRule", "Set-InboxRule", "MailItemsAccessed")
| project TimeGenerated, UserId, Operation, ClientIP, Parameters
| order by TimeGenerated asc
~~~

~~~kql
AuditLogs
| where TimeGenerated > ago(24h)
| where OperationName has_any (
    "Consent to application",
    "Add OAuth2PermissionGrant",
    "Add app role assignment to service principal"
)
| extend InitiatorUPN = tostring(InitiatedBy.user.userPrincipalName)
| extend InitiatorIP = tostring(InitiatedBy.user.ipAddress)
| mv-expand Target = TargetResources
| extend AppDisplayName = tostring(Target.displayName)
| mv-expand Prop = Target.modifiedProperties
| extend PropName = tostring(Prop.displayName)
| extend PropNewValue = tostring(Prop.newValue)
| where PropName in ("ConsentAction.Permissions", "Scope", "DelegatedPermissionGrant.Scope")
| project TimeGenerated, OperationName, InitiatorUPN, InitiatorIP, AppDisplayName, PropName, PropNewValue
| order by TimeGenerated asc
~~~

## Confinement et suite N2/N3

- Reinitialiser le mot de passe et supprimer toute methode MFA ajoutee.
- Supprimer les regles Inbox suspectes sur le compte compromis et verifier les quatre autres destinataires.
- Supprimer la delegation OAuth (OAuth2PermissionGrant) et desactiver l'objet Enterprise Application avant de re-revoquer les sessions actives (Revoke sign-in sessions).
- Ne pas reinitialiser les 15 comptes en echec de connexion sans succes confirme (ResultType == 0 dans SigninLogs).
