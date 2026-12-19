// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

export const tenantTranslations = {
  en: {
    tenantLocked: "Tenant authority locked",
    tenantMembershipReview: "Membership needs review",
    tenantApprovedHardwareSet: "An independently verified pair is active.",
    tenantUnapprovedHardwareSet: "No qualifying pair is active.",
    tenantPrepareSet: "Prepare hardware pair for approval",
    tenantPrepareSetHelp:
      "Select the exact two physical keys. The approval request expires after 15 minutes.",
    tenantHardwareApproved: "Approved",
    tenantHardwareCandidate: "Candidate",
    tenantFirstHardware: "First hardware key",
    tenantSecondHardware: "Second hardware key",
    tenantIndependenceConfirm:
      "I checked that these credentials are on two physically independent security keys.",
    tenantInitialHardwareHelp:
      "Show this request and exact key pair to the installation administrator during independent verification.",
    tenantHardwareRecoveryHelp:
      "Have the installation administrator verify your identity and the new physical key pair before approving recovery.",
    tenantReplacementHelp:
      "Use the retained key first. Then use the outgoing key to approve the exact replacement pair.",
    tenantVerifyRetainedKey: "Verify the retained key",
    tenantVerifyRetiringKey: "Verify the outgoing key and replace",
    tenantApproveHardware: "Approve a tenant hardware pair",
    tenantApproveHardwareHelp:
      "Meet the person and independently verify their identity and both physical keys. Compare the exact request reference and fingerprint they show you.",
    tenantApproveHardwareConfirm:
      "I independently verified this person and the physical independence of the exact key pair.",
    tenantApproveRecovery: "Approve tenant authority recovery",
    tenantApproveRecoveryHelp:
      "Verify the person, the exact tenant and the proposed administrator role against trusted records. Check for changes or revocations since the backup.",
    tenantApproveRecoveryConfirm:
      "I independently verified this identity and their current authority to administer this exact tenant.",
    tenantApprovalRequest: "Approval request reference",
    tenantApprovalFingerprint: "Approval fingerprint",
    tenantRequestReference: "Request {{id}}",
    tenantRecoveryReference: "Tenant {{id}}",
    tenantRecoveryRole: "Proposed tenant-wide administrator role {{role}}",
    tenantFieldLocked:
      "Field access is locked. The recovery operator must reconcile evidence, revocations and retention before admitting this company. A role request cannot unlock it.",
    tenantBeforeField:
      "For the first duty, request customer and site authority first. It includes personnel administration. After approval, return here to choose field permissions.",
    tenantFirstDuty: "Prepare the first duty",
    tenantFirstDutySteps:
      "Verify your hardware key to manage memberships, roles and assignments. Link invited workers to their employment records. Set up a customer, site and responsibilities. In the logbook, create a book, review categories and set retention. Set a stock policy before registering storage and items. Configure checks under Take over duty. Request missing field permissions in My tenants. Have the WORK device approved separately before signing in.",
    tenantFieldAssignment:
      "Choose the site and, for employees, the linked employment period. If it is missing, check the personnel record before assigning access. Independent access is only for a separate, verified basis.",
    tenantFieldWide:
      "This role cannot be limited to a site. For site staff, define a separate role with site permissions only.",
    tenantCreateSite:
      "No active site is available here. Check Customers and Sites before continuing.",
    tenantAskSite:
      "No active site is available here. Ask your company administrator to check your site and employment assignment.",
    tenantFieldRequest: "Request field permissions",
    tenantFieldScope:
      "For the standing company administrator only. This separate, company-wide role has no end date. It includes managing memberships, roles and assignments and reading sites. Select only the additional permissions needed for the logbook, inventory and handover. Use site and employment limits for staff in WORK.",
    tenantFieldReview:
      "For a field request only: independently select the exact additional permissions. Leave empty for recovery or other requests.",
    tenantFieldNext:
      "Within 15 minutes, show this list, reference and fingerprint to a different installation administrator. Stay signed in. A new request replaces this one. After approval, open WORK and check your permissions before assigning site roles.",
    tenantFieldEmpty: "Select at least one additional permission.",
    tenantRequestRecovery: "Request tenant authority recovery",
    tenantRequestRecoveryHelp:
      "Compare this request with the installation administrator during independent verification.",
    tenantAuthorityDenied:
      "The exact approval, current hardware proof or recovery authority could not be verified. Prepare a new request if it expired.",
    tenantEstablish: "Establish a tenant",
    tenantEstablishHelp:
      "Enter the legal entity’s details and the first administrator’s personal identity reference. They must have two eligible hardware security keys enrolled.",
    tenantFirstAdmin: "First administrator’s identity reference",
    tenantInitialRole: "Initial administrator role name",
    tenantInitialRoleDefault: "Tenant administrator",
    tenantCreated:
      "Tenant established. The first administrator can select it from their personal account.",
    tenantPersonal: "My tenants",
    tenantPersonalHelp:
      "Select a tenant to use it in the work area. Each membership is managed separately.",
    tenantNothing: "You have no tenant memberships.",
    tenantSelected: "Selected",
    tenantSelect: "Select tenant",
    tenantOpenWork: "Open work area",
    tenantSwitch: "Switch tenant",
    tenantWork: "Tenant work area",
    tenantProfile: "Legal entity profile",
    tenantMemberships: "Memberships",
    tenantRoles: "Roles",
    tenantAssignments: "Access assignments",
    tenantEffective: "Your effective permissions",
    tenantNextChange: "Next scheduled change {{time}}",
    tenantNoPermissions:
      "You have no active business assignments. An assignment may be pending, expired or revoked.",
    tenantProfileRead: "View legal entity profile",
    tenantProfileWrite: "Edit legal entity profile",
    tenantMembershipManage: "Manage memberships",
    tenantRoleManage: "Manage roles",
    tenantAssignmentManage: "Manage access assignments",
    tenantLegalName: "Legal name",
    tenantLegalForm: "Legal form",
    tenantTradingName: "Trading name (optional)",
    tenantStreet: "Street and building number",
    tenantPostalCode: "Postal code",
    tenantCity: "City",
    tenantCountry: "Country code (two letters)",
    tenantSave: "Save changes",
    tenantSaved: "Changes saved.",
    tenantActive: "Active",
    tenantSuspended: "Suspended",
    tenantRevoked: "Revoked",
    tenantExpired: "Expired",
    tenantFuture: "Scheduled",
    tenantInactive: "Inactive",
    tenantAddMember: "Add a membership",
    tenantMemberHelp:
      "Ask the person for the identity reference shown in their SecPal personal account.",
    tenantAccountRef: "Personal identity reference",
    tenantSuspend: "Suspend membership",
    tenantReactivate: "Reactivate membership",
    tenantRevoke: "Revoke membership",
    tenantConfirmMembership:
      "Suspending or revoking a membership ends its access assignments. Reactivation requires new assignments.",
    tenantEmptyMembers: "No memberships to display.",
    tenantRoleName: "Role name",
    tenantRolePermissions: "Role permissions",
    tenantDefineRole: "Define a role",
    tenantRoleHelp:
      "To change a set of permissions, create a new role and replace the associated assignments.",
    tenantRenameRole: "Rename role",
    tenantEmptyRoles: "No roles to display.",
    tenantAssignmentMember: "Membership",
    tenantAssignmentRole: "Role",
    tenantAssign: "Assign access",
    tenantScope: "Scope",
    tenantWide: "Entire tenant",
    tenantStart: "Starts (optional, UTC)",
    tenantEnd: "Expires (optional, UTC)",
    tenantIntervalHelp:
      "Leave the start blank to start now. Leave the end blank for an assignment without a scheduled expiry.",
    tenantRevokeAssignment: "Revoke assignment",
    tenantConfirmAssignment: "Revocation ends this assignment immediately.",
    tenantEmptyAssignments: "No access assignments to display.",
    tenantStartLabel: "Starts {{time}}",
    tenantEndLabel: "Expires {{time}}",
    tenantNoExpiry: "No scheduled expiry",
    tenantHardware: "Hardware security keys",
    tenantHardwareHelp:
      "Register two eligible hardware security keys on your personal account to perform privileged tenant operations when your role permits them.",
    tenantHardwareCredential: "Hardware security key {{number}}",
    tenantHardwareCount: "Eligible hardware keys registered: {{number}}",
    tenantHardwareEnroll: "Register a hardware security key",
    tenantHardwareProve: "Verify with a hardware security key",
    tenantHardwareFresh:
      "Hardware verification is active for this session for up to five minutes.",
    tenantHardwareRequired:
      "Only privileged actions require additional verification with a hardware security key.",
    tenantHardwareUnverified:
      "Two eligible keys and a current hardware verification are required.",
    tenantDeniedEndpoint: "This work area requires a qualified Work Endpoint.",
    tenantDeniedMembership:
      "Select an active membership in your personal account. This selection may have changed, or your membership may have ended.",
    tenantDeniedPermission:
      "Your current access assignments do not permit this operation. An assignment may have expired or been revoked.",
    tenantDeniedDelegation:
      "Your active assignment does not cover these permissions and their full validity period.",
    tenantDeniedTarget:
      "The requested role or membership is unavailable for this action.",
    tenantDeniedEstablishment:
      "Check the first administrator’s identity reference, active account and eligible keys, then repeat your security key verification.",
    tenantInvalid: "Check the required fields and validity dates.",
    tenantConfirm: "Confirm",
    tenantCancel: "Cancel",
    tenantChoose: "Choose an option",
  },
  de: {
    tenantLocked: "Mandantenberechtigungen gesperrt",
    tenantMembershipReview: "Mitgliedschaft muss geprüft werden",
    tenantApprovedHardwareSet:
      "Ein unabhängig bestätigtes Schlüsselpaar ist aktiv.",
    tenantUnapprovedHardwareSet: "Kein geeignetes Schlüsselpaar ist aktiv.",
    tenantPrepareSet: "Schlüsselpaar zur Freigabe vorbereiten",
    tenantPrepareSetHelp:
      "Wählen Sie genau die zwei physischen Schlüssel aus. Die Freigabeanfrage läuft nach 15 Minuten ab.",
    tenantHardwareApproved: "Freigegeben",
    tenantHardwareCandidate: "Zur Freigabe",
    tenantFirstHardware: "Erster Hardware-Schlüssel",
    tenantSecondHardware: "Zweiter Hardware-Schlüssel",
    tenantIndependenceConfirm:
      "Ich habe geprüft, dass die Anmeldedaten von zwei physisch unabhängigen Sicherheitsschlüsseln stammen.",
    tenantInitialHardwareHelp:
      "Zeigen Sie der Installationsadministration die Anfrage und das genaue Schlüsselpaar bei der unabhängigen Prüfung.",
    tenantHardwareRecoveryHelp:
      "Lassen Sie Ihre Identität und das neue physische Schlüsselpaar vor der Wiederherstellung unabhängig prüfen.",
    tenantReplacementHelp:
      "Verwenden Sie zuerst den verbleibenden Schlüssel und dann den ausgehenden Schlüssel, um genau dieses Ersatzpaar freizugeben.",
    tenantVerifyRetainedKey: "Verbleibenden Schlüssel bestätigen",
    tenantVerifyRetiringKey: "Ausgehenden Schlüssel bestätigen und ersetzen",
    tenantApproveHardware: "Mandanten-Schlüsselpaar freigeben",
    tenantApproveHardwareHelp:
      "Treffen Sie die Person und prüfen Sie ihre Identität und beide physischen Schlüssel unabhängig. Vergleichen Sie die angezeigte Referenz und den Fingerabdruck.",
    tenantApproveHardwareConfirm:
      "Ich habe diese Person und die physische Unabhängigkeit dieses Schlüsselpaars unabhängig geprüft.",
    tenantApproveRecovery:
      "Wiederherstellung der Mandantenberechtigungen freigeben",
    tenantApproveRecoveryHelp:
      "Prüfen Sie die Person, den genauen Mandanten und die vorgeschlagene Administrationsrolle anhand vertrauenswürdiger Unterlagen. Prüfen Sie Änderungen und Entzüge seit der Sicherung.",
    tenantApproveRecoveryConfirm:
      "Ich habe diese Identität und ihre aktuelle Berechtigung zur Administration dieses Mandanten unabhängig geprüft.",
    tenantApprovalRequest: "Freigabereferenz",
    tenantApprovalFingerprint: "Freigabe-Fingerabdruck",
    tenantRequestReference: "Anfrage {{id}}",
    tenantRecoveryReference: "Mandant {{id}}",
    tenantRecoveryRole:
      "Vorgeschlagene Rolle für den gesamten Mandanten {{role}}",
    tenantFieldLocked:
      "Der operative Zugang ist gesperrt. Die Wiederherstellungsverantwortlichen müssen Nachweise, Entzüge und Aufbewahrung vor der Freigabe abgleichen. Ein Rollenantrag hebt diese Sperre nicht auf.",
    tenantBeforeField:
      "Für den ersten Dienst zunächst die Berechtigung für Kunden und Objekte anfordern. Sie umfasst die Personalverwaltung. Nach Freigabe hier die operativen Rechte auswählen.",
    tenantFirstDuty: "Ersten Dienst vorbereiten",
    tenantFirstDutySteps:
      "Bestätigen Sie den Hardware-Schlüssel für Mitgliedschaften, Rollen und Zuweisungen. Verknüpfen Sie eingeladene Beschäftigte mit ihren Personalakten. Richten Sie Kunde, Objekt und Zuständigkeiten ein. Legen Sie im Wachbuch ein Buch an, prüfen Sie Kategorien und bestimmen Sie die Aufbewahrung. Legen Sie vor Orten und Bestand die Bestandsregeln fest. Richten Sie Prüfungen unter Dienst übernehmen ein. Fehlende operative Rechte unter Meine Mandanten beantragen. Lassen Sie das WORK-Gerät vor der Anmeldung separat freigeben.",
    tenantFieldAssignment:
      "Wählen Sie das Objekt und für Beschäftigte den verknüpften Beschäftigungszeitraum. Fehlt er, prüfen Sie vor der Zuweisung die Personalakte. Unabhängiger Zugang erfordert eine eigene geprüfte Grundlage.",
    tenantFieldWide:
      "Diese Rolle lässt sich nicht auf ein Objekt begrenzen. Legen Sie für den Objektdienst eine eigene Rolle mit reinen Objektrechten an.",
    tenantCreateSite:
      "Hier ist kein aktives Objekt verfügbar. Prüfen Sie zuerst Kunden und Objekte.",
    tenantAskSite:
      "Hier ist kein aktives Objekt verfügbar. Lassen Sie Objekt- und Beschäftigungszuweisung durch die Unternehmensadministration prüfen.",
    tenantFieldRequest: "Operative Rechte beantragen",
    tenantFieldScope:
      "Nur für die dauerhaft berechtigte Unternehmensadministration. Diese eigene Rolle gilt unbefristet im gesamten Unternehmen. Sie umfasst die Verwaltung von Mitgliedschaften, Rollen und Zuweisungen sowie das Lesen von Objekten. Wählen Sie nur die zusätzlich benötigten Rechte für Wachbuch, Bestand und Übergabe. Begrenzen Sie die Rechte der Beschäftigten in WORK nach Objekt und Beschäftigung.",
    tenantFieldReview:
      "Nur bei einem Antrag auf operative Rechte: Wählen Sie die zusätzlichen Rechte unabhängig und genau aus. Für Wiederherstellung und andere Anträge leer lassen.",
    tenantFieldNext:
      "Zeigen Sie Liste, Referenz und Fingerabdruck innerhalb von 15 Minuten einer anderen Person der Installationsadministration. Bleiben Sie angemeldet. Ein neuer Antrag ersetzt diesen. Prüfen Sie nach Freigabe Ihre Rechte in WORK, bevor Sie Objektrollen zuweisen.",
    tenantFieldEmpty: "Wählen Sie mindestens ein zusätzliches Recht aus.",
    tenantRequestRecovery:
      "Wiederherstellung der Mandantenberechtigungen beantragen",
    tenantRequestRecoveryHelp:
      "Vergleichen Sie diese Anfrage mit der Installationsadministration bei der unabhängigen Prüfung.",
    tenantAuthorityDenied:
      "Die genaue Freigabe, der aktuelle Schlüsselnachweis oder die Wiederherstellungsberechtigung konnte nicht bestätigt werden. Erstellen Sie bei Ablauf eine neue Anfrage.",
    tenantEstablish: "Mandanten einrichten",
    tenantEstablishHelp:
      "Geben Sie die Daten des Rechtsträgers und die persönliche Identitätsreferenz der ersten administrierenden Person ein. Für diese Person müssen zwei geeignete Hardware-Sicherheitsschlüssel registriert sein.",
    tenantFirstAdmin: "Identitätsreferenz der ersten administrierenden Person",
    tenantInitialRole: "Name der ersten Administrationsrolle",
    tenantInitialRoleDefault: "Mandantenadministration",
    tenantCreated:
      "Der Mandant wurde eingerichtet. Die erste administrierende Person kann ihn im persönlichen Konto auswählen.",
    tenantPersonal: "Meine Mandanten",
    tenantPersonalHelp:
      "Wählen Sie einen Mandanten für den Arbeitsbereich aus. Jede Mitgliedschaft wird separat verwaltet.",
    tenantNothing: "Sie haben keine Mandantenmitgliedschaften.",
    tenantSelected: "Ausgewählt",
    tenantSelect: "Mandanten auswählen",
    tenantOpenWork: "Arbeitsbereich öffnen",
    tenantSwitch: "Mandanten wechseln",
    tenantWork: "Arbeitsbereich",
    tenantProfile: "Profil des Rechtsträgers",
    tenantMemberships: "Mitgliedschaften",
    tenantRoles: "Rollen",
    tenantAssignments: "Zugriffszuweisungen",
    tenantEffective: "Ihre wirksamen Berechtigungen",
    tenantNextChange: "Nächste geplante Änderung {{time}}",
    tenantNoPermissions:
      "Sie haben keine aktiven fachlichen Zuweisungen. Eine Zuweisung kann noch ausstehen, abgelaufen oder entzogen worden sein.",
    tenantProfileRead: "Profil des Rechtsträgers ansehen",
    tenantProfileWrite: "Profil des Rechtsträgers bearbeiten",
    tenantMembershipManage: "Mitgliedschaften verwalten",
    tenantRoleManage: "Rollen verwalten",
    tenantAssignmentManage: "Zugriffszuweisungen verwalten",
    tenantLegalName: "Rechtlicher Name",
    tenantLegalForm: "Rechtsform",
    tenantTradingName: "Geschäftsbezeichnung (optional)",
    tenantStreet: "Straße und Hausnummer",
    tenantPostalCode: "Postleitzahl",
    tenantCity: "Ort",
    tenantCountry: "Ländercode (zwei Buchstaben)",
    tenantSave: "Änderungen speichern",
    tenantSaved: "Änderungen gespeichert.",
    tenantActive: "Aktiv",
    tenantSuspended: "Ausgesetzt",
    tenantRevoked: "Entzogen",
    tenantExpired: "Abgelaufen",
    tenantFuture: "Geplant",
    tenantInactive: "Inaktiv",
    tenantAddMember: "Mitgliedschaft hinzufügen",
    tenantMemberHelp:
      "Bitten Sie die Person um die Identitätsreferenz aus ihrem persönlichen SecPal-Konto.",
    tenantAccountRef: "Persönliche Identitätsreferenz",
    tenantSuspend: "Mitgliedschaft aussetzen",
    tenantReactivate: "Mitgliedschaft reaktivieren",
    tenantRevoke: "Mitgliedschaft entziehen",
    tenantConfirmMembership:
      "Beim Aussetzen oder Entziehen einer Mitgliedschaft enden ihre Zugriffszuweisungen. Nach der Reaktivierung sind neue Zuweisungen erforderlich.",
    tenantEmptyMembers: "Keine Mitgliedschaften vorhanden.",
    tenantRoleName: "Rollenname",
    tenantRolePermissions: "Rollenberechtigungen",
    tenantDefineRole: "Rolle definieren",
    tenantRoleHelp:
      "Um Berechtigungen zu ändern, erstellen Sie eine neue Rolle und ersetzen Sie die zugehörigen Zuweisungen.",
    tenantRenameRole: "Rolle umbenennen",
    tenantEmptyRoles: "Keine Rollen vorhanden.",
    tenantAssignmentMember: "Mitgliedschaft",
    tenantAssignmentRole: "Rolle",
    tenantAssign: "Zugriff zuweisen",
    tenantScope: "Geltungsbereich",
    tenantWide: "Gesamter Mandant",
    tenantStart: "Gültig ab (optional, UTC)",
    tenantEnd: "Gültig bis (optional, UTC)",
    tenantIntervalHelp:
      "Ohne Startdatum gilt die Zuweisung sofort. Ohne Enddatum läuft sie nicht planmäßig ab.",
    tenantRevokeAssignment: "Zuweisung entziehen",
    tenantConfirmAssignment: "Durch den Entzug endet diese Zuweisung sofort.",
    tenantEmptyAssignments: "Keine Zugriffszuweisungen vorhanden.",
    tenantStartLabel: "Gültig ab {{time}}",
    tenantEndLabel: "Gültig bis {{time}}",
    tenantNoExpiry: "Kein geplantes Ablaufdatum",
    tenantHardware: "Hardware-Sicherheitsschlüssel",
    tenantHardwareHelp:
      "Registrieren Sie zwei geeignete Hardware-Sicherheitsschlüssel für Ihr persönliches Konto, um privilegierte Vorgänge auszuführen, wenn Ihre Mandantenrolle dies erlaubt.",
    tenantHardwareCredential: "Hardware-Sicherheitsschlüssel {{number}}",
    tenantHardwareCount:
      "Registrierte geeignete Hardware-Schlüssel: {{number}}",
    tenantHardwareEnroll: "Hardware-Sicherheitsschlüssel registrieren",
    tenantHardwareProve: "Mit Hardware-Sicherheitsschlüssel bestätigen",
    tenantHardwareFresh:
      "Die Hardware-Bestätigung gilt in dieser Sitzung bis zu fünf Minuten.",
    tenantHardwareRequired:
      "Für privilegierte Aktionen ist eine zusätzliche Bestätigung mit einem Hardware-Sicherheitsschlüssel erforderlich.",
    tenantHardwareUnverified:
      "Zwei geeignete Schlüssel und eine aktuelle Hardware-Bestätigung sind erforderlich.",
    tenantDeniedEndpoint:
      "Für diesen Arbeitsbereich ist ein qualifizierter Arbeitsendpunkt erforderlich.",
    tenantDeniedMembership:
      "Wählen Sie im persönlichen Konto eine aktive Mitgliedschaft aus. Möglicherweise hat sich die Auswahl geändert oder Ihre Mitgliedschaft ist beendet.",
    tenantDeniedPermission:
      "Ihre aktuellen Zugriffszuweisungen erlauben diesen Vorgang nicht. Möglicherweise ist eine Zuweisung abgelaufen oder wurde entzogen.",
    tenantDeniedDelegation:
      "Ihre aktive Zuweisung deckt diese Berechtigungen und ihren gesamten Gültigkeitszeitraum nicht ab.",
    tenantDeniedTarget:
      "Die angegebene Rolle oder Mitgliedschaft steht für diese Aktion nicht zur Verfügung.",
    tenantDeniedEstablishment:
      "Prüfen Sie die Identitätsreferenz, das aktive Konto und die geeigneten Schlüssel der ersten administrierenden Person. Bestätigen Sie anschließend erneut mit Ihrem Sicherheitsschlüssel.",
    tenantInvalid: "Prüfen Sie die Pflichtfelder und die Gültigkeitsdaten.",
    tenantConfirm: "Bestätigen",
    tenantCancel: "Abbrechen",
    tenantChoose: "Bitte auswählen",
  },
};
