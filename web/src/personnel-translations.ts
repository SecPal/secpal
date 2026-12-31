// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

export const personnelTranslations = {
  en: {
    personnelOrganization: "Company organization",
    personnelUnit: "Organizational unit",
    personnelUnitName: "Unit name",
    personnelNewUnit: "Add organizational unit",
    personnelEditUnit: "Edit organizational unit",
    personnelDefaultUnit: "Default company unit",
    personnelLocation: "Location or function",
    personnelAllUnits: "All accessible units",
    personnelAllStates: "All employment states",
    personnelDirectory: "Personnel directory",
    personnelSearch: "Name or personnel reference",
    personnelFilter: "Apply filters",
    personnelNoResults: "No personnel records match these filters.",
    personnelPrevious: "Previous page",
    personnelNext: "Next page",
    personnelNewEmployee: "Create personnel record",
    personnelOpenRecord: "Open record",
    personnelOpenRecordNamed: "Open record for {{name}}",
    personnelBackDirectory: "Back to personnel directory",
    personnelEditRecord: "Edit personnel record",
    personnelReference: "Personnel reference",
    personnelGivenName: "Given name",
    personnelFamilyName: "Family name",
    personnelEmail: "Email address",
    personnelPhone: "Phone number",
    personnelPlacementStarts: "First organizational assignment starts",
    personnelPlacements: "Organizational assignments",
    personnelTransfer: "Schedule organizational transfer",
    personnelTransferHelp:
      "The transfer changes the organizational unit on the effective date. The legal employer stays the same.",
    personnelEffectiveOn: "Effective date",
    personnelOpenEnded: "Open ended",
    personnelIdentityLink: "Membership link",
    personnelMembershipReference: "Membership reference",
    personnelLink: "Link membership",
    personnelUnlink: "Unlink membership",
    personnelConfirmLink:
      "I verified that the membership and personnel record belong to the same person.",
    personnelConfirmUnlink:
      "Remove the link and end access based on this link.",
    personnelEmploymentState: "Employment state",
    personnelState_none: "No employment recorded",
    personnelState_planned: "Planned",
    personnelState_current: "Current",
    personnelState_completed: "Completed",
    personnelEmploymentHistory: "Employment history",
    personnelNoEmployment: "No employment periods recorded.",
    personnelNewEmployment: "Add employment period",
    personnelReemployment: "Add new employment period",
    personnelEmploymentStarts: "Employment starts",
    personnelEndsBefore: "First day outside employment",
    personnelEndDateHelp: "Leave blank for open-ended employment.",
    personnelEndEmployment: "Record effective employment end",
    personnelEndConfirmation:
      "I am recording the confirmed end date. Employment-dependent WORK access ends on that date.",
    personnelPosition: "Position",
    personnelWorkingTime: "Working-time basis",
    personnelFixedWeekly: "Fixed weekly working time",
    personnelVariable: "Variable working time",
    personnelWeeklyMinutes: "Contracted minutes per week",
    personnelMinutes: "{{count}} minutes per week",
    personnelConfirmTerms: "Confirm new contract terms",
    personnelRecordTerms: "Record confirmed terms",
    personnelTermsConfirmation:
      "I confirm that these agreed terms and dates are correct.",
    personnelConfirmedOn: "Recorded {{date}}",
    personnelCurrentTerms: "Current terms",
    personnelLastTerms: "Last applicable terms",
    personnelScheduledTerms: "Future terms",
    personnelPastTerms: "Previous terms",
    personnelTermsOutsidePeriod: "Outside the confirmed employment period",
    personnelPolicy: "Personal employment access",
    personnelAccessMonths: "Months of personal access after employment",
    personnelAccessMonthsHelp:
      "The default is six months. This applies to periods explicitly published to the personal account.",
    personnelPersonalAccess: "Personal account visibility",
    personnelPublish:
      "Make this employment period available to the linked personal account.",
    personnelExtendUntil: "Extension ends before this date",
    personnelExtensionHelp: "Leave blank to use the company default.",
    personnelMyEmployment: "My employment information",
    personalDocuments: "Requested documents",
    documentsRasterOnly: "Image only. Text access is unavailable.",
    documentsSearch: "Search selected documents",
    documentsDenied:
      "Text access unavailable. Selection cleared; no search was run.",
    documentsScope:
      "Select up to {{limit}} documents. All must allow text access. Recognition is unverified and may miss words.",
    documentsResults:
      "First match per page in unverified text. Check the image.",
    documentsHit: "Match · page {{page}}",
    documentsMissing: "Missing text · page {{page}}",
    documentsMissingRetry: "Missing text · page {{page}} · OCR available",
    documentsPdf: "Download PDF copy",
    documentsPdfHint:
      "Processed copy, not the original. Recognition may be incorrect or incomplete. Run recognition on missing pages first.",
    documentsPdfMissing:
      "PDF copy: missing text on one or more pages. Other text is unverified.",
    documentsPdfUncertain: "PDF copy: all recognized text is unverified.",
    documentsPdfLimit: "PDF output limit exceeded. No copy was created.",
    documentsPdfFailed: "PDF unavailable. Try again later.",
    personalDocumentsEmpty: "No requests are currently available.",
    personalDocumentsPurpose: "Qualification evidence",
    personalDocumentsEmployer: "Employer:",
    personalDocumentsRequest: "Request:",
    personalDocumentsDelete: "Scheduled deletion: {{date}}",
    personalDocumentsIntake:
      "Unless accepted, this submission will be deleted on {{date}}.",
    personalDocumentsRetention: "After acceptance: retained until {{date}}.",
    personalDocumentsDecision: "This review is valid until {{date}}.",
    personalDocuments_open: "Open – no document received.",
    personalDocuments_queued:
      "Received – waiting for processing. Do not upload again.",
    personalDocuments_retry:
      "Processing stopped due to a technical issue. Resume later without uploading again.",
    personalDocuments_legibilityUnclear:
      "Recognition or legibility is unclear. The document has been neither accepted nor rejected. Check all pages before the deletion deadline.",
    personalDocumentsReview: "Check pages",
    personalDocumentsCheck:
      "{{shown}} of {{count}} pages viewed. Can you read all the information? You are confirming legibility only. Text recognition may still be inaccurate.",
    personalDocumentsReadable: "All pages are readable",
    personalDocumentsReplace: "Delete this version and submit another",
    personalDocumentsRemoved:
      "This version was deleted. Choose or capture a new one.",
    personalDocuments_accepted:
      "Processing complete. This is not a qualification approval.",
    personalDocumentsHint:
      "Photograph up to 100 pages or choose one JPEG, PNG or PDF file. Maximum total size: 32 MiB. Files may contain metadata such as your location. Imported files are not displayed before processing.",
    personalDocumentsChoose: "Choose file",
    personalDocumentsCamera: "Open camera",
    personalDocumentsCapture: "Take photo",
    personalDocumentsPhoto: "New photo",
    personalDocumentsAdd: "Add page",
    personalDocumentsEarlier: "Move earlier",
    personalDocumentsLater: "Move later",
    personalDocumentsRemove: "Remove page",
    personalDocumentsRetake: "Retake page",
    personalDocumentsLimit:
      "Change not added. The document would exceed the size or image limit. Check the remaining pages.",
    personalDocumentsConfirmPages:
      "I confirm all pages in this order and orientation, the employer, purpose and request shown above.",
    personalDocumentsConfirm:
      "I confirm the selected original, employer, purpose and request shown above.",
    personalDocumentsSubmit: "Submit document",
    personalDocumentsDiscard: "Discard selection",
    personalDocumentsSending:
      "Sending request. Receipt has not been confirmed yet.",
    personalDocumentsResume: "Resume processing",
    personalDocumentsRefresh: "Refresh status",
    personalDocumentsCancelled:
      "Check cancelled. Refresh to see the current status.",
    personalDocumentsUnknown:
      "Outcome unknown. Refresh the status before trying again.",
    personalDocumentsInvalid:
      "Choose one non-empty JPEG, PNG or PDF file up to 32 MiB.",
    personalDocumentsRejected:
      "Document rejected and deleted. The request list has been refreshed.",
    personalDocumentsUnavailable:
      "The request is no longer available or access is restricted.",
    personalDocumentsPaused:
      "Too many requests. Your photos are hidden and held only on this page until the request or session check expires. Stay here and refresh the status in a minute. Nothing will be sent automatically.",
    personalDocumentsTemporary:
      "Cannot check requests right now. Refresh the status later.",
    personalDocumentsChanged:
      "The request or session has changed. Refresh the status and check the details again.",
    personnelMyEmploymentHelp:
      "Employment information your company has made available to your personal account.",
    personnelNoPersonalEmployment:
      "No employment information is currently available to this account.",
    personnelPersonalEnds: "Personal access ends before {{date}}.",
    personnelQualifications: "Qualifications",
    personnelNoQualifications: "No qualifications recorded.",
    personnelQualification_claimed: "Claimed",
    personnelQualification_evidence: "Evidence on record",
    personnelQualification_verified: "Verified",
    personnelQualification_expired: "Expired",
    personnelQualification_invalid: "Invalid or revoked",
    personnelQualificationTitle: "Qualification name",
    personnelIssuer: "Issuing organization",
    personnelEvidence: "Evidence reference",
    personnelEvidenceHelp:
      "Use a reference to evidence held by the company. Enter no document contents or credentials.",
    personnelAttained: "Date acquired",
    personnelValidThrough: "Valid through",
    personnelAddQualification: "Record qualification claim",
    personnelRequestEvidence: "Request qualification evidence",
    personnelRequestUnavailable:
      "A request requires current employment, a linked account with personal access and the relevant personnel permissions.",
    personnelRequestHelp:
      "Employment from {{date}}. The linked person will see the qualification title and request under My employment information. This does not grant access to the document, verify the qualification or approve an assignment.",
    personnelRequestDeadline: "Submission and deletion deadline (UTC)",
    personnelRequestDeadlineHelp:
      "Enter the authorised deadline for this case. Accepted documents are deleted then, even if access ends earlier.",
    personnelRequestConfirm:
      "I have checked the recipient, purpose and deadline.",
    personnelRequested:
      "Request {{id}} · deletion {{date}}. This is not a receipt or a verification.",
    personnelWithdraw: "Withdraw request",
    personnelWithdrawConfirm:
      "End access to this case. The deletion deadline stays the same. A new request will be separate.",
    personnelRecordEvidence: "Record evidence reference",
    personnelVerify: "Verify qualification",
    personnelReviewEvidenceAgain:
      "This approval no longer applies. Review the current evidence and validity before confirming again.",
    personnelVerifyConfirmation:
      "I independently checked the referenced evidence and its validity.",
    personnelInvalidate: "Invalidate evidence",
    personnelInvalidateConfirmation:
      "Record that this evidence is invalid or revoked.",
    personnelVerifiedBy: "Verified by {{name}} on {{date}}",
    personnelInvalidatedBy: "Invalidated by {{name}} on {{date}}",
    personnelSave: "Save changes",
    personnelCreate: "Create record",
    personnelReadOrganization: "View organizational units",
    personnelManageOrganization: "Manage organizational units",
    personnelReadEmployees: "View personnel records",
    personnelManageEmployees: "Manage personnel records and transfers",
    personnelReadEmployment: "View employment history and terms",
    personnelManageEmployment: "Manage employment periods and terms",
    personnelReadQualifications: "View qualifications",
    personnelManageQualifications: "Record qualification claims and evidence",
    personnelVerifyQualifications:
      "Verify and invalidate qualification evidence",
    personnelLinkPermission: "Link personnel and memberships",
    personnelPersonalPermission: "Manage personal employment access",
    personnelAuthorityRequest: "Request company and personnel authority",
    personnelAuthorityRequestHelp:
      "Have the installation administrator independently verify your authority for company and personnel administration. Compare the full request reference and fingerprint.",
    personnelApproveAuthorityHelp:
      "For company and personnel authority, independently verify the recipient and confirm the exact tenant, permission set and fingerprint.",
    personnelAuthorityPermissions: "Permission set",
    personnelNonEmployment: "Independent of employment",
    personnelEmploymentDependency: "Employment period for WORK access",
    personnelAssignmentEmployment: "Employment-dependent",
    personnelAssignmentEmploymentInactive: "Employment dependency inactive",
    personnelConflict:
      "The change conflicts with a date, reference or existing record. Check the current details.",
  },
  de: {
    personnelOrganization: "Unternehmensorganisation",
    personnelUnit: "Organisationseinheit",
    personnelUnitName: "Name der Einheit",
    personnelNewUnit: "Organisationseinheit hinzufügen",
    personnelEditUnit: "Organisationseinheit bearbeiten",
    personnelDefaultUnit: "Standard-Unternehmenseinheit",
    personnelLocation: "Standort oder Funktion",
    personnelAllUnits: "Alle zugänglichen Einheiten",
    personnelAllStates: "Alle Beschäftigungsstände",
    personnelDirectory: "Personalverzeichnis",
    personnelSearch: "Name oder Personalreferenz",
    personnelFilter: "Filter anwenden",
    personnelNoResults: "Keine Personalakten entsprechen diesen Filtern.",
    personnelPrevious: "Vorherige Seite",
    personnelNext: "Nächste Seite",
    personnelNewEmployee: "Personalakte anlegen",
    personnelOpenRecord: "Akte öffnen",
    personnelOpenRecordNamed: "Akte für {{name}} öffnen",
    personnelBackDirectory: "Zurück zum Personalverzeichnis",
    personnelEditRecord: "Personalakte bearbeiten",
    personnelReference: "Personalreferenz",
    personnelGivenName: "Vorname",
    personnelFamilyName: "Nachname",
    personnelEmail: "E-Mail-Adresse",
    personnelPhone: "Telefonnummer",
    personnelPlacementStarts: "Beginn der ersten organisatorischen Zuordnung",
    personnelPlacements: "Organisatorische Zuordnungen",
    personnelTransfer: "Organisatorischen Wechsel planen",
    personnelTransferHelp:
      "Am Wirksamkeitsdatum ändert sich die Organisationseinheit. Der rechtliche Arbeitgeber bleibt derselbe.",
    personnelEffectiveOn: "Wirksamkeitsdatum",
    personnelOpenEnded: "Unbefristet",
    personnelIdentityLink: "Mitgliedschaftsverknüpfung",
    personnelMembershipReference: "Mitgliedschaftsreferenz",
    personnelLink: "Mitgliedschaft verknüpfen",
    personnelUnlink: "Verknüpfung aufheben",
    personnelConfirmLink:
      "Ich habe geprüft, dass Mitgliedschaft und Personalakte zu derselben Person gehören.",
    personnelConfirmUnlink:
      "Verknüpfung aufheben und den darauf beruhenden Zugriff beenden.",
    personnelEmploymentState: "Beschäftigungsstand",
    personnelState_none: "Keine Beschäftigung erfasst",
    personnelState_planned: "Geplant",
    personnelState_current: "Laufend",
    personnelState_completed: "Beendet",
    personnelEmploymentHistory: "Beschäftigungsverlauf",
    personnelNoEmployment: "Keine Beschäftigungszeiträume erfasst.",
    personnelNewEmployment: "Beschäftigungszeitraum hinzufügen",
    personnelReemployment: "Neuen Beschäftigungszeitraum hinzufügen",
    personnelEmploymentStarts: "Beschäftigungsbeginn",
    personnelEndsBefore: "Erster Tag nach dem Beschäftigungsende",
    personnelEndDateHelp: "Für unbefristete Beschäftigung leer lassen.",
    personnelEndEmployment: "Wirksames Beschäftigungsende erfassen",
    personnelEndConfirmation:
      "Ich erfasse das bestätigte Beschäftigungsende. Der beschäftigungsabhängige WORK-Zugriff endet an diesem Datum.",
    personnelPosition: "Position",
    personnelWorkingTime: "Arbeitszeitmodell",
    personnelFixedWeekly: "Feste Wochenarbeitszeit",
    personnelVariable: "Variable Arbeitszeit",
    personnelWeeklyMinutes: "Vertragliche Minuten pro Woche",
    personnelMinutes: "{{count}} Minuten pro Woche",
    personnelConfirmTerms: "Neue Vertragsbedingungen bestätigen",
    personnelRecordTerms: "Bestätigte Bedingungen erfassen",
    personnelTermsConfirmation:
      "Ich bestätige die vereinbarten Bedingungen und Daten.",
    personnelConfirmedOn: "Erfasst am {{date}}",
    personnelCurrentTerms: "Aktuelle Bedingungen",
    personnelLastTerms: "Zuletzt gültige Bedingungen",
    personnelScheduledTerms: "Künftige Bedingungen",
    personnelPastTerms: "Frühere Bedingungen",
    personnelTermsOutsidePeriod:
      "Außerhalb des bestätigten Beschäftigungszeitraums",
    personnelPolicy: "Persönlicher Zugriff auf Beschäftigungsdaten",
    personnelAccessMonths: "Monate mit persönlichem Zugriff nach Beschäftigung",
    personnelAccessMonthsHelp:
      "Standardmäßig sechs Monate. Dies gilt für Zeiträume, die für das persönliche Konto ausdrücklich freigegeben sind.",
    personnelPersonalAccess: "Sichtbarkeit im persönlichen Konto",
    personnelPublish:
      "Diesen Beschäftigungszeitraum für das verknüpfte persönliche Konto freigeben.",
    personnelExtendUntil: "Verlängerung endet vor diesem Datum",
    personnelExtensionHelp: "Für die Unternehmensvorgabe leer lassen.",
    personnelMyEmployment: "Meine Beschäftigungsdaten",
    personalDocuments: "Angeforderte Unterlagen",
    documentsRasterOnly: "Nur Bildansicht. Textzugriff ist nicht verfügbar.",
    documentsSearch: "Ausgewählte Unterlagen durchsuchen",
    documentsDenied:
      "Kein Textzugriff. Auswahl aufgehoben, keine Suche ausgeführt.",
    documentsScope:
      "Bis zu {{limit}} Unterlagen auswählen. Alle müssen für Textzugriff freigegeben sein. Die Erkennung ist ungeprüft und kann Wörter übersehen.",
    documentsResults:
      "Erster Treffer je Seite im ungeprüften Text. Bitte am Bild prüfen.",
    documentsHit: "Treffer · Seite {{page}}",
    documentsMissing: "Text fehlt · Seite {{page}}",
    documentsMissingRetry: "Text fehlt · Seite {{page}} · OCR möglich",
    documentsPdf: "PDF-Kopie herunterladen",
    documentsPdfHint:
      "Gebrauchsfassung, nicht das Original. Die Erkennung kann fehlerhaft oder unvollständig sein. Fehlenden Text möglichst vorher erkennen lassen.",
    documentsPdfMissing:
      "PDF-Kopie: Auf mindestens einer Seite fehlt Text. Übriger Text ist ungeprüft.",
    documentsPdfUncertain:
      "PDF-Kopie: Der gesamte erkannte Text ist ungeprüft.",
    documentsPdfLimit:
      "Ausgabegrenze des PDF überschritten. Keine Kopie erstellt.",
    documentsPdfFailed: "PDF nicht verfügbar. Bitte später erneut versuchen.",
    personalDocumentsEmpty: "Keine Anforderungen verfügbar.",
    personalDocumentsPurpose: "Qualifikationsnachweis",
    personalDocumentsEmployer: "Arbeitgeber:",
    personalDocumentsRequest: "Vorgang:",
    personalDocumentsDelete: "Geplante Löschung: {{date}}",
    personalDocumentsIntake:
      "Ohne Annahme wird die Einreichung am {{date}} gelöscht.",
    personalDocumentsRetention: "Nach Annahme: Aufbewahrung bis {{date}}.",
    personalDocumentsDecision: "Diese Ansicht ist bis {{date}} gültig.",
    personalDocuments_open: "Offen – noch keine Unterlage eingegangen.",
    personalDocuments_queued:
      "Eingegangen – wartet auf Verarbeitung. Nicht erneut hochladen.",
    personalDocuments_retry:
      "Verarbeitung technisch unterbrochen. Später ohne erneuten Upload fortsetzen.",
    personalDocuments_legibilityUnclear:
      "Erkennung oder Lesbarkeit unklar. Die Unterlage wurde weder angenommen noch abgelehnt. Prüfen Sie vor der Löschfrist alle Seiten.",
    personalDocumentsReview: "Seiten prüfen",
    personalDocumentsCheck:
      "{{shown}} von {{count}} Seiten angesehen. Können Sie alle Angaben lesen? Sie bestätigen nur die Lesbarkeit. Die Texterkennung kann weiterhin fehlerhaft sein.",
    personalDocumentsReadable: "Alle Seiten sind lesbar",
    personalDocumentsReplace: "Diese Fassung löschen und andere einreichen",
    personalDocumentsRemoved:
      "Diese Fassung wurde gelöscht. Wählen Sie eine neue aus oder nehmen Sie sie auf.",
    personalDocuments_accepted:
      "Technisch angenommen. Das ist keine fachliche Freigabe der Qualifikation.",
    personalDocumentsHint:
      "Fotografieren Sie bis zu 100 Seiten oder wählen Sie eine JPEG-, PNG- oder PDF-Datei aus. Insgesamt höchstens 32 MiB. Dateien können Metadaten wie Ihren Standort enthalten. Importierte Dateien werden erst nach der Verarbeitung angezeigt.",
    personalDocumentsChoose: "Datei auswählen",
    personalDocumentsCamera: "Kamera öffnen",
    personalDocumentsCapture: "Foto aufnehmen",
    personalDocumentsPhoto: "Neues Foto",
    personalDocumentsAdd: "Seite hinzufügen",
    personalDocumentsEarlier: "Nach vorne",
    personalDocumentsLater: "Nach hinten",
    personalDocumentsRemove: "Seite entfernen",
    personalDocumentsRetake: "Neu aufnehmen",
    personalDocumentsLimit:
      "Änderung nicht übernommen. Die Datei oder die gesamte Bildfläche wäre zu groß. Prüfen Sie die verbleibenden Seiten.",
    personalDocumentsConfirmPages:
      "Ich bestätige alle Seiten in dieser Reihenfolge und Ausrichtung sowie den Arbeitgeber, den Zweck und den oben genannten Vorgang.",
    personalDocumentsConfirm:
      "Ich bestätige das ausgewählte Original, den Arbeitgeber, den Zweck und den oben genannten Vorgang.",
    personalDocumentsSubmit: "Unterlage einreichen",
    personalDocumentsDiscard: "Auswahl verwerfen",
    personalDocumentsSending:
      "Anfrage wird gesendet. Der Eingang ist noch nicht bestätigt.",
    personalDocumentsResume: "Verarbeitung fortsetzen",
    personalDocumentsRefresh: "Status aktualisieren",
    personalDocumentsCancelled:
      "Prüfung abgebrochen. Für den aktuellen Stand bitte den Status aktualisieren.",
    personalDocumentsUnknown:
      "Ergebnis unbekannt. Vor einem neuen Versuch den Status aktualisieren.",
    personalDocumentsInvalid:
      "Eine nicht leere JPEG-, PNG- oder PDF-Datei bis 32 MiB auswählen.",
    personalDocumentsRejected:
      "Unterlage abgelehnt und gelöscht. Die Anforderungen wurden aktualisiert.",
    personalDocumentsUnavailable:
      "Der Vorgang ist nicht mehr verfügbar oder der Zugriff ist eingeschränkt.",
    personalDocumentsPaused:
      "Zu viele Anfragen. Die Fotos bleiben nur auf dieser Seite verborgen, höchstens bis zum Ablauf des Vorgangs oder der Sitzungsbestätigung. Bitte hier bleiben und den Status in einer Minute aktualisieren. Es wird nichts automatisch gesendet.",
    personalDocumentsTemporary:
      "Anforderungen derzeit nicht abrufbar. Status später aktualisieren.",
    personalDocumentsChanged:
      "Vorgang oder Sitzung geändert. Status aktualisieren und Angaben erneut prüfen.",
    personnelMyEmploymentHelp:
      "Beschäftigungsdaten, die Ihr Unternehmen für Ihr persönliches Konto freigegeben hat.",
    personnelNoPersonalEmployment:
      "Für dieses Konto sind derzeit keine Beschäftigungsdaten verfügbar.",
    personnelPersonalEnds: "Der persönliche Zugriff endet vor dem {{date}}.",
    personnelQualifications: "Qualifikationen",
    personnelNoQualifications: "Keine Qualifikationen erfasst.",
    personnelQualification_claimed: "Angegeben",
    personnelQualification_evidence: "Nachweis erfasst",
    personnelQualification_verified: "Geprüft",
    personnelQualification_expired: "Abgelaufen",
    personnelQualification_invalid: "Ungültig oder widerrufen",
    personnelQualificationTitle: "Bezeichnung der Qualifikation",
    personnelIssuer: "Ausstellende Organisation",
    personnelEvidence: "Nachweisreferenz",
    personnelEvidenceHelp:
      "Referenz auf einen im Unternehmen vorliegenden Nachweis. Keine Dokumentinhalte oder Zugangsdaten eingeben.",
    personnelAttained: "Erworben am",
    personnelValidThrough: "Gültig bis einschließlich",
    personnelAddQualification: "Qualifikationsangabe erfassen",
    personnelRequestEvidence: "Qualifikationsnachweis anfordern",
    personnelRequestUnavailable:
      "Die Anforderung setzt eine aktuelle Beschäftigung, ein verknüpftes Konto mit persönlichem Zugriff und die passenden Personalrechte voraus.",
    personnelRequestHelp:
      "Beschäftigung seit {{date}}. Die verknüpfte Person sieht die Bezeichnung der Qualifikation und die Anforderung unter „Meine Beschäftigungsdaten“. Das erteilt weder Einsicht ins Dokument noch eine Anerkennung oder Einsatzfreigabe.",
    personnelRequestDeadline: "Einreichungs- und Löschfrist (UTC)",
    personnelRequestDeadlineHelp:
      "Die für diesen Vorgang festgelegte Frist eintragen. Angenommene Dokumente werden dann gelöscht, auch wenn der Zugriff früher endet.",
    personnelRequestConfirm: "Ich habe Empfänger, Zweck und Frist geprüft.",
    personnelRequested:
      "Anforderung {{id}} · Löschung {{date}}. Dies bestätigt weder Eingang noch Prüfung.",
    personnelWithdraw: "Anforderung zurückziehen",
    personnelWithdrawConfirm:
      "Zugriff auf diesen Vorgang beenden. Die Löschfrist bleibt bestehen. Eine neue Anforderung ist ein eigener Vorgang.",
    personnelRecordEvidence: "Nachweisreferenz erfassen",
    personnelVerify: "Qualifikation prüfen",
    personnelReviewEvidenceAgain:
      "Diese Freigabe ist nicht mehr anwendbar. Prüfen Sie den aktuellen Nachweis und seine Gültigkeit erneut.",
    personnelVerifyConfirmation:
      "Ich habe den referenzierten Nachweis und seine Gültigkeit unabhängig geprüft.",
    personnelInvalidate: "Nachweis für ungültig erklären",
    personnelInvalidateConfirmation:
      "Erfassen, dass dieser Nachweis ungültig oder widerrufen ist.",
    personnelVerifiedBy: "Geprüft von {{name}} am {{date}}",
    personnelInvalidatedBy: "Für ungültig erklärt von {{name}} am {{date}}",
    personnelSave: "Änderungen speichern",
    personnelCreate: "Eintrag anlegen",
    personnelReadOrganization: "Organisationseinheiten ansehen",
    personnelManageOrganization: "Organisationseinheiten verwalten",
    personnelReadEmployees: "Personalakten ansehen",
    personnelManageEmployees: "Personalakten und Zuordnungen verwalten",
    personnelReadEmployment:
      "Beschäftigungsverlauf und Vertragsbedingungen ansehen",
    personnelManageEmployment:
      "Beschäftigungszeiträume und Vertragsbedingungen verwalten",
    personnelReadQualifications: "Qualifikationen ansehen",
    personnelManageQualifications:
      "Qualifikationsangaben und Nachweise erfassen",
    personnelVerifyQualifications:
      "Qualifikationsnachweise prüfen und für ungültig erklären",
    personnelLinkPermission: "Personalakten und Mitgliedschaften verknüpfen",
    personnelPersonalPermission:
      "Persönlichen Zugriff auf Beschäftigungsdaten verwalten",
    personnelAuthorityRequest:
      "Berechtigung für Organisation und Personal anfordern",
    personnelAuthorityRequestHelp:
      "Lassen Sie Ihre Berechtigung für Organisation und Personal von der Installationsadministration unabhängig prüfen. Vergleichen Sie die vollständige Antragsreferenz und den Fingerabdruck.",
    personnelApproveAuthorityHelp:
      "Für Organisations- und Personalberechtigungen die empfangende Person unabhängig prüfen und Mandant, Berechtigungsumfang und Fingerabdruck vollständig abgleichen.",
    personnelAuthorityPermissions: "Berechtigungsumfang",
    personnelNonEmployment: "Unabhängig von Beschäftigung",
    personnelEmploymentDependency: "Beschäftigungszeitraum für WORK-Zugriff",
    personnelAssignmentEmployment: "Beschäftigungsabhängig",
    personnelAssignmentEmploymentInactive:
      "Beschäftigungsabhängigkeit nicht erfüllt",
    personnelConflict:
      "Die Änderung kollidiert mit einem Datum, einer Referenz oder einem vorhandenen Eintrag. Prüfen Sie die aktuellen Angaben.",
  },
};
