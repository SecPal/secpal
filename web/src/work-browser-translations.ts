// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

export const workBrowserTranslations = {
  en: {
    workNfcMode: "Manage static NFC badges",
    workNfcAssurance:
      "A static NFC badge can be copied. Presenting it identifies the assigned employee without cryptographic proof of possession or personal verification.",
    workNfcChooseOrganization:
      "Select your organization before managing badges.",
    workNfcDevice: "Shared device",
    workNfcChooseDevice: "Choose an approved device",
    workNfcSite: "Site",
    workNfcChooseSite: "Choose a site",
    workNfcEmployee: "Employee",
    workNfcChooseEmployee: "Choose the employee",
    workNfcAssigned: "Badge assigned",
    workNfcReplace:
      "To replace this badge, revoke it permanently and assign the replacement to the employee.",
    workNfcConfirm:
      "I confirm this change for the selected device, site and employee where applicable. FIDO2 with user verification remains available. Time-limited offline sign-in with a personally assigned static NFC badge is possible only if offline access is approved and static NFC is explicitly allowed for the same device and site.",
    workNfcEnable: "Allow static NFC at this site",
    workNfcDisable: "Disable static NFC on this device",
    workNfcPrepare: "Prepare badge assignment",
    workNfcResume: "Reactivate the badge",
    workNfcRefresh: "Refresh badge status",
    workNfcPresent:
      "Within two minutes, select “Check badge assignment” on the selected WORK device and scan the employee’s badge. Then refresh the badge status here.",
    workNfcSaved: "NFC settings updated.",
    workSignInTitle: "Sign in to SecPal WORK",
    workSignInBrowser:
      "Use your existing personal passkey. The browser will return you to the Android app.",
    workApprovalTitle: "WORK endpoint approval",
    workEnrollmentId: "Endpoint reference",
    workFingerprint: "Endpoint key fingerprint",
    workMember: "Recipient membership reference",
    workActor: "Your selected membership reference",
    workFirst: "First endpoint in an organization",
    workRoutine: "Manage an endpoint for your organization",
    workOfflineApproval: "Approve a device for offline logbook work",
    workOfflineSite: "Site reference",
    workOfflineHours: "Offline hours (0 withdraws approval)",
    workConfirmOffline:
      "I verified the device, its key fingerprint and the intended site. FIDO2 with user verification remains available. Time-limited offline sign-in with a personally assigned static NFC badge is possible only if offline access is approved and static NFC is explicitly allowed for the same device and site.",
    workLost: "Revoke a lost endpoint across this installation",
    workConfirmLost:
      "I independently verified the endpoint and fingerprint. Revoke this key for every organization in this installation.",
    workMode: "Approval authority",
    workAction: "Change",
    workApprove: "Approve",
    workSuspend: "Suspend",
    workRevoke: "Revoke permanently",
    workInspect: "Inspect server-verified evidence",
    workConfirm:
      "I independently verified the endpoint, its fingerprint and the intended membership.",
    workSave: "Confirm with security key",
    workSaved: "Endpoint approval updated.",
  },
  de: {
    workNfcMode: "Statische NFC-Ausweise verwalten",
    workNfcAssurance:
      "Ein statischer NFC-Ausweis ist kopierbar. Durch Vorhalten wird die zugeordnete Person erkannt, ohne kryptografischen Besitznachweis oder persönliche Verifikation.",
    workNfcChooseOrganization:
      "Wähle dein Unternehmen aus, um Ausweise zu verwalten.",
    workNfcDevice: "Gemeinsam genutztes Gerät",
    workNfcChooseDevice: "Freigegebenes Gerät auswählen",
    workNfcSite: "Objekt",
    workNfcChooseSite: "Objekt auswählen",
    workNfcEmployee: "Mitarbeiter",
    workNfcChooseEmployee: "Mitarbeiter auswählen",
    workNfcAssigned: "Ausweis zugeordnet",
    workNfcReplace:
      "Widerrufe diesen Ausweis dauerhaft und ordne dem Mitarbeiter den Ersatzausweis zu.",
    workNfcConfirm:
      "Ich bestätige diese Änderung für das gewählte Gerät, Objekt und gegebenenfalls den Mitarbeiter. FIDO2 mit Benutzerverifikation bleibt verfügbar. Die zeitlich begrenzte Offline-Anmeldung mit einem persönlich zugeordneten statischen NFC-Ausweis ist nur möglich, wenn für dasselbe Gerät und dasselbe Objekt die Offline-Freigabe gilt und statisches NFC ausdrücklich zugelassen ist.",
    workNfcEnable: "Statisches NFC an diesem Objekt zulassen",
    workNfcDisable: "Statisches NFC auf diesem Gerät deaktivieren",
    workNfcPrepare: "Ausweiszuordnung vorbereiten",
    workNfcResume: "Ausweis wieder freigeben",
    workNfcRefresh: "Ausweisstatus aktualisieren",
    workNfcPresent:
      "Wähle innerhalb von zwei Minuten am ausgewählten WORK-Gerät „Ausweiszuordnung prüfen“ und halte den Ausweis des Mitarbeiters vor. Aktualisiere danach hier den Ausweisstatus.",
    workNfcSaved: "NFC-Einstellungen aktualisiert.",
    workSignInTitle: "Bei SecPal WORK anmelden",
    workSignInBrowser:
      "Verwende deinen persönlichen Passkey. Der Browser öffnet danach wieder die Android-App.",
    workApprovalTitle: "WORK-Gerätefreigabe",
    workEnrollmentId: "Gerätereferenz",
    workFingerprint: "Fingerabdruck des Geräteschlüssels",
    workMember: "Mitgliedschaftsreferenz des Empfängers",
    workActor: "Deine ausgewählte Mitgliedschaftsreferenz",
    workFirst: "Erstes Gerät eines Unternehmens",
    workRoutine: "Gerät für dein Unternehmen verwalten",
    workOfflineApproval: "Gerät für das Offline-Wachbuch freigeben",
    workOfflineSite: "Objektreferenz",
    workOfflineHours: "Offline-Stunden (0 entzieht die Freigabe)",
    workConfirmOffline:
      "Ich habe das Gerät, den Fingerabdruck des Geräteschlüssels und das vorgesehene Objekt geprüft. FIDO2 mit Benutzerverifikation bleibt verfügbar. Die zeitlich begrenzte Offline-Anmeldung mit einem persönlich zugeordneten statischen NFC-Ausweis ist nur möglich, wenn für dasselbe Gerät und dasselbe Objekt die Offline-Freigabe gilt und statisches NFC ausdrücklich zugelassen ist.",
    workLost: "Verlorenes Gerät installationsweit widerrufen",
    workConfirmLost:
      "Ich habe das Gerät und seinen Fingerabdruck unabhängig geprüft. Diesen Schlüssel für alle Unternehmen dieser Installation widerrufen.",
    workMode: "Freigabeberechtigung",
    workAction: "Änderung",
    workApprove: "Freigeben",
    workSuspend: "Sperren",
    workRevoke: "Endgültig widerrufen",
    workInspect: "Serverseitig geprüfte Nachweise ansehen",
    workConfirm:
      "Ich habe das Gerät, seinen Fingerabdruck und die vorgesehene Mitgliedschaft unabhängig geprüft.",
    workSave: "Mit Sicherheitsschlüssel bestätigen",
    workSaved: "Gerätefreigabe aktualisiert.",
  },
};
