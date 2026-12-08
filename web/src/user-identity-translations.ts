// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

const en = {
  userAccept: "Accept a user invitation",
  userRecover: "Recover a personal account",
  userAccount: "My account",
  userLoading: "Checking user identity…",
  userHandoffHelp:
    "Enter the one-time code you received privately after an installation administrator verified your identity.",
  userOneTimeCode: "One-time code",
  userRedeem: "Continue with code",
  userCodeExpired:
    "This code or browser authorization is invalid or has expired. Ask the installation administrator for a new code.",
  userRegister: "Create a passkey",
  userRegisterHelp:
    "Use a passkey provider or a security key and follow your browser prompts. Keep this browser open until your passkey is active.",
  userPasskeyRejected:
    "SecPal could not register this passkey. Try again with a supported passkey provider or security key.",
  userPasskeyCancelled:
    "The passkey prompt was cancelled or timed out. Try again when your passkey is available.",
  userAwaitApproval:
    "Your passkey is pending. Show the request reference and fingerprint to the administrator who verified you.",
  userRequestReference: "Request reference",
  userFingerprint: "Passkey fingerprint",
  userCopyFingerprint: "Copy fingerprint",
  userCopyCode: "Copy code",
  userCopied: "Copied",
  userPasskeyActive: "Your passkey is active.",
  userRecoverySuspended:
    "Your replacement passkey is active. Ask the installation administrator to reactivate your suspended account before signing in.",
  userReturnToSignIn: "Go to sign-in",
  userAdditionExpired:
    "This passkey addition has expired. Close this panel and verify again to add a passkey.",
  userSignInRequired:
    "Sign in with a personal account passkey to view this page.",
  userPasskeys: "Passkeys",
  userSecondPasskey:
    "Keep at least one passkey. Add an independent second passkey, such as a separate security key, so you can still sign in if your primary device or provider is unavailable.",
  userDefaultPasskey: "Passkey {{number}}",
  userSyncEligible: "Sync eligible",
  userDeviceBound: "Device-bound",
  userCurrentPasskey: "Used to sign in",
  userPasskeyName: "Passkey name",
  userRename: "Rename",
  userRevoke: "Revoke",
  userRevokeHelp:
    "Verify with a different passkey. Revoking this passkey closes all sessions for your account.",
  userVerifySave: "Verify and save name",
  userVerifyRevoke: "Verify and revoke",
  userRevokeSaved: "Passkey revoked. Sign in with a remaining passkey.",
  userAdd: "Add a passkey",
  userCancel: "Cancel",
  userClose: "Close",
  userChangeRejected:
    "Use a passkey for this account to verify the change. To revoke a passkey, verify with a different one.",
  userAdministration: "User identity administration",
  userAdministrationHelp:
    "Manage personal identities for this installation. Each change requires fresh verification with an eligible administrator security key.",
  userAdminRequired:
    "Sign in with an eligible installation administrator security key to manage user identities.",
  userInvite: "Invite a user",
  userReissue: "Issue a new invitation",
  userStartRecovery: "Authorize recovery",
  userApprove: "Approve passkey",
  userSuspend: "Suspend account",
  userReactivate: "Reactivate account",
  userSuspendHelp:
    "Suspension closes this user's sessions, blocks sign-in and cancels open enrollment requests.",
  userReactivateHelp:
    "Reactivation lets this user sign in again using their current passkey.",
  userRecoveryHelp:
    "Use recovery after loss of every passkey. Approval replaces all existing passkeys and closes this user's sessions.",
  userDisplayName: "User display name",
  userFingerprintHelp:
    "Compare the request reference with the user's browser and enter the full fingerprint shown there.",
  userVerifyIdentityHelp:
    "Verify the person in person or through your established identity process using independent records. Access to an inbox alone does not establish identity.",
  userConfirmVerified: "I independently verified this person's identity.",
  userConfirmExact:
    "I verified the person and observed them create this passkey for this exact request.",
  userVerifyConfirm: "Verify and confirm",
  userRefresh: "Refresh list",
  userActionRejected:
    "SecPal could not apply this change. Check the account, request and fingerprint, then verify again.",
  userShareCode:
    "Deliver this code privately to the verified person. It is valid once for 15 minutes. A new code replaces the previous request for this action.",
  userHideCode: "Hide code",
  userActionSaved: "Change saved.",
  userNone: "No personal accounts yet.",
  userIdentityReference: "Identity reference {{id}}",
  userStateActive: "Active",
  userStatePending: "Awaiting activation",
  userStateSuspended: "Suspended",
  userInvitationRequest: "Invitation",
  userRecoveryRequest: "Recovery",
  userReady: "Ready for review",
  userWaiting: "Waiting for passkey",
  userExpires: "Expires {{time}}",
  userRecoveryBeforeReactivation:
    "Recover a passkey before reactivating this account.",
};

const de: Record<keyof typeof en, string> = {
  userAccept: "Einladung annehmen",
  userRecover: "Persönliches Konto wiederherstellen",
  userAccount: "Mein Konto",
  userLoading: "Benutzeridentität wird geprüft…",
  userHandoffHelp:
    "Geben Sie den Einmalcode ein, den Sie nach der persönlichen Identitätsprüfung durch die Installationsadministration vertraulich erhalten haben.",
  userOneTimeCode: "Einmalcode",
  userRedeem: "Mit Code fortfahren",
  userCodeExpired:
    "Der Code oder die Browserfreigabe ist ungültig oder abgelaufen. Bitten Sie die Installationsadministration um einen neuen Code.",
  userRegister: "Passkey erstellen",
  userRegisterHelp:
    "Verwenden Sie einen Passkey-Anbieter oder einen Sicherheitsschlüssel und folgen Sie den Anweisungen Ihres Browsers. Lassen Sie dieses Browserfenster geöffnet, bis Ihr Passkey aktiv ist.",
  userPasskeyRejected:
    "SecPal konnte diesen Passkey nicht registrieren. Versuchen Sie es mit einem unterstützten Passkey-Anbieter oder Sicherheitsschlüssel erneut.",
  userPasskeyCancelled:
    "Die Passkey-Abfrage wurde abgebrochen oder ist abgelaufen. Versuchen Sie es erneut, sobald Ihr Passkey verfügbar ist.",
  userAwaitApproval:
    "Ihr Passkey wartet auf Freigabe. Zeigen Sie die Antragsreferenz und den Fingerabdruck der Person, die Ihre Identität geprüft hat.",
  userRequestReference: "Antragsreferenz",
  userFingerprint: "Passkey-Fingerabdruck",
  userCopyFingerprint: "Fingerabdruck kopieren",
  userCopyCode: "Code kopieren",
  userCopied: "Kopiert",
  userPasskeyActive: "Ihr Passkey ist aktiv.",
  userRecoverySuspended:
    "Ihr neuer Passkey ist aktiv. Bitten Sie die Installationsadministration, Ihr gesperrtes Konto vor der Anmeldung zu entsperren.",
  userReturnToSignIn: "Zur Anmeldung",
  userAdditionExpired:
    "Die Freigabe zum Hinzufügen ist abgelaufen. Schließen Sie diesen Bereich und bestätigen Sie das Hinzufügen erneut.",
  userSignInRequired:
    "Melden Sie sich mit dem Passkey eines persönlichen Kontos an, um diese Seite zu öffnen.",
  userPasskeys: "Passkeys",
  userSecondPasskey:
    "Behalten Sie mindestens einen Passkey. Hinterlegen Sie einen unabhängigen zweiten Passkey, etwa auf einem separaten Sicherheitsschlüssel, damit Sie sich auch bei Ausfall Ihres primären Geräts oder Anbieters anmelden können.",
  userDefaultPasskey: "Passkey {{number}}",
  userSyncEligible: "Synchronisierbar",
  userDeviceBound: "Gerätegebunden",
  userCurrentPasskey: "Für diese Anmeldung verwendet",
  userPasskeyName: "Passkey-Name",
  userRename: "Umbenennen",
  userRevoke: "Widerrufen",
  userRevokeHelp:
    "Bestätigen Sie den Widerruf mit einem anderen Passkey. Der Widerruf beendet alle Sitzungen Ihres Kontos.",
  userVerifySave: "Bestätigen und Namen speichern",
  userVerifyRevoke: "Bestätigen und widerrufen",
  userRevokeSaved:
    "Der Passkey wurde widerrufen. Melden Sie sich mit einem verbleibenden Passkey an.",
  userAdd: "Passkey hinzufügen",
  userCancel: "Abbrechen",
  userClose: "Schließen",
  userChangeRejected:
    "Bestätigen Sie die Änderung mit einem Passkey dieses Kontos. Verwenden Sie für einen Widerruf einen anderen Passkey.",
  userAdministration: "Benutzeridentitäten verwalten",
  userAdministrationHelp:
    "Verwalten Sie persönliche Identitäten für diese Installation. Bestätigen Sie jede Änderung erneut mit einem berechtigten Administrator-Sicherheitsschlüssel.",
  userAdminRequired:
    "Melden Sie sich mit einem berechtigten Administrator-Sicherheitsschlüssel an, um Benutzeridentitäten zu verwalten.",
  userInvite: "Person einladen",
  userReissue: "Neue Einladung ausstellen",
  userStartRecovery: "Wiederherstellung autorisieren",
  userApprove: "Passkey freigeben",
  userSuspend: "Konto sperren",
  userReactivate: "Konto entsperren",
  userSuspendHelp:
    "Die Sperre beendet alle Sitzungen dieses Kontos, blockiert die Anmeldung und bricht offene Anträge ab.",
  userReactivateHelp:
    "Nach der Entsperrung kann sich die Person wieder mit ihrem aktuellen Passkey anmelden.",
  userRecoveryHelp:
    "Nutzen Sie die Wiederherstellung, wenn alle Passkeys verloren sind. Die Freigabe ersetzt alle bisherigen Passkeys und beendet die Sitzungen dieses Kontos.",
  userDisplayName: "Anzeigename",
  userFingerprintHelp:
    "Gleichen Sie die Antragsreferenz mit dem Browser der Person ab und geben Sie den dort angezeigten vollständigen Fingerabdruck ein.",
  userVerifyIdentityHelp:
    "Prüfen Sie die Identität persönlich oder über Ihr etabliertes Verfahren anhand unabhängiger Nachweise. Zugriff auf ein E-Mail-Postfach allein genügt nicht.",
  userConfirmVerified:
    "Ich habe die Identität dieser Person unabhängig geprüft.",
  userConfirmExact:
    "Ich habe die Identität geprüft und beobachtet, wie die Person den Passkey für genau diesen Antrag erstellt hat.",
  userVerifyConfirm: "Mit Sicherheitsschlüssel bestätigen",
  userRefresh: "Liste aktualisieren",
  userActionRejected:
    "SecPal konnte die Änderung nicht durchführen. Prüfen Sie Konto, Antrag und Fingerabdruck und bestätigen Sie erneut.",
  userShareCode:
    "Übergeben Sie den Code vertraulich an die überprüfte Person. Er ist 15 Minuten lang einmalig gültig. Ein neuer Code ersetzt den vorherigen Antrag für diese Aktion.",
  userHideCode: "Code ausblenden",
  userActionSaved: "Änderung gespeichert.",
  userNone: "Es gibt noch keine persönlichen Konten.",
  userIdentityReference: "Identitätsreferenz {{id}}",
  userStateActive: "Aktiv",
  userStatePending: "Aktivierung ausstehend",
  userStateSuspended: "Gesperrt",
  userInvitationRequest: "Einladung",
  userRecoveryRequest: "Wiederherstellung",
  userReady: "Bereit zur Prüfung",
  userWaiting: "Wartet auf Passkey",
  userExpires: "Läuft ab am {{time}}",
  userRecoveryBeforeReactivation:
    "Stellen Sie einen Passkey wieder her, bevor Sie das Konto entsperren.",
};

export const userIdentityTranslations = { en, de };
