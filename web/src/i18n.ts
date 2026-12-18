// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

import i18next from "i18next";
import { initReactI18next } from "react-i18next";
import { dutyTranslations } from "./duty-translations";
import { guardTranslations } from "./guard-translations";
import { operationsTranslations } from "./operations-translations";
import { personnelTranslations } from "./personnel-translations";
import { tenantTranslations } from "./tenant-translations";
import { workBrowserTranslations } from "./work-browser-translations";
import { userIdentityTranslations } from "./user-identity-translations";

export const languages = ["en", "de"] as const;
export type Language = (typeof languages)[number];
const languageKey = "secpal-language";

export function isLanguage(value: string | null): value is Language {
  return languages.some((language) => language === value);
}

function preferredLanguage(): Language {
  try {
    const saved = localStorage.getItem(languageKey);
    if (isLanguage(saved)) return saved;
  } catch {
    // Browser settings can disable storage.
  }
  return navigator.languages.some((language) => language.split("-")[0] === "de")
    ? "de"
    : "en";
}

export const i18n = i18next.createInstance().use(initReactI18next);
i18n.on("languageChanged", (language) => {
  document.documentElement.lang = language;
  try {
    localStorage.setItem(languageKey, language);
  } catch {
    // The preference still applies for the current page.
  }
});

export const translations = i18n.init({
  lng: preferredLanguage(),
  fallbackLng: "en",
  interpolation: { escapeValue: false },
  resources: {
    en: {
      translation: {
        ...userIdentityTranslations.en,
        ...workBrowserTranslations.en,
        ...tenantTranslations.en,
        ...personnelTranslations.en,
        ...operationsTranslations.en,
        ...guardTranslations.en,
        ...dutyTranslations.en,
        language: "Language",
        theme: "Appearance",
        system: "System",
        light: "Light",
        dark: "Dark",
        title: "Installation",
        intro: "Set up identity or sign in to this SecPal installation.",
        status: "Identity setup",
        loading: "Checking installation status…",
        required: "Setup required",
        requiredDetail: "Access to SecPal requires identity setup.",
        complete: "Setup complete",
        completeDetail:
          "Identity setup has been recorded for this installation.",
        unavailable: "Status unavailable",
        unavailableDetail: "SecPal could not read the installation status.",
        retry: "Try again",
        notFound: "Page not found",
        home: "Go to installation",
        source: "Source code",
        checkingSetup: "Checking setup…",
        setupCode: "One-time setup code",
        setupCodeHelp:
          "Enter the one-time setup code from the person who operates this installation.",
        startSetup: "Start setup",
        setupExpired:
          "The code or setup session is invalid or has expired. Ask the installation operator for a new code.",
        registeredCount: "{{count}} of 2 security keys registered",
        firstAuthenticator:
          "Connect your first hardware security key. Follow the browser prompts to verify yourself on the key.",
        secondAuthenticator:
          "Disconnect the first key. Connect a separate hardware security key and follow the browser prompts.",
        registerFirst: "Register first security key",
        registerSecond: "Register second security key",
        awaitActivation:
          "Keep both keys available. Ask the installation operator to confirm that you used two separate keys and activate the administrator.",
        setupTransaction: "Setup reference {{id}}",
        authenticatorRejected:
          "SecPal could not accept this security key. Use a supported hardware security key and allow the browser to identify it.",
        authenticatorCancelled:
          "The browser prompt was cancelled or timed out. Connect the security key and try again.",
        identityChanged:
          "Setup or sign-in has changed. Check the current installation status and try again.",
        identityBusy: "Too many attempts. Wait a minute and try again.",
        identityFailed: "SecPal could not complete this action. Try again.",
        identityUnavailable:
          "Identity services are unavailable for this installation.",
        passkeysUnsupported:
          "Use a current browser with security key support over HTTPS.",
        signIn: "Sign in with a passkey",
        signInHelp:
          "Choose a registered passkey or connect a security key and follow the browser prompts.",
        signInRejected:
          "Sign-in failed. Choose an active passkey for this installation and try again.",
        checkingAccess: "Checking access…",
        accessExpired:
          "Sign in with a registered security key to open this area.",
        administration: "Installation administration",
        authority: "You have access to identity setup for this installation.",
        signOut: "Sign out",
        securityKeys: "Security keys",
        unnamedKey: "Unnamed security key",
        assuranceMet:
          "Administrator assurance is active. {{count}} eligible security keys.",
        assuranceMissing:
          "Administration requires two eligible, physically separate security keys. If you have lost a key or access has stopped working, open administrator recovery and contact the installation operator.",
        replacementHelp:
          "For a planned replacement, add and activate the new key before revoking the old one. Revoke a lost key promptly.",
        addKey: "Add security key",
        renameKey: "Rename key",
        revokeKey: "Revoke key",
        keyLabel: "Security key name",
        keyRevoked: "Revoked",
        keyEligible: "Eligible",
        keyRestricted: "Restricted by FIDO policy",
        currentKey: "Used for this sign-in",
        modelId: "Verified authenticator model ID {{id}}",
        keyReference: "Key reference {{id}}",
        registeredAt: "Registered {{date}}",
        revokedAt: "Revoked {{date}}",
        revokeQuorumHelp:
          "Use a different eligible key to revoke this key. This ends all administrator sessions and leaves one eligible key. The installation operator must authorize recovery before you can administer the installation again.",
        revokeHelp:
          "Use a different eligible key to revoke this key. Revocation is permanent and ends all administrator sessions.",
        verifyWithKey: "Verify with security key",
        freshProofRejected:
          "Use an eligible security key to confirm this change. For revocation, use a different key from the one you selected.",
        recoverAccess: "Administrator recovery",
        checkingRecovery: "Checking recovery status…",
        recoveryHelp:
          "Contact your installation operator. After verifying your identity independently, the operator can authorize recovery and give you a one-time code.",
        recoveryCode: "One-time recovery code",
        startRecovery: "Start recovery",
        recoveryExpired:
          "The authorization is unavailable, expired or already used. Contact your installation operator to continue.",
        recoveryReference: "Recovery reference {{id}}",
        recoveryCount:
          "{{count}} of {{total}} new security keys awaiting activation",
        recoveryAwaitingApproval:
          "Compare the reference and approval fingerprint below with your installation operator. The operator verifies the hardware and activates the registered keys locally.",
        copyApproval: "Copy approval fingerprint",
        approvalCopied: "Fingerprint copied",
        survivorHelp:
          "Connect your remaining eligible security key to verify it for this recovery.",
        verifyRemainingKey: "Verify remaining security key",
        newIndependentKey:
          "Disconnect the key you just verified. Connect a physically separate hardware security key and allow the browser to provide attestation if prompted.",
        registerRecoveryKey: "Register new security key",
        recoveryActivated:
          "The administrator's new security keys are active. Sign in with an eligible key.",
        useAnotherCode: "Use another code",
        revocationSaved:
          "The key was revoked and all administrator sessions were closed.",
      },
    },
    de: {
      translation: {
        ...userIdentityTranslations.de,
        ...workBrowserTranslations.de,
        ...tenantTranslations.de,
        ...personnelTranslations.de,
        ...operationsTranslations.de,
        ...guardTranslations.de,
        ...dutyTranslations.de,
        language: "Sprache",
        theme: "Darstellung",
        system: "System",
        light: "Hell",
        dark: "Dunkel",
        title: "Installation",
        intro:
          "Richten Sie die Identität ein oder melden Sie sich bei dieser SecPal-Installation an.",
        status: "Identitätseinrichtung",
        loading: "Installationsstatus wird geprüft…",
        required: "Einrichtung erforderlich",
        requiredDetail:
          "Für den Zugang zu SecPal muss die Identitätseinrichtung abgeschlossen sein.",
        complete: "Einrichtung abgeschlossen",
        completeDetail:
          "Die Identitätseinrichtung wurde für diese Installation erfasst.",
        unavailable: "Status nicht verfügbar",
        unavailableDetail:
          "SecPal konnte den Installationsstatus nicht abrufen.",
        retry: "Erneut versuchen",
        notFound: "Seite nicht gefunden",
        home: "Zur Installation",
        source: "Quellcode",
        checkingSetup: "Einrichtung wird geprüft…",
        setupCode: "Einmaliger Einrichtungscode",
        setupCodeHelp:
          "Geben Sie den einmaligen Einrichtungscode ein, den Sie vom Betrieb dieser Installation erhalten haben.",
        startSetup: "Einrichtung beginnen",
        setupExpired:
          "Der Code oder die Einrichtungssitzung ist ungültig oder abgelaufen. Fordern Sie beim Betrieb einen neuen Code an.",
        registeredCount: "{{count}} von 2 Sicherheitsschlüsseln registriert",
        firstAuthenticator:
          "Schließen Sie Ihren ersten Hardware-Sicherheitsschlüssel an. Folgen Sie den Browserhinweisen, um sich am Schlüssel zu verifizieren.",
        secondAuthenticator:
          "Trennen Sie den ersten Schlüssel. Schließen Sie einen separaten Hardware-Sicherheitsschlüssel an und folgen Sie den Browserhinweisen.",
        registerFirst: "Ersten Sicherheitsschlüssel registrieren",
        registerSecond: "Zweiten Sicherheitsschlüssel registrieren",
        awaitActivation:
          "Halten Sie beide Schlüssel bereit. Bitten Sie den Betrieb, die Verwendung zweier getrennter Schlüssel zu bestätigen und die Administratoridentität zu aktivieren.",
        setupTransaction: "Einrichtungsvorgang {{id}}",
        authenticatorRejected:
          "SecPal konnte diesen Sicherheitsschlüssel nicht akzeptieren. Verwenden Sie einen unterstützten Hardware-Sicherheitsschlüssel und erlauben Sie dem Browser, ihn zu identifizieren.",
        authenticatorCancelled:
          "Die Browserabfrage wurde abgebrochen oder ist abgelaufen. Schließen Sie den Sicherheitsschlüssel an und versuchen Sie es erneut.",
        identityChanged:
          "Der Einrichtungs- oder Anmeldestatus hat sich geändert. Prüfen Sie den Installationsstatus und versuchen Sie es erneut.",
        identityBusy:
          "Zu viele Versuche. Warten Sie eine Minute und versuchen Sie es erneut.",
        identityFailed:
          "SecPal konnte die Aktion nicht abschließen. Versuchen Sie es erneut.",
        identityUnavailable:
          "Die Identitätsfunktionen sind für diese Installation derzeit nicht verfügbar.",
        passkeysUnsupported:
          "Verwenden Sie einen aktuellen Browser mit Unterstützung für Sicherheitsschlüssel über HTTPS.",
        signIn: "Mit Passkey anmelden",
        signInHelp:
          "Wählen Sie einen registrierten Passkey oder schließen Sie einen Sicherheitsschlüssel an. Folgen Sie den Hinweisen Ihres Browsers.",
        signInRejected:
          "Die Anmeldung ist fehlgeschlagen. Wählen Sie einen aktiven Passkey für diese Installation und versuchen Sie es erneut.",
        checkingAccess: "Zugriff wird geprüft…",
        accessExpired:
          "Melden Sie sich mit einem registrierten Sicherheitsschlüssel an, um diesen Bereich zu öffnen.",
        administration: "Installationsverwaltung",
        authority:
          "Sie haben Zugriff auf die Identitätseinrichtung dieser Installation.",
        signOut: "Abmelden",
        securityKeys: "Sicherheitsschlüssel",
        unnamedKey: "Unbenannter Sicherheitsschlüssel",
        assuranceMet:
          "Der Sicherheitsstatus für die Administration ist erfüllt. {{count}} geeignete Sicherheitsschlüssel.",
        assuranceMissing:
          "Für die Administration sind zwei geeignete, physisch getrennte Sicherheitsschlüssel erforderlich. Wenn ein Schlüssel verloren ging oder der Zugang nicht mehr funktioniert, öffnen Sie die Wiederherstellung und wenden Sie sich an den Installationsbetrieb.",
        replacementHelp:
          "Aktivieren Sie beim geplanten Austausch zuerst den neuen Schlüssel. Widerrufen Sie einen verlorenen Schlüssel umgehend.",
        addKey: "Sicherheitsschlüssel hinzufügen",
        renameKey: "Schlüssel umbenennen",
        revokeKey: "Schlüssel widerrufen",
        keyLabel: "Name des Sicherheitsschlüssels",
        keyRevoked: "Widerrufen",
        keyEligible: "Geeignet",
        keyRestricted: "Durch FIDO-Richtlinie eingeschränkt",
        currentKey: "Für diese Anmeldung verwendet",
        modelId: "Verifizierte Authentifikatormodell-ID {{id}}",
        keyReference: "Schlüsselreferenz {{id}}",
        registeredAt: "Registriert am {{date}}",
        revokedAt: "Widerrufen am {{date}}",
        revokeQuorumHelp:
          "Verwenden Sie einen anderen geeigneten Schlüssel für den Widerruf. Alle Administratorsitzungen werden beendet und ein geeigneter Schlüssel bleibt übrig. Für die erneute Administration muss der Installationsbetrieb die Wiederherstellung autorisieren.",
        revokeHelp:
          "Verwenden Sie einen anderen geeigneten Schlüssel für den Widerruf. Der Widerruf ist dauerhaft und beendet alle Administratorsitzungen.",
        verifyWithKey: "Mit Sicherheitsschlüssel bestätigen",
        freshProofRejected:
          "Bestätigen Sie die Änderung mit einem geeigneten Sicherheitsschlüssel. Verwenden Sie für den Widerruf einen anderen als den ausgewählten Schlüssel.",
        recoverAccess: "Administratorzugang wiederherstellen",
        checkingRecovery: "Wiederherstellungsstatus wird geprüft…",
        recoveryHelp:
          "Wenden Sie sich an den Installationsbetrieb. Nach unabhängiger Prüfung Ihrer Identität kann der Betrieb die Wiederherstellung autorisieren und Ihnen einen Einmalcode geben.",
        recoveryCode: "Einmalcode für die Wiederherstellung",
        startRecovery: "Wiederherstellung beginnen",
        recoveryExpired:
          "Die Autorisierung ist nicht verfügbar, abgelaufen oder bereits verwendet. Wenden Sie sich an den Installationsbetrieb.",
        recoveryReference: "Wiederherstellungsvorgang {{id}}",
        recoveryCount:
          "{{count}} von {{total}} neuen Sicherheitsschlüsseln für die Freigabe erfasst",
        recoveryAwaitingApproval:
          "Vergleichen Sie Vorgangsnummer und Freigabe-Fingerabdruck mit dem Installationsbetrieb. Der Betrieb prüft die Hardware und aktiviert die registrierten Schlüssel vor Ort.",
        copyApproval: "Freigabe-Fingerabdruck kopieren",
        approvalCopied: "Fingerabdruck kopiert",
        survivorHelp:
          "Schließen Sie Ihren verbleibenden geeigneten Sicherheitsschlüssel an und bestätigen Sie ihn für diese Wiederherstellung.",
        verifyRemainingKey: "Verbleibenden Sicherheitsschlüssel bestätigen",
        newIndependentKey:
          "Trennen Sie den bestätigten Schlüssel. Schließen Sie einen physisch getrennten Hardware-Sicherheitsschlüssel an und erlauben Sie auf Nachfrage des Browsers die Attestierung.",
        registerRecoveryKey: "Neuen Sicherheitsschlüssel registrieren",
        recoveryActivated:
          "Die neuen Sicherheitsschlüssel des Administrators sind aktiv. Melden Sie sich mit einem geeigneten Schlüssel an.",
        useAnotherCode: "Anderen Code verwenden",
        revocationSaved:
          "Der Schlüssel wurde widerrufen und alle Administratorsitzungen wurden beendet.",
      },
    },
  },
});
