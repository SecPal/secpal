import i18next from "i18next";
import { initReactI18next } from "react-i18next";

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
        signIn: "Sign in with a security key",
        signInHelp:
          "Connect one of your registered security keys and follow the browser prompts.",
        signInRejected:
          "SecPal could not sign you in with this key. Use a registered key and try again.",
        checkingAccess: "Checking access…",
        accessExpired:
          "Sign in with a registered security key to open this area.",
        administration: "Installation administration",
        authority: "You have access to identity setup for this installation.",
        signOut: "Sign out",
      },
    },
    de: {
      translation: {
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
        signIn: "Mit Sicherheitsschlüssel anmelden",
        signInHelp:
          "Schließen Sie einen Ihrer registrierten Sicherheitsschlüssel an und folgen Sie den Browserhinweisen.",
        signInRejected:
          "Die Anmeldung mit diesem Schlüssel ist fehlgeschlagen. Verwenden Sie einen registrierten Schlüssel und versuchen Sie es erneut.",
        checkingAccess: "Zugriff wird geprüft…",
        accessExpired:
          "Melden Sie sich mit einem registrierten Sicherheitsschlüssel an, um diesen Bereich zu öffnen.",
        administration: "Installationsverwaltung",
        authority:
          "Sie haben Zugriff auf die Identitätseinrichtung dieser Installation.",
        signOut: "Abmelden",
      },
    },
  },
});
