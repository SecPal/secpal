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
        intro: "Check the identity setup status for this SecPal installation.",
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
          "Prüfen Sie den Stand der Identitätseinrichtung für diese SecPal-Installation.",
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
      },
    },
  },
});
