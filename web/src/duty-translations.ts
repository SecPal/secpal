// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

export const dutyTranslations = {
  de: {
    lifeCustody: "Zurückgehaltenes Original",
    lifeReviewed: "Die Aufbewahrungsfrist läuft ab der dokumentierten Klärung.",
    lifeReviewPending:
      "Klärung ausstehend. Die Frist hat noch nicht begonnen. Löschung gesperrt.",
    eraseCustody:
      "Das zurückgehaltene Original, seine Fotos und die Klärungsunterlagen werden endgültig gelöscht. Die Erklärung bleibt von der Annahme ausgeschlossen.",
    holdCustody:
      "Die Sperre schützt das zurückgehaltene Original mit Fotos und Klärungsunterlagen bis zur ausdrücklichen Aufhebung.",
    lifeVersion: "Letzter Stand · Fassung {{number}}",
    life_active: "Wirksamer Hinweis. Löschung gesperrt bis mindestens",
    life_indefinite:
      "Unbefristeter Hinweis. Löschung bis zur Rücknahme oder Ablösung gesperrt.",
    life_expired: "Hinweis abgelaufen am",
    life_withdrawn: "Hinweis zurückgenommen am",
    lifeNotStarted: "Aufbewahrungsfrist noch nicht begonnen",
    lifeHeld:
      "Löschsperre für die gesamte Folge aktiv. Nur eine ausdrückliche Aufhebung beendet sie.",
    lifeReceipt: "Die Empfangsbestätigung steht aus. Löschung gesperrt.",
    lifeStock: "Bestandsbezug noch nicht nachgewiesen. Löschung gesperrt.",
    lifeAuthority:
      "Die aktuelle Berechtigung für den Löschauftrag ist nicht nachgewiesen. Ausführung gesperrt.",
    erasePending: "Folgeauftrag offen. Vor der Löschung klären.",
    eraseRequested:
      "Löschung beauftragt. Unabhängige Prüfung und Ausführung stehen aus.",
    eraseScope:
      "Der Auftrag umfasst das Original mit Änderungen, Anhängen und Folgenachweisen. Bei Ausführung werden die Inhalte unwiderruflich gelöscht. Zugehörige Bestandsbewegungen und Wachbucheinträge bleiben bestehen.",
    eraseRequest: "Löschung prüfen",
    eraseConfirm: "Löschung verbindlich beauftragen",
    photoPeriodHelp:
      "Fotos können vor dem Beleg gelöscht werden. Ihre Frist darf die Frist der Erklärung nicht überschreiten. Die fest mit dem Beleg verbundenen Nachweise und Folgeverweise bleiben bis zum Ende der längsten zugehörigen Frist erhalten.",
    photoPeriodConflict:
      "Die Fotofrist überschreitet die Frist der Erklärung. Verkürze zuerst die Fotofrist oder verlängere die Frist der Erklärung. Prüfe auch geerbte Regeln.",
    erasePhotosOnly: "Löschumfang · nur Originalfotos",
    erasePhotoRequest: "Fotolöschung prüfen",
    erasePhotoConfirm: "Nur Fotos löschen lassen",
    erasePhotoScope:
      "Nur die zugehörigen Originalfotos werden unwiderruflich gelöscht. Die Erklärung, das Verzeichnis der ursprünglichen Fotos und die Folgenachweise bleiben erhalten.",
    dutyPhotosErased: "Originalfotos nach Fristablauf gelöscht",

    heldServer: "Vom Server nicht angenommen",
    heldAccepted:
      "Ursprüngliche Entscheidung der Dienstkraft · Dienst übernommen",
    heldRefused:
      "Ursprüngliche Entscheidung der Dienstkraft · Dienstübernahme verweigert",
    periodTitle: "Aufbewahrung und Löschsperren",
    periodHelp:
      "Ohne Auswahl des Unternehmens gilt die Änderung für das gesamte Objekt. Ein Tag entspricht 24 Stunden. Fristbeginn ist der letzte zugehörige Serverbeleg, bei Hinweisen frühestens das Ende der Gültigkeit.",
    periodPurpose: "Zweck",
    periodCompany: "Unternehmensweit",
    periodSite: "Objekt",
    periodDays: "Aufbewahrung in Tagen (1–36500)",
    periodInherit: "Übergeordnete Regel verwenden",
    periodApply: "Frist anwenden",
    periodStart: "Fristbeginn",
    periodVersion: "{{scope}} · {{purpose}} · Fassung {{version}} · {{days}}",
    periodMissing: "Keine wirksame Frist",
    periodConflict:
      "Abweichende Objekt- und Zweckregeln benötigen zuerst eine kombinierte Regel für den Zweck am Objekt.",
    period_all: "Alle Dienstzwecke",
    period_declaration: "Diensterklärung",
    period_notice: "Diensthinweis",
    period_photo: "Dienstfoto",
    period_report: "Dienstmeldung",
    period_movement: "Bewegungsbezug",
    period_proof: "Dienstnachweis",
    holdPlace: "Löschsperre einrichten",
    holdRelease: "Löschsperre aufheben",
    holdPlaced: "Löschsperre eingerichtet",
    holdReleased: "Löschsperre aufgehoben",
    holdReview: "Wiedervorlage",
    holdDays: "Wiedervorlage in Tagen (1–36500)",
    holdScope:
      "Die Sperre umfasst das Original mit Ergänzungen, Berichtigungen, Anhängen und Folgenachweisen. Sie gilt bis zur begründeten Aufhebung. Der Termin dient der Wiedervorlage.",
    holdConfirm: "Löschsperre bestätigen",
    holdConfirmRelease: "Aufhebung bestätigen",
    heldTitle: "Zurückgehaltene Offline-Erklärungen klären",
    heldBoundary:
      "Diese Originale wurden nicht angenommen. Die Klärung dokumentiert die Entscheidung. Sie löst keine Buchung, Meldung oder neue Prüfung aus.",
    heldNone:
      "Keine zurückgehaltenen Erklärungen zur Fremdprüfung in diesem Bereich.",
    heldClock: "Erfassungszeit unsicher",
    heldExpired: "Freigabe abgelaufen",
    heldAuthority: "Berechtigung nicht mehr nachweisbar",
    heldUntil: "Freigabe bis",
    heldReceived: "Zur Verwahrung eingegangen",
    heldReference: "Prüfsumme des Originals (SHA-256)",
    heldDecision: "Ergebnis der Klärung",
    heldExclude: "Original von der Annahme ausschließen",
    heldRecheck: "Neue Prüfung vor Ort erforderlich",
    heldSave: "Klärung verbindlich festhalten",
    dutyLocalMovement: "Lokal ausstehend",
    dutyBookingAwait:
      "Der Wachbucheintrag zur Bewegung muss nach dem Abgleich zugeordnet werden. Es entsteht kein zweiter Eintrag.",
    dutyMatch: "Bewegungsbeleg zuordnen · {{point}}",
    dutyMatched: "Bewegungsbeleg zugeordnet",
    dutyBooking: "Bereits gebuchte Bestandsbewegung für {{name}}",
    dutyBookingNew: "Eigenständiger Sachverhalt",
    dutyBookingGone: "Bezug nicht mehr aktuell. Bitte neu zuordnen oder lösen.",
    dutyBookingLinked:
      "Vorhandener Wachbucheintrag zur Bewegung. Keine zweite Buchung",
    dutyStockChanges: "Geänderter Sollbestand",
    dutyObservationsChanged: "Vorläufige Beobachtungen erneut prüfen",
    dutyTaskScope: "Dienstbereich für offene Aufgaben",
    dutyTaskCurrent: "Aktueller Dienstbereich",
    dutyTaskSite: "Frühere objektweite Aufgaben ohne Buch",
    dutyTaskArchive: "Archiviertes Buch · {{name}}",
    dutyTaskIndependent:
      "Die Auswahl gilt nur für die Aufgaben. Eine neue Erklärung bezieht sich auf den aktuellen Dienstbereich.",
    reportProof: "Versand- und Empfangsnachweise",
    reportCancelled:
      "Erklärung storniert. Bereits ausgeführte Folgen bleiben bestehen.",
    reportUnstaffed:
      "Für eine ausstehende Dienstmeldung in diesem Dienstbereich fehlt eine versandberechtigte Person.",
    reportConfigure: "Dienstmeldung bei neuer Abweichung an Punkt {{number}}",
    reportNone: "Keine Meldung",
    reportSuggested: "Meldung vorschlagen",
    reportRequired: "Verbindliche Meldung",
    reportPurpose: "Meldezweck an Punkt {{number}}",
    reportTimeCritical: "Punkt {{number}} ist zeitkritisch",
    reportUrgent:
      "Jetzt den betrieblichen Sofortweg nutzen. Nicht auf die Zustellung warten.",
    reportOptIn: "Meldung für {{name}} anlegen",
    reportProtected:
      "Diese Vorlage erfordert die Berechtigung für Meldezuständigkeiten.",
    reportIntent:
      "Bei Bestätigung wird die Meldung auch bei Verweigerung angelegt. Nach Versand sehen berechtigte Empfänger am Objekt Punkt und Beobachtung.",
    reportDeclined: "Es entsteht keine Meldung.",
    reportCreated: "Meldung bei Bestätigung angelegt. Versand war offen.",
    reportOffline:
      "Meldung bleibt offline ausstehend. Berechtigte Empfänger am Objekt erhalten Punkt und Beobachtung erst nach Abgleich und Versand.",
    reportNoSender: "Für den Versand fehlt eine berechtigte Person.",
    reportNoRecipient: "Es fehlt ein berechtigter Empfänger.",
    reportOutgoing: "Ausstehende Dienstmeldungen",
    reportIncoming: "Posteingang für Dienstmeldungen",
    reportSend: "An den Objektposteingang übermitteln",
    reportConfirm: "Empfang bestätigen",
    reportError:
      "Vorgang ungeklärt. Stand aktualisieren oder erneut versuchen.",
    reportPending: "Versand ausstehend",
    reportFailed: "Versand fehlgeschlagen. Noch nicht zugestellt.",
    reportDelivered: "Im Objektposteingang. Empfang unbestätigt.",
    reportAcknowledged: "Empfang bestätigt",
    reportCreatedAt: "Meldung angelegt",
    reportCurrent: "Aktueller Meldestand",
    dutySummary: "Prüfzusammenfassung",
    dutyOverview: "Überblick zur Erklärung",
    dutyImmediate: "Zeitkritisch. Jetzt den betrieblichen Sofortweg nutzen.",
    dutyAreaSummary: "Bereich",
    dutyAwaitSync:
      "Beim Bestätigen zunächst nur auf diesem Gerät gespeichert. Serverbestätigung erst nach Abgleich.",
    dutyRequirementsOpen:
      "Pflichten offen. Die Erklärung dokumentiert den tatsächlichen Stand.",
    dutyPhotosUnavailable:
      "In dieser Offline-Ansicht können keine Fotos aufgenommen werden.",
    checkPhotoUnavailable:
      "Pflichtfoto fehlt. Die Aufnahme ist hier offline nicht verfügbar.",
    reportCoverageUnknown:
      "Versandzuständigkeit und Empfangsberechtigung sind offline nicht überprüfbar.",
    dutyCheckSummary:
      "Checkliste · Punkte {{total}} · Pflichtpunkte offen {{missing}} / {{required}} · Optionale Punkte ungeprüft {{optional}} · Fehlende Pflichtfotos {{photos}} · Abweichungen {{defects}}",
    dutyStockUndetermined:
      "Bestand · Pflichtumfang bis zum Bestandsabgleich ungeklärt · Sicher offene Prüfungen {{missing}} · Eigene Beobachtungen {{observations}} · Positionen mit Klärungsbedarf {{open}}",
    dutyAssessmentMissing:
      "Nachbewertung des Bestands offline nicht verfügbar.",
    dutyAssessmentChanged:
      "Bestand neu bewerten. Der ursprüngliche Sollstand bleibt erhalten.",
    dutyAssessmentStable:
      "Zum Datenstand kein neuer Hinweis zur Bestandsprüfung.",
    dutyStockSummary:
      "Bestand · Pflichtprüfungen offen {{missing}} / {{total}} · Eigene Beobachtungen {{observations}} · Positionen mit Klärungsbedarf {{open}}",
    dutyFollowSummary:
      "Vorgesehen · Neue Einträge {{entries}} · Neue Sachverhalte {{matters}} · Meldungen {{reports}}",
    journalUncovered:
      "Für eine ausstehende Nachbuchung in diesem Dienstbereich fehlt eine berechtigte zuständige Person.",
    journalUnstaffed:
      "Für diese Wachbuchfolge fehlt eine zuständige Person mit den erforderlichen Rechten.",
    journalTasks: "Ausstehende Wachbuchfolgen am Objekt",
    journalBlocked:
      "Das ursprüngliche Ziel ist nicht verfügbar. Buch, Vorlage und Fristregel prüfen.",
    checkList: "Prüfpunkte",
    journalConfigure: "Wachbuchfolge bei neuer Abweichung an Punkt {{number}}",
    journalNone: "Keine automatische Buchung",
    journalMissing:
      "Vorlage geändert oder nicht verfügbar. Bitte neu auswählen.",
    journalEntry: "Wachbucheintrag",
    journalMatter: "Wachbucheintrag mit offenem Sachverhalt",
    journalExisting: "Bestehender Bezug. Keine neue Buchung.",
    journalDone: "Bei Abschluss im Wachbuch erfasst.",
    journalWaiting: "Bei Abschluss noch offen.",
    journalLater: "Später im Wachbuch erfasst",
    journalFields:
      "Im gemeinsamen Wachbuch erscheinen Punkt und Beobachtung. Persönliche Notiz und Fotos bleiben beim Beleg.",
    journalReady: "Wird bei Bestätigung auch im Fall der Verweigerung erfasst.",
    journalUnavailable:
      "Berechtigung oder gültiges Ziel fehlt. Buchung bleibt offen.",
    journalOffline:
      "Offline bleibt die Buchung offen. Nach der Synchronisation im Beleg ausführen.",
    journalPost: "Im Wachbuch erfassen · {{point}}",
    journalError:
      "Buchung nicht bestätigt. Berechtigung und Ziel prüfen und erneut versuchen.",
    checkCompany: "Unternehmensstandard",
    checkDirect: "Abweichende Liste für diesen Bereich",
    checkRevision: "Fassung",
    checkIncomplete: "Prüfung unvollständig",
    checkExceptions: "Abweichungen",
    checkSafety:
      "Die Erklärung ist keine Sicherheitsfreigabe. Bei Dringlichkeit sofort den betrieblichen Meldeweg nutzen.",
    checkScope: "Gemeinsam als in Ordnung bestätigen",
    checkGroup: "Gruppe bestätigen",
    checkGrouped: "Gemeinsam bestätigt",
    checkSingle: "Einzeln prüfen",
    checkRequired: "Pflichtprüfung",
    checkResult: "Ergebnis für {{name}}",
    checkObservation: "Beobachtung oder Grund bei {{name}}",
    checkReassess: "Prüfpunkt geändert. Bisherige Angabe erneut prüfen.",
    checkRemoved: "Prüfpunkt entfallen. Bisherige Angabe prüfen und verwerfen.",
    checkPhotoRetained: "Beim Verwerfen bleibt das Foto als Anhang erhalten.",
    checkKeep: "Beobachtung für {{name}} weiterbearbeiten",
    checkReset: "Angabe zu {{name}} verwerfen",
    checkAction: "Vorgehen bei Abweichung",
    checkKnownAtPoint: "Hier bereits gemeldet und noch offen",
    checkContinue: "Fortbestehen dokumentieren",
    checkKnown: "Bekannter offener Sachverhalt",
    checkNew: "Ohne Bezug zu einem offenen Sachverhalt",
    checkSourceGone: "Sachverhalt erneut zuordnen oder Bezug aufheben.",
    checkPhoto: "Foto zuordnen",
    checkPhotoN: "Foto {{number}}",
    checkUnassigned: "Kein Foto zugeordnet",
    checkPhotoMissing:
      "Pflichtfoto fehlt. Unter Fotobelege hinzufügen und hier zuordnen.",
    checkPending: "Noch nicht geprüft",
    checkOk: "In Ordnung",
    checkException: "Abweichung",
    checkSkipped: "Nicht geprüft",
    checkNa: "Nicht anwendbar",
    checkConfigure: "Checkliste einrichten",
    checkInherit: "Wieder den aktuellen Unternehmensstandard verwenden",
    checkFunctions: "Funktionsprüfung bei Dienstübernahme",
    checkFunctionHelp:
      "Je verwahrter Einheit der gewählten Art einzeln prüfen. Ausgabe und Empfang bleiben eigene Vorgänge.",
    checkRadio: "Funkgeräte",
    checkEquipment: "Sonstige Betriebsmittel",
    checkKey: "Einzelschlüssel",
    checkSet: "Schlüsselsätze",
    checkEmpty:
      "Ohne Prüfpunkte und Funktionspflichten bleibt diese Dienstvorlage leer.",
    checkName: "Prüfpunkt {{number}}",
    checkMayGroup: "Sammelbestätigung zulassen",
    checkMayNa: "Nicht anwendbar zulassen",
    checkMustPhoto: "Foto bei Abweichung erforderlich",
    checkRemove: "Prüfpunkt entfernen",
    checkAdd: "Prüfpunkt hinzufügen",
    checkChanged:
      "Die Vorlage hat sich geändert. Aktuelle Fassung erneut öffnen.",
    checkSaveFailed:
      "Speichern fehlgeschlagen. Berechtigung und eindeutige Namen prüfen.",
    checkSave: "Fassung aktivieren",
    dutyProvisional:
      "Vorläufige Beobachtungen auf diesem Gerät · bei Erklärung noch ohne Serverbestätigung",
    dutyShare:
      "Meinen gesamten Text (maximal 500 Zeichen) bis zum Übertragungsversuch für Berechtigte in diesem Bereich auf diesem Gerät freigeben. Der Text kann in ihren Beleg eingehen. Keine vertraulichen Angaben.",
    dutyShared: "Text für die lokale Weitergabe freigegeben",
    dutyPhotos: "Fotobelege",
    dutyShowPhoto: "Foto {{number}} anzeigen",
    dutyPhotoLimits:
      "Bis zu drei JPEG-Fotos, höchstens 4 MiB pro Foto und 8 MiB insgesamt. Keine Standortmetadaten.",
    dutyPhotoInvalid:
      "Die Fotos konnten nicht angenommen werden. Bitte Originale und Format prüfen.",
    dutySwitch: "Persönlich offline anmelden und Entwurf weiterbearbeiten",
    dutySwitchFailed:
      "Der Entwurf konnte nicht übernommen werden. Persönliche Offline-Berechtigung, Objekt und Bereich müssen übereinstimmen.",
    dutyUncertain:
      "Der Versand ist ungeklärt. Nach Wiederverbindung denselben Vorgang prüfen. Nicht erneut offline erklären.",
    dutyServerTime: "Serverannahme",
    dutyCapture: "Offline erfasst im Zeitintervall",
    dutyOutdatedNotices:
      "Die Hinweise können seit der Übertragung geändert oder zurückgenommen worden sein. Es gilt nur der angezeigte Datenstand. Vor einer Berichtigung oder Rücknahme online aktualisieren.",
    dutyRecordedOutdated:
      "Bei der Erfassung war die Gültigkeit der vorbereiteten Hinweise nach einer Übertragung ungeklärt.",
    dutyPrepared: "Offline-Datenstand",
    dutyLimit:
      "Für diesen Bereich sind die Daten zu umfangreich. Dienstübernahme online durchführen.",
    dutyOffline:
      "Nur der vorbereitete Stand ist verfügbar. Neuere Änderungen und ausstehende Vorgänge können fehlen.",
    dutyLocal:
      "Persönlich auf diesem Gerät gespeichert. Serverbestätigung steht aus.",
    dutyTakenOver: "Dienst übernommen",
    dutyTakeoverRefused: "Dienstübernahme verweigert",
    dutyQueue: "Meine ausstehenden Dienstvorgänge",
    dutyReportOrders: "Mit dieser Erklärung beauftragte Meldungen · {{count}}",
    dutyReportLimit: "Dieser Beleg bestätigt weder Versand noch Empfang.",
    dutyStored:
      "Persönlich auf diesem Gerät gespeichert. Serverstatus online im Verlauf prüfen.",
    dutyCustody: "Meine verwahrten Dienstvorgänge",
    dutyCustodyStatus:
      "Beim Server zur Klärung eingegangen. Der aktuelle Klärungsstand ist hier nicht verfügbar.",
    dutyChangeBlocked:
      "Weitere Änderungen an diesem Beleg sind auf diesem Gerät offline gesperrt.",
    dutyRejected:
      "Übertragung gesperrt. Original bleibt geschützt. Klärung erforderlich.",
    dutyHeld: "Die Übertragung benötigt Klärung.",
    dutyStorage:
      "Keine lokale Bestätigung. Speicherung prüfen und denselben Vorgang wiederholen.",
    dutyStockUnavailable:
      "Für diese Ansicht ist kein Bestandsabgleich verfügbar.",
    dutyHistoryUnavailable:
      "Für diese Ansicht ist keine Neubewertung aus dem Bestandsverlauf verfügbar.",
    dutySiteWide: "Gesamtes Objekt",
    dutyOriginal: "Ursprüngliche Erklärung",
    dutyOriginalBrief: "Lage bei der ursprünglichen Erklärung",
    dutyRecordedNotices: "Damals gültige Hinweise",
    dutyRightEnded:
      "Die Berechtigung für diesen Entwurf ist abgelaufen. Verwirf den Entwurf, um eine andere Aktion zu wählen.",
    dutyPreparedNotices: "Hinweise im vorbereiteten Stand",
    dutyLocalChanges: "Vorläufig auf diesem Gerät · ohne Serverbestätigung",
    dutyDisputed: "Die Gültigkeit des obigen Hinweises ist ungeklärt.",
    dutyCompeting: "Konkurrierende Änderungen. Die Reihenfolge ist ungeklärt.",
    dutyLocalNew: "Neuer Hinweis",
    dutyLocalCorrection: "Berichtigung",
    dutyLocalWithdrawal: "Rücknahme",
    dutyLocalElapsed:
      "Berichtigung nicht mehr sicher gültig. Der frühere Stand bleibt ungeklärt.",
    dutyActive: "Aktuelle Übergabehinweise",
    dutyNew: "Hinweis erstellen",
    dutyConfirmNotice: "Hinweisänderung bestätigen",
    dutyCheckNotice: "Hinweis prüfen",
    dutyOfflineMinutes: "Gültigkeit ab Erfassung in Minuten (optional)",
    dutyOfflineNotice:
      "Berechtigte sehen die Änderung auf diesem Gerät vorläufig. Sie wird nach Serverprüfung wirksam. Die Gültigkeit läuft ab der frühesten möglichen Erfassung. Der Grund bleibt persönlich.",
    dutyNoticeStored: "Hinweis erfasst",
    dutyWithdrawalStored: "Rücknahme erfasst",
    dutyTargetChanged: "Bereich, Beleg oder Hinweis inzwischen geändert",
    dutyReplace: "Hinweis berichtigen",
    dutyWithdraw: "Hinweis zurücknehmen",
    dutyNotice: "Hinweis",
    dutyWithdrawn: "Hinweis zurückgenommen",
    dutyMinutes: "Gültigkeit in Minuten ab Bestätigung (optional)",
    dutyUntil: "Gültig bis",
    dutyCorrect: "Berichtigung",
    dutySupplement: "Ergänzung",
    dutyCancelRecord: "Stornierung",
    dutyReason: "Begründung",
    dutyChange: "Beleg ergänzen oder berichtigen",
    dutyNoticeText: "Gemeinsamer Hinweis für diesen Dienstbereich",
    dutyTarget: "Bezug",
    dutyProof: "Nachweis exportieren",
    dutyInvalid: "Bitte prüfen Sie Ihre Angaben.",

    dutyRead: "Dienstübernahmen lesen",
    dutyDeclare: "Dienstübernahme erklären",
    dutyNotices: "Übergabehinweise pflegen",
    dutyManage: "Übernahmeregeln verwalten",
    dutyAmend: "Dienstübernahmen berichtigen",
    dutyEvidence: "Geschützte Dienstnachweise lesen",
    dutyExport: "Dienstnachweise exportieren",
    dutyReceiveReport: "Dienstmeldungen empfangen",
    dutySendReport: "Dienstmeldungen übermitteln",
    dutyClarify: "Zurückgehaltene Dienstübernahmen klären",
    dutyHold: "Löschsperren für Dienstübernahmen verwalten",
    dutyDelete: "Dienstübernahmen nach Fristablauf löschen",
    dutyRouteReport: "Zuständigkeiten für Dienstmeldungen verwalten",
    dutyResolve: "Offene Wachbuchfolgen der Dienstübernahme bearbeiten",
    dutyRetention: "Aufbewahrung von Dienstnachweisen verwalten",
    dutyStart: "Dienst übernehmen",
    dutyAsOf:
      "Serverstand vom {{time}} · Nur sichtbare, synchronisierte Daten. Ausstehende Vorgänge können fehlen.",
    dutyMatters: "Offene Sachverhalte und zugehörige Einträge",
    dutyReadSource: "Eintragsdetails öffnen",
    dutyHideSource: "Eintragsdetails schließen",
    dutySourceUnavailable:
      "Details dieser Fassung sind nicht abrufbar. Die Übersicht zeigt weiterhin den angegebenen Datenstand.",
    dutySourceOffline:
      "Vorbereitete Übersicht. Eintragsdetails sind nur online abrufbar.",
    dutyNoDetails: "Keine weiteren Angaben im Eintrag.",
    dutyContributions: "Beiträge zu diesem Sachverhalt",
    dutyStandalone:
      "Letztes eigenständiges Ereignis je Kategorie in diesem Wachbuch",
    dutyEmpty: "Keine offenen Sachverhalte in dieser Ansicht.",
    dutyNote: "Eigene Feststellungen und Abweichungen",
    dutyAccept:
      "Ich übernehme die operative Verantwortung mit den dokumentierten Abweichungen.",
    dutyRefuse: "Ich verweigere die Dienstübernahme.",
    dutyScope:
      "Meine Erklärung betrifft meine eigenen Angaben und den tatsächlich geprüften Zustand. Sie bestätigt keine früheren Einträge und ist weder Haftungsanerkenntnis noch Sicherheitsfreigabe. Es erfolgt keine Zeit- oder Bestandsbuchung.",
    dutyReview: "Erklärung prüfen",
    dutyConfirm: "Verbindlich bestätigen",
    dutyEdit: "Zurück zur Bearbeitung",
    dutyCancel: "Entwurf verwerfen",
    dutyPrivateSnapshot:
      "Persönlicher Auszug. Vollständige Historie, Fotos und aktueller Bearbeitungsstand sind online abrufbar.",
    dutyPrivateTruncated: "Der Auszug ist aus Platzgründen unvollständig.",
    dutyPrivateStale:
      "Seit der Vorbereitung wurde eine Übermittlung versucht. Den aktuellen Stand bei Verbindung neu laden.",
    dutyPrivateChanged: "Dieser Beleg wurde storniert.",
    dutyPrivateRetry:
      "Speicherung unklar. Dieselbe Änderung erneut senden oder den persönlichen Status prüfen.",
    dutyPrivateConfirm: "Änderung verbindlich bestätigen",
    dutyHistory: "Meine letzten Erklärungen",
    dutySaved: "Server bestätigt",
    dutyChanged: "Der Stand hat sich geändert. Bitte erneut prüfen.",
    dutyRetry: "Keine Bestätigung erhalten. Dieselbe Erklärung erneut senden.",
    dutyUpdating: "Der aktuelle Stand wird erneut geprüft. Bitte warten.",
    dutyRefresh: "Stand aktualisieren",
    dutyReceipt: "Beleg",
    dutyBook: "Dienstbereich",
    dutyAccepted: "Übernommen",
    dutyRefused: "Verweigert",
  },
  en: {
    lifeCustody: "Withheld original",
    lifeReviewed: "Retention starts at the documented review decision.",
    lifeReviewPending:
      "Awaiting review. Retention has not started. Erasure is blocked.",
    eraseCustody:
      "Permanently erase the withheld original, its photos and review records. The declaration remains excluded from acceptance.",
    holdCustody:
      "The hold protects the withheld original, its photos and review records until explicitly released.",
    lifeVersion: "Latest change · Version {{number}}",
    life_active: "Active notice. Erasure blocked at least until",
    life_indefinite:
      "Indefinite notice. Erasure blocked until withdrawal or replacement.",
    life_expired: "Notice expired on",
    life_withdrawn: "Notice withdrawn on",
    lifeNotStarted: "Retention period has not started",
    lifeHeld:
      "Deletion hold active for the whole group until explicitly released.",
    lifeReceipt: "Receipt acknowledgement outstanding. Erasure blocked.",
    lifeStock: "Movement link still unverified. Erasure blocked.",
    lifeAuthority:
      "Current authority for the erasure order is unverified. Execution blocked.",
    erasePending: "Resolve the outstanding follow-up before erasure.",
    eraseRequested:
      "Erasure requested. Independent verification and execution are pending.",
    eraseScope:
      "This order covers the original, changes, attachments and follow-up receipts. Execution permanently erases the contents. Related stock movements and logbook entries remain.",
    eraseRequest: "Review erasure",
    eraseConfirm: "Request permanent erasure",
    photoPeriodHelp:
      "Photos can be erased before the receipt. Their period cannot exceed the declaration period. Evidence and follow-up links bound to a receipt remain until the longest applicable period ends.",
    photoPeriodConflict:
      "The photo period exceeds the declaration period. Shorten the photo period or extend the declaration period first. Check inherited rules too.",
    erasePhotosOnly: "Erasure scope · original photos only",
    erasePhotoRequest: "Review photo erasure",
    erasePhotoConfirm: "Request erasure of photos only",
    erasePhotoScope:
      "Only the original photos will be permanently erased. The declaration, original photo manifest and follow-up receipts will remain.",
    dutyPhotosErased: "Original photos erased after their retention period",

    heldServer: "Not accepted by the server",
    heldAccepted: "Original worker decision · Accepted duty",
    heldRefused: "Original worker decision · Refused duty",
    periodTitle: "Retention and deletion holds",
    periodHelp:
      "Changes apply to the entire site unless you select the company. Each day is 24 hours. Retention starts with the latest related server receipt or, if later, the end of notice validity.",
    periodPurpose: "Purpose",
    periodCompany: "Company-wide",
    periodSite: "Site",
    periodDays: "Retention in days (1–36500)",
    periodInherit: "Use inherited rule",
    periodApply: "Apply retention period",
    periodStart: "Retention starts",
    periodVersion: "{{scope}} · {{purpose}} · Version {{version}} · {{days}}",
    periodMissing: "No effective period",
    periodConflict:
      "Different site and purpose rules require an explicit rule for that purpose at the site first.",
    period_all: "All duty purposes",
    period_declaration: "Duty declaration",
    period_notice: "Duty notice",
    period_photo: "Duty photo",
    period_report: "Duty report",
    period_movement: "Movement reference",
    period_proof: "Duty evidence",
    holdPlace: "Place deletion hold",
    holdRelease: "Release deletion hold",
    holdPlaced: "Deletion hold placed",
    holdReleased: "Deletion hold released",
    holdReview: "Review due",
    holdDays: "Review in days (1–36500)",
    holdScope:
      "The hold covers this original, supplements, amendments, attachments and follow-up receipts. It stays in force until an explicit, reasoned release. The date is a review reminder.",
    holdConfirm: "Confirm deletion hold",
    holdConfirmRelease: "Confirm release",
    heldTitle: "Review withheld offline declarations",
    heldBoundary:
      "These originals have not been accepted. Recording a decision does not post an entry, send a report or start a new inspection.",
    heldNone: "No withheld declarations by other people in this area.",
    heldClock: "Uncertain capture time",
    heldExpired: "Authorization expired",
    heldAuthority: "Authority can no longer be established",
    heldUntil: "Authorized until",
    heldReceived: "Received for safekeeping",
    heldReference: "Original digest (SHA-256)",
    heldDecision: "Review decision",
    heldExclude: "Exclude original from acceptance",
    heldRecheck: "New inspection required on site",
    heldSave: "Record review decision",
    dutyLocalMovement: "Pending on this device",
    dutyBookingAwait:
      "Match the movement entry after synchronization. No second entry will be created.",
    dutyMatch: "Match movement entry · {{point}}",
    dutyMatched: "Movement entry matched",
    dutyBooking: "Movement already recorded for {{name}}",
    dutyBookingNew: "Independent finding",
    dutyBookingGone: "Reference no longer current. Select again or clear it.",
    dutyBookingLinked: "Existing movement entry. No second posting",
    dutyStockChanges: "Changed expected stock",
    dutyObservationsChanged: "Review provisional observations again",
    dutyTaskScope: "Duty area for outstanding actions",
    dutyTaskCurrent: "Current duty area",
    dutyTaskSite: "Former site-wide actions without a book",
    dutyTaskArchive: "Archived book · {{name}}",
    dutyTaskIndependent:
      "This selection applies only to outstanding actions. A new declaration uses the current duty area.",
    reportProof: "Transmission and receipt history",
    reportCancelled:
      "Declaration cancelled. Completed actions remain in effect.",
    reportUnstaffed:
      "A pending duty report in this duty area has no authorized sender.",
    reportConfigure: "Duty report for a new discrepancy at point {{number}}",
    reportNone: "No report",
    reportSuggested: "Suggest a report",
    reportRequired: "Mandatory report",
    reportPurpose: "Reporting purpose at point {{number}}",
    reportTimeCritical: "Point {{number}} is time-critical",
    reportUrgent:
      "Use the immediate operational channel now. Do not wait for delivery.",
    reportOptIn: "Create a report for {{name}}",
    reportProtected:
      "Changing this checklist requires report routing permission.",
    reportIntent:
      "Confirmation creates a report even if you refuse duty. Authorized site recipients will see the check name and observation after transmission.",
    reportDeclined: "No report will be created.",
    reportCreated: "Report created at confirmation. Transmission was pending.",
    reportOffline:
      "Report pending offline. Authorized site recipients receive the check name and observation only after sync and transmission.",
    reportNoSender: "No authorized sender assigned.",
    reportNoRecipient: "No authorized recipient assigned.",
    reportOutgoing: "Pending duty reports",
    reportIncoming: "Duty report inbox",
    reportSend: "Send to site inbox",
    reportConfirm: "Acknowledge receipt",
    reportError: "Outcome unknown. Refresh or try again.",
    reportPending: "Pending transmission",
    reportFailed: "Transmission failed. Not delivered.",
    reportDelivered: "In the site inbox. Receipt unconfirmed.",
    reportAcknowledged: "Receipt acknowledged",
    reportCreatedAt: "Report created",
    reportCurrent: "Current report status",
    dutySummary: "Declaration summary",
    dutyOverview: "Declaration overview",
    dutyImmediate: "Time-critical. Use the designated immediate channel now.",
    dutyAreaSummary: "Area",
    dutyAwaitSync:
      "Confirmation saves this on the device. Server confirmation requires synchronization.",
    dutyRequirementsOpen:
      "Requirements remain open. The declaration records the actual situation.",
    dutyPhotosUnavailable: "Photo capture is unavailable in this offline view.",
    checkPhotoUnavailable:
      "Required photo missing. Capture is unavailable here offline.",
    reportCoverageUnknown:
      "Sender and recipient permissions cannot be checked offline.",
    dutyCheckSummary:
      "Checklist · Points {{total}} · Required points open {{missing}} / {{required}} · Optional points unchecked {{optional}} · Missing required photos {{photos}} · Discrepancies {{defects}}",
    dutyStockUndetermined:
      "Stock · Required checks undetermined until reconciliation · Known open checks {{missing}} · My observations {{observations}} · Rows needing review {{open}}",
    dutyAssessmentMissing: "Stock reassessment unavailable offline.",
    dutyAssessmentChanged:
      "Reassess stock. The original expectation is preserved.",
    dutyAssessmentStable: "No new stock review alert as of this snapshot.",
    dutyStockSummary:
      "Stock · Required checks open {{missing}} / {{total}} · My observations {{observations}} · Rows needing review {{open}}",
    dutyFollowSummary:
      "Planned · New entries {{entries}} · New matters {{matters}} · Reports {{reports}}",
    journalUncovered:
      "No assigned handler has the required permissions for a pending logbook action in this duty area.",
    journalUnstaffed:
      "No assigned handler has the required permissions for this logbook action.",
    journalTasks: "Pending logbook actions at this site",
    journalBlocked:
      "Original destination unavailable. Check the book, template and retention rule.",
    journalConfigure:
      "Logbook action for a new discrepancy at point {{number}}",
    journalNone: "No automatic posting",
    journalMissing: "Template changed or unavailable. Choose again.",
    journalEntry: "Logbook entry",
    journalMatter: "Logbook entry with open matter",
    journalExisting: "Existing reference. No new posting.",
    journalDone: "Recorded in the logbook on confirmation.",
    journalWaiting: "Still pending at confirmation.",
    journalLater: "Recorded in the logbook later",
    journalFields:
      "The shared logbook will show the check name and observation. Personal notes and photos stay with the receipt.",
    journalReady: "Recorded on confirmation, including when refusing duty.",
    journalUnavailable:
      "Permission or valid target missing. Posting remains pending.",
    journalOffline:
      "Posting remains pending offline. Open the receipt after sync to record it.",
    journalPost: "Record in logbook · {{point}}",
    journalError:
      "Posting unconfirmed. Check permission and destination and retry.",
    checkList: "Checklist",
    checkCompany: "Company default",
    checkDirect: "Override for this duty area",
    checkRevision: "Version",
    checkIncomplete: "Inspection incomplete",
    checkExceptions: "Discrepancies",
    checkSafety:
      "A declaration does not authorize unsafe work. For urgent matters use the immediate reporting channel.",
    checkScope: "Confirm together as satisfactory",
    checkGroup: "Confirm group",
    checkGrouped: "Confirmed together",
    checkSingle: "Check individually",
    checkRequired: "Required check",
    checkResult: "Result for {{name}}",
    checkObservation: "Observation or reason for {{name}}",
    checkReassess: "Check changed. Review your previous answer.",
    checkRemoved: "Check removed. Review and discard your previous answer.",
    checkPhotoRetained: "Discarding the answer keeps the photo attached.",
    checkKeep: "Continue editing observation for {{name}}",
    checkReset: "Discard answer for {{name}}",
    checkAction: "Action for a discrepancy",
    checkKnownAtPoint: "Previously reported here and still open",
    checkContinue: "Record continuing issue",
    checkKnown: "Known open matter",
    checkNew: "No link to an open matter",
    checkSourceGone: "Choose a current matter or clear the link.",
    checkPhoto: "Assign photo",
    checkPhotoN: "Photo {{number}}",
    checkUnassigned: "No photo assigned",
    checkPhotoMissing:
      "Required photo missing. Add photo evidence and assign it here.",
    checkPending: "Not yet checked",
    checkOk: "Satisfactory",
    checkException: "Discrepancy",
    checkSkipped: "Not checked",
    checkNa: "Not applicable",
    checkConfigure: "Configure checklist",
    checkInherit: "Restore the current company default",
    checkFunctions: "Function check at duty handover",
    checkFunctionHelp:
      "Test each stored unit of the selected type individually. Issue and receipt remain separate actions.",
    checkRadio: "Radios",
    checkEquipment: "Other equipment",
    checkKey: "Individual keys",
    checkSet: "Key sets",
    checkEmpty:
      "Without checklist points or function checks this duty plan is empty.",
    checkName: "Check {{number}}",
    checkMayGroup: "Allow group confirmation",
    checkMayNa: "Allow not applicable",
    checkMustPhoto: "Require photo for discrepancies",
    checkRemove: "Remove check",
    checkAdd: "Add check",
    checkChanged: "The template changed. Reopen the current version.",
    checkSaveFailed:
      "Unable to save. Check permissions and use distinct names.",
    checkSave: "Apply version",
    dutyProvisional:
      "Provisional observations on this device · awaiting server confirmation at declaration",
    dutyShare:
      "Share my entire text (up to 500 characters) with authorized users in this area on this device until transfer starts. It may appear on their receipts. Exclude confidential information.",
    dutyShared: "Text approved for local sharing",
    dutyPhotos: "Photo evidence",
    dutyShowPhoto: "View photo {{number}}",
    dutyPhotoLimits:
      "Up to three JPEG photos, 4 MiB per photo and 8 MiB in total. No location metadata.",
    dutyPhotoInvalid:
      "The photos could not be accepted. Check the originals and format.",
    dutySwitch: "Sign in offline to continue this draft",
    dutySwitchFailed:
      "Cannot resume this draft. Offline authorization, person, site and duty area must match.",
    dutyUncertain:
      "Delivery is uncertain. Check the same request after reconnecting. Do not declare again offline.",
    dutyServerTime: "Accepted by the server",
    dutyCapture: "Offline capture interval",
    dutyOutdatedNotices:
      "Notices may have changed or been withdrawn since transfer. Only the snapshot shown is available. Refresh online before correcting or withdrawing a notice.",
    dutyRecordedOutdated:
      "At capture, the prepared notices had not been rechecked after transfer.",
    dutyPrepared: "Offline data as of",
    dutyLimit:
      "This area exceeds the offline data limit. Use online duty handover.",
    dutyOffline:
      "Only the prepared snapshot is available. Recent changes and pending actions may be missing.",
    dutyLocal: "Stored privately on this device. Awaiting server confirmation.",
    dutyTakenOver: "Duty taken over",
    dutyTakeoverRefused: "Duty takeover refused",
    dutyQueue: "My pending duty records",
    dutyReportOrders: "Reports requested in this declaration · {{count}}",
    dutyReportLimit: "This record confirms neither sending nor receipt.",
    dutyStored:
      "Stored privately on this device. Check online history for server status.",
    dutyCustody: "My duty records in server custody",
    dutyCustodyStatus:
      "Received by the server for review. The current review status is unavailable here.",
    dutyChangeBlocked:
      "Further offline changes to this receipt are blocked on this device.",
    dutyRejected:
      "Delivery blocked. The original remains protected for review.",
    dutyHeld: "Delivery needs clarification.",
    dutyStorage:
      "No local confirmation. Check storage and retry the same request.",
    dutyStockUnavailable: "Stock comparison is unavailable in this view.",
    dutyHistoryUnavailable:
      "Reassessment from equipment history is unavailable in this view.",
    dutySiteWide: "Entire site",
    dutyOriginal: "Original declaration",
    dutyOriginalBrief: "Situation at the original declaration",
    dutyRecordedNotices: "Notices at the time",
    dutyRightEnded:
      "Permission for this draft has expired. Discard it to choose another action.",
    dutyPreparedNotices: "Notices in the prepared snapshot",
    dutyLocalChanges: "Provisional on this device · no server confirmation",
    dutyDisputed: "The validity of the notice above is uncertain.",
    dutyCompeting: "Conflicting changes. Their order is uncertain.",
    dutyLocalNew: "New notice",
    dutyLocalCorrection: "Correction",
    dutyLocalWithdrawal: "Withdrawal",
    dutyLocalElapsed:
      "Correction may have expired. The previous status remains uncertain.",
    dutyActive: "Current handover notices",
    dutyNew: "Create notice",
    dutyConfirmNotice: "Confirm notice change",
    dutyCheckNotice: "Review notice",
    dutyOfflineMinutes: "Minutes valid from capture (optional)",
    dutyOfflineNotice:
      "Authorized workers can see this provisional change on this device. It takes effect after server review. Validity starts at the earliest possible capture. The reason stays private.",
    dutyNoticeStored: "Notice recorded",
    dutyWithdrawalStored: "Withdrawal recorded",
    dutyTargetChanged: "Area, receipt or notice has changed",
    dutyReplace: "Correct notice",
    dutyWithdraw: "Withdraw notice",
    dutyNotice: "Notice",
    dutyWithdrawn: "Notice withdrawn",
    dutyMinutes: "Minutes valid after confirmation (optional)",
    dutyUntil: "Valid until",
    dutyCorrect: "Correction",
    dutySupplement: "Supplement",
    dutyCancelRecord: "Cancellation",
    dutyReason: "Reason",
    dutyChange: "Amend receipt",
    dutyNoticeText: "Shared notice for this duty area",
    dutyTarget: "Related record",
    dutyProof: "Export evidence",
    dutyInvalid: "Please check your entries.",

    dutyRead: "Read duty handovers",
    dutyDeclare: "Declare duty handover",
    dutyNotices: "Manage handover notices",
    dutyManage: "Manage handover rules",
    dutyAmend: "Amend duty handovers",
    dutyEvidence: "Read protected duty evidence",
    dutyExport: "Export duty evidence",
    dutyReceiveReport: "Receive duty reports",
    dutySendReport: "Transmit duty reports",
    dutyClarify: "Review withheld duty declarations",
    dutyHold: "Manage holds on duty declarations",
    dutyDelete: "Erase duty declarations after retention",
    dutyRouteReport: "Manage duty report routing",
    dutyResolve: "Process pending logbook actions for duty declarations",
    dutyRetention: "Manage duty retention",
    dutyStart: "Take over duty",
    dutyAsOf:
      "Server data as of {{time}} · Only visible, synchronized records. Pending operations may be missing.",
    dutyMatters: "Open matters and related entries",
    dutyReadSource: "Show entry details",
    dutyHideSource: "Hide entry details",
    dutySourceUnavailable:
      "Details for this version are unavailable. The summary still reflects the time shown.",
    dutySourceOffline:
      "Prepared summary. Entry details are only available online.",
    dutyNoDetails: "No further details in this entry.",
    dutyContributions: "Contributions to this matter",
    dutyStandalone: "Latest standalone event per category in this logbook",
    dutyEmpty: "No open matters in this view.",
    dutyNote: "My observations and discrepancies",
    dutyAccept:
      "I take operational responsibility with the documented discrepancies.",
    dutyRefuse: "I refuse to take over duty.",
    dutyScope:
      "This declaration covers my statements and the condition I actually checked. It does not confirm previous entries, acknowledge liability or authorize unsafe work. No time or inventory movement is recorded.",
    dutyReview: "Review declaration",
    dutyConfirm: "Confirm declaration",
    dutyEdit: "Back to editing",
    dutyCancel: "Discard draft",
    dutyPrivateSnapshot:
      "Personal extract. Go online for the full history, photos and current processing status.",
    dutyPrivateTruncated: "Only part of your history fits on this device.",
    dutyPrivateStale:
      "A transfer was attempted after preparation. Refresh when connected for the latest status.",
    dutyPrivateChanged: "This declaration has been cancelled.",
    dutyPrivateRetry:
      "Storage uncertain. Retry this same change or check your personal status.",
    dutyPrivateConfirm: "Confirm amendment",
    dutyHistory: "My recent declarations",
    dutySaved: "Confirmed by server",
    dutyChanged: "The information has changed. Please review it again.",
    dutyRetry: "Confirmation unavailable. Send the same declaration again.",
    dutyUpdating: "Checking the latest information. Please wait.",
    dutyRefresh: "Refresh information",
    dutyReceipt: "Receipt",
    dutyBook: "Duty area",
    dutyAccepted: "Accepted",
    dutyRefused: "Refused",
  },
};
export const dutyPermissions = [
  "dutyRead",
  "dutyDeclare",
  "dutyNotices",
  "dutyManage",
  "dutyAmend",
  "dutyEvidence",
  "dutyExport",
  "dutyRetention",
  "dutyResolve",
  "dutyReceiveReport",
  "dutySendReport",
  "dutyClarify",
  "dutyHold",
  "dutyDelete",
  "dutyRouteReport",
] as const;
