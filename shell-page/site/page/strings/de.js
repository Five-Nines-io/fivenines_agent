export default {
  lang: 'de',
  shell: 'Shell',
  separate: 'shell.fivenines.io ist von der App getrennt. Die App kann Ihren Passkey niemals verwenden.',
  readSource: 'Quellcode lesen',
  openFivenines: 'Fivenines öffnen',
  terminal: 'Terminal',
  back: 'Zurück zu Fivenines',
  tryAgain: 'Erneut versuchen',
  copy: 'Kopieren',
  copied: 'Kopiert',
  key: {
    eyebrow: 'Shell-Schlüssel',
    create: {
      title: 'Ihren Schlüssel erstellen',
      lead: 'Er öffnet Shells dort, wo root ihn hinzufügt, und sonst nichts.',
      person: 'Person',
      organization: 'Organisation',
      label: 'Ihr Name auf den Maschinen',
      account: (name) => `Ihr Konto dort: ${name}. Kleinbuchstaben, Ziffern und Bindestriche.`,
      device: 'Dieses Gerät',
      deviceHint: 'Damit Sie wissen, welchen Schlüssel Sie widerrufen, wenn Sie es verlieren.',
      act: 'Schlüssel erstellen',
      then: 'Ihr Browser fragt dann nach Ihrem Fingerabdruck, Ihrem Gesicht oder Ihrer PIN.'
    },
    rename: {
      title: 'Einen anderen Namen wählen',
      lead: 'Ihr Passkey ist erstellt und bleibt. Nur der Name muss sich ändern.',
      taken: 'Eine andere Person in Ihrer Organisation hat diesen Namen.',
      invalid: 'Zuerst ein Kleinbuchstabe, dann Kleinbuchstaben, Ziffern oder Bindestriche. Höchstens 24 Zeichen.',
      why: 'Er benennt Ihr Konto auf den Maschinen und gehört deshalb für immer einer einzigen Person. Kleinbuchstaben, Ziffern und Bindestriche, zum Beispiel marc-d.',
      act: 'Diesen Namen verwenden'
    },
    show: {
      title: 'Ihren Befehl anzeigen',
      lead: 'Zuerst Ihr Passkey: Er beweist, dass der Schlüssel im Befehl Ihnen gehört.',
      account: 'Konto auf den Maschinen',
      act: 'Meinen Befehl anzeigen',
      none: 'Dieses Gerät hat noch keinen Schlüssel?',
      create: 'Schlüssel erstellen'
    },
    command: {
      title: 'Ihr Schlüssel ist bereit',
      lead: 'Lassen Sie ihn jetzt von root auf jeder Maschine hinzufügen, die Sie brauchen. Bis dahin öffnet er nichts.',
      which: 'Welche Maschine',
      existing: 'Eine Maschine, die schon in Fivenines ist',
      fresh: 'Eine neue Maschine',
      run: 'Führen Sie dies als root auf der Maschine aus. Einmal pro Maschine.',
      addAtEnd: 'Öffnen Sie in der App „Instanz hinzufügen“ und kopieren Sie den Installationsbefehl. Bevor Sie ihn ausführen, fügen Sie dies am Ende an:',
      whole: 'Der ganze Befehl endet dann so:',
      giveSudo: (name) => `${name} sudo geben`,
      withoutSudoNow: (name) => `Ohne sudo ist es ein gewöhnliches Konto: Es kann sich umsehen, aber das System nicht ändern. Hat ${name} dort heute sudo, nimmt dieser Befehl es weg.`,
      withoutSudo: 'Ohne sudo ist es ein gewöhnliches Konto: Es kann sich umsehen, aber das System nicht ändern.',
      withSudo: 'Es kann dann alles, was root kann, mit jedem Ihrer Schlüssel auf dieser Maschine.',
      warning: 'Mit sudo ist dieser Schlüssel so viel wert wie das root-Passwort der Maschine',
      warningWhy: 'Wer dieses Gerät und seine PIN hat, ist root auf jeder Maschine, auf der Sie diesen Befehl ausführen.',
      answer: 'Was die Maschine Ihnen antwortet',
      compare: 'Der Fingerabdruck Ihres Schlüssels. Sagen Sie nur Ja, wenn es dieser ist:',
      compareNew: 'Der Fingerabdruck Ihres Schlüssels. Es muss dieser sein:',
      code: ['Dann der Code der Maschine, zum Beispiel ', '. Bewahren Sie ihn auf: Sie vergleichen ihn hier, wenn Sie zum ersten Mal eine Shell öffnen.'],
      again: 'Sie finden diesen Befehl in der App wieder.',
      otherWay: 'Behalten Sie einen anderen Zugang zu dieser Maschine, zum Beispiel SSH: Eine Shell braucht Fivenines.'
    },
    expired: {
      title: 'Die 10 Minuten sind um',
      lead: 'Beginnen Sie in Fivenines von vorn, mit „Meinen Schlüssel erstellen“. Der Passkey, den Sie gerade erstellt haben, öffnet nichts: Sie können ihn löschen.'
    },
    unusable: {
      title: 'Dieser Passkey ist nicht verwendbar',
      lead: 'Er signiert auf eine Weise, die Ihre Maschinen nicht prüfen können (sie brauchen ES256). Verwenden Sie ein anderes Gerät oder einen anderen Sicherheitsschlüssel.'
    },
    taken: {
      title: 'Dieser Passkey ist schon ein Schlüssel',
      lead: 'Fivenines kennt ihn bereits. Verwenden Sie ihn, wie er ist, oder beginnen Sie mit einem anderen Gerät oder Sicherheitsschlüssel von vorn.'
    },
    tooMany: {
      title: 'Sie haben schon 20 Schlüssel',
      lead: 'Mehr sind für eine Person nicht möglich. Widerrufen Sie einen, den Sie nicht mehr brauchen, und beginnen Sie dann von vorn.'
    },
    notAllowed: {
      title: 'Ihre Rolle öffnet keine Shells',
      lead: 'Dieser Schlüssel wurde deshalb nicht gespeichert. Ein Admin Ihrer Organisation kann Ihre Rolle ändern.'
    },
    notYours: {
      title: 'Dieser Schlüssel gehört nicht Ihnen',
      lead: 'Ihr Passkey passt nicht zu dem Schlüssel, den Fivenines dieser Seite gegeben hat. Deshalb gibt es keinen Befehl anzuzeigen.'
    },
    seeKeys: 'Meine Schlüssel ansehen'
  },
  nothing: {
    title: 'Hier gibt es nichts zu öffnen',
    lead: 'Eine Shell öffnen Sie auf der Seite einer Instanz in Fivenines, mit „Shell öffnen“.'
  }
}
