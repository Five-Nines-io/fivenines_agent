export default {
  lang: 'fr',
  shell: 'Shell',
  separate: "shell.fivenines.io est séparé de l'application, qui ne peut jamais utiliser votre clé d'accès.",
  readSource: 'Lire son code source',
  openFivenines: 'Ouvrir Fivenines',
  terminal: 'Terminal',
  back: 'Revenir à Fivenines',
  tryAgain: 'Réessayer',
  copy: 'Copier',
  copied: 'Copié',
  key: {
    eyebrow: 'Clé shell',
    create: {
      title: 'Créer votre clé',
      lead: "Elle ouvre des shells là où root l'ajoute, et ne sert à rien d'autre.",
      person: 'Personne',
      organization: 'Organisation',
      label: 'Votre nom sur les machines',
      account: (name) => `Votre compte y sera ${name}. Minuscules, chiffres et tirets.`,
      device: 'Cet appareil',
      deviceHint: 'Pour savoir quelle clé révoquer si vous le perdez.',
      act: 'Créer la clé',
      then: 'Votre navigateur demande ensuite votre empreinte, votre visage ou votre code PIN.'
    },
    rename: {
      title: 'Choisissez un autre nom',
      lead: "Votre clé d'accès est créée et gardée. Seul le nom est à changer.",
      taken: 'Une autre personne de votre organisation porte ce nom.',
      invalid: "Une minuscule d'abord, puis des minuscules, des chiffres ou des tirets. 24 caractères au plus.",
      why: 'Il nomme votre compte sur les machines : il appartient donc à une seule personne, pour toujours. Minuscules, chiffres et tirets, comme marc-d.',
      act: 'Utiliser ce nom'
    },
    show: {
      title: 'Afficher votre commande',
      lead: "Votre clé d'accès d'abord : elle prouve que la clé de la commande est la vôtre.",
      account: 'Compte sur les machines',
      act: 'Afficher ma commande',
      none: "Cet appareil n'a pas encore de clé ?",
      create: 'En créer une'
    },
    command: {
      title: 'Votre clé est prête',
      lead: "Faites-la maintenant ajouter par root sur chaque machine voulue. D'ici là, elle n'ouvre rien.",
      which: 'Quelle machine',
      existing: 'Une machine déjà dans Fivenines',
      fresh: 'Une nouvelle machine',
      run: 'Lancez ceci sur la machine, en root. Une fois par machine.',
      addAtEnd: "Dans l'application, ouvrez Ajouter une instance et copiez la commande d'installation. Avant de la lancer, ajoutez ceci à la fin :",
      whole: 'La commande entière se termine alors ainsi :',
      giveSudo: (name) => `Donner sudo à ${name}`,
      withoutSudoNow: (name) => `Sans sudo, c'est un compte ordinaire : il peut regarder, pas modifier le système. Si ${name} y a déjà sudo, cette commande le lui retire.`,
      withoutSudo: "Sans sudo, c'est un compte ordinaire : il peut regarder, pas modifier le système.",
      withSudo: 'Il peut alors tout faire, comme root, avec chacune de vos clés sur cette machine.',
      warning: 'Avec sudo, cette clé vaut le mot de passe root de la machine',
      warningWhy: 'Quiconque a cet appareil et son code PIN est root sur chaque machine où vous lancez cette commande.',
      answer: 'Ce que la machine vous répond',
      compare: "L'empreinte de votre clé. Ne dites oui que si c'est celle-ci :",
      compareNew: "L'empreinte de votre clé. Ce doit être celle-ci :",
      code: ['Puis le code de la machine, comme ', '. Gardez-le : vous le comparez ici la première fois que vous ouvrez un shell.'],
      again: "Vous pouvez retrouver cette commande depuis l'application.",
      otherWay: 'Gardez un autre accès à cette machine, comme SSH : un shell a besoin de Fivenines.'
    },
    expired: {
      title: 'Les 10 minutes sont passées',
      lead: "Recommencez depuis Fivenines, avec Créer ma clé. La clé d'accès que vous venez de créer n'ouvre rien : vous pouvez la supprimer."
    },
    unusable: {
      title: "Cette clé d'accès ne peut pas servir",
      lead: "Elle signe d'une façon que vos machines ne savent pas vérifier (il leur faut ES256). Utilisez un autre appareil ou une autre clé de sécurité."
    },
    taken: {
      title: "Cette clé d'accès est déjà enregistrée",
      lead: 'Fivenines la connaît déjà. Utilisez-la telle quelle, ou recommencez avec un autre appareil ou une autre clé de sécurité.'
    },
    tooMany: {
      title: 'Vous avez déjà 20 clés',
      lead: "C'est le maximum pour une personne. Révoquez-en une qui ne sert plus, puis recommencez."
    },
    notAllowed: {
      title: "Votre rôle n'ouvre pas de shell",
      lead: "Cette clé n'a donc pas été enregistrée. Un admin de votre organisation peut changer votre rôle."
    },
    notYours: {
      title: "Cette clé n'est pas la vôtre",
      lead: "Votre clé d'accès ne correspond pas à la clé que Fivenines a donnée à cette page : il n'y a donc pas de commande à afficher."
    },
    seeKeys: 'Voir mes clés'
  },
  nothing: {
    title: 'Rien à ouvrir ici',
    lead: "Un shell s'ouvre depuis la page d'une instance dans Fivenines, avec Ouvrir un shell."
  }
}
