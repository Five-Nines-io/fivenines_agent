import en from './strings/en.js'
import fr from './strings/fr.js'
import de from './strings/de.js'

const LANGUAGES = { en, fr, de }

// The first language of the list that the page speaks ("fr-CA" is French), else English.
export const stringsFor = (locales) => {
  const known = locales.map((locale) => String(locale).split('-')[0].toLowerCase()).find((code) => Object.hasOwn(LANGUAGES, code))
  return LANGUAGES[known ?? 'en']
}
