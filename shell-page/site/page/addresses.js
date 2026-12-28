// Every address the page leads to is written here, never read from a link.
const APP = 'https://app.fivenines.io'

export const HOME = `${APP}/`
export const KEYS = `${APP}/shell/keys`
export const INSTANCES = `${APP}/hosts`
export const SUPPORT = 'https://fivenines.io/contact'
// Of an instance and of a session, whose ids were checked: nothing else may be written there.
export const instance = (id) => `${APP}/shell/instances/${id}`
export const recording = (id) => `${APP}/shell/sessions/${id}`
export const help = (lang) => `https://fivenines.io/docs/${lang === 'en' ? '' : `${lang}/`}instances/remote-shell-cannot-open`
export const SOURCE = 'https://github.com/Five-Nines-io/fivenines_agent/tree/main/shell-page'

// Where the app saves a new key. All of it is public, the passkey stays in its device.
export const keyCreated = ({ state, key, credential, label, device }) => `${KEYS}/created?${new URLSearchParams({ state, key, credential, label, device })}`
