// A passkey in software, for the browsers whose own a test cannot hold. It runs in the page,
// in the place of navigator.credentials, and answers as an authenticator does. A test sets
// what it does wrong in `passkeyFault`; `passkeyAsked` keeps what the page asked for.
export const softPasskey = () => {
  if (self !== top) return // the terminal's frame has none
  const url = (bytes) => btoa(String.fromCharCode(...new Uint8Array(bytes))).replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '')
  const ES256 = { name: 'ECDSA', namedCurve: 'P-256' }
  const kept = JSON.parse(localStorage.getItem('test:passkeys') ?? '{}')
  Object.assign(globalThis, { passkeyAsked: [], passkeyClosed: 0 })

  const authenticatorData = async (rpId) => {
    const hash = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(rpId))
    return new Uint8Array([...new Uint8Array(hash), globalThis.passkeyFault === 'unverified' ? 1 : 5, 0, 0, 0, 0]).buffer
  }
  // 'closed': the person closes the window. 'open': they leave it there, until `signal` closes
  // it. 'late' and 'broken': it was done, or had failed, just before that.
  // 'held': they have not chosen yet, until the test calls `passkeyGo` with one of the others.
  // 'failed': the browser says no more than a name. 'nothing': not even an error.
  const window = async (signal) => {
    if (globalThis.passkeyFault === 'held') globalThis.passkeyFault = await new Promise((go) => { globalThis.passkeyGo = go })
    if (globalThis.passkeyFault === 'closed') throw new DOMException('closed', 'NotAllowedError')
    if (globalThis.passkeyFault === 'failed') throw new DOMException('the manager said no', 'UnknownError')
    if (globalThis.passkeyFault === 'nothing') throw null
    if (!['open', 'late', 'broken'].includes(globalThis.passkeyFault)) return
    await new Promise((done, close) => signal.addEventListener('abort', () => {
      passkeyClosed++
      if (globalThis.passkeyFault === 'late') done()
      else close(globalThis.passkeyFault === 'broken' ? new Error('broken') : signal.reason)
    }))
  }
  // The same answer as others may write it. 'views': views on longer bytes. 'text': its id in
  // text alone, 'hollow': beside an object that holds nothing. 'unreadable': nothing that says which passkey it is. 'empty': no answer.
  const written = ({ rawId, response }) => {
    const view = (bytes) => {
      if (!(bytes instanceof ArrayBuffer)) return bytes
      const longer = new Uint8Array([9, ...new Uint8Array(bytes), 9])
      return new DataView(longer.buffer, 1, bytes.byteLength)
    }
    const fault = globalThis.passkeyFault
    if (fault === 'empty') return null
    if (fault === 'text') return { id: url(rawId), rawId: url(rawId), response }
    if (fault === 'hollow') return { id: url(rawId), rawId: {}, response }
    if (fault === 'unreadable') return { response }
    if (fault !== 'views') return { id: url(rawId), rawId, response }
    const views = Object.entries(response).map(([name, value]) => [name, typeof value === 'function' ? () => view(value()) : view(value)])
    return { id: url(rawId), rawId: view(rawId), response: Object.fromEntries(views) }
  }
  const der = (raw) => {
    const number = (bytes) => {
      let digits = [...bytes]
      while (digits.length > 1 && digits[0] === 0 && digits[1] < 128) digits = digits.slice(1)
      if (digits[0] > 127) digits = [0, ...digits]
      return [2, digits.length, ...digits]
    }
    const both = [...number(raw.slice(0, 32)), ...number(raw.slice(32))]
    return new Uint8Array([0x30, both.length, ...both]).buffer
  }

  const credentials = {
    create: async ({ publicKey, signal }) => {
      passkeyAsked.push(publicKey)
      await window(signal)
      const pair = await crypto.subtle.generateKey(ES256, true, ['sign', 'verify'])
      const rawId = crypto.getRandomValues(new Uint8Array(16)).buffer
      kept[url(rawId)] = await crypto.subtle.exportKey('jwk', pair.privateKey)
      localStorage.setItem('test:passkeys', JSON.stringify(kept))
      const spki = await crypto.subtle.exportKey('spki', pair.publicKey)
      const data = await authenticatorData(publicKey.rp.id)
      const algorithm = globalThis.passkeyFault === 'algorithm' ? -257 : -7
      return written({ rawId, response: { getPublicKey: () => spki, getPublicKeyAlgorithm: () => algorithm, getAuthenticatorData: () => data } })
    },
    get: async ({ publicKey, signal }) => {
      passkeyAsked.push(publicKey)
      await window(signal)
      const asked = publicKey.allowCredentials.map(({ id }) => url(id))
      // 'other': a passkey of this site that the page did not ask for.
      const other = globalThis.passkeyFault === 'other' && Object.keys(kept).find((id) => !asked.includes(id))
      const chosen = other || (asked.find((id) => kept[id]) ?? asked[0])
      const rawId = Uint8Array.from(atob(chosen.replaceAll('-', '+').replaceAll('_', '/')), (character) => character.charCodeAt(0)).buffer
      const jwk = kept[chosen] ?? (globalThis.passkeyFault === 'late' && Object.values(kept)[0])
      if (!jwk) throw new DOMException('not here', 'NotAllowedError')
      const key = await crypto.subtle.importKey('jwk', jwk, ES256, false, ['sign'])
      const authData = await authenticatorData(publicKey.rpId)
      const clientDataJSON = new TextEncoder().encode(JSON.stringify({ type: 'webauthn.get', challenge: url(publicKey.challenge), origin: location.origin, crossOrigin: false })).buffer
      const signed = new Uint8Array([...new Uint8Array(authData), ...new Uint8Array(await crypto.subtle.digest('SHA-256', clientDataJSON))])
      return written({ rawId, response: { authenticatorData: authData, clientDataJSON, signature: der(new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, signed))) } })
    }
  }
  if (globalThis.passkeyFault !== 'absent') globalThis.PublicKeyCredential ??= class {}
  if (globalThis.passkeyFault !== 'absent') Object.defineProperty(navigator, 'credentials', { configurable: true, value: credentials })
  else Object.defineProperty(navigator, 'credentials', { configurable: true, value: undefined })
}
