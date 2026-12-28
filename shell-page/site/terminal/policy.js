// WebRTC is governed by no content policy, and the history of the tab by no sandbox in every
// browser. A frame made inside this one has both, but has an origin of its own (sandbox): it
// cannot be reached from here, runs our own files alone, and terminal.js starts nothing there.
for (const name of ['RTCPeerConnection', 'webkitRTCPeerConnection', 'mozRTCPeerConnection']) delete globalThis[name]
for (const name of ['back', 'forward', 'go']) delete History.prototype[name]
for (const name of ['back', 'forward', 'traverseTo']) delete globalThis.Navigation?.prototype[name]

// xterm.js writes its styles in <style> elements and in `style` attributes, which the
// policy refuses. The same rules go through the CSS object model, which it allows.
{
  const createElement = document.createElement
  document.createElement = function (name, options) {
    if (name !== 'style') return createElement.call(document, name, options)
    const sheet = new CSSStyleSheet()
    document.adoptedStyleSheets = [...document.adoptedStyleSheets, sheet]
    // Never a real <style>: an empty one is refused, and counted, too.
    return Object.defineProperty(createElement.call(document, 'template'), 'textContent', { set: (css) => sheet.replaceSync(css) })
  }

  const setAttribute = Element.prototype.setAttribute
  Element.prototype.setAttribute = function (name, value) {
    if (name === 'style') this.style.cssText = value
    else setAttribute.call(this, name, value)
  }
}
