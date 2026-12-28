// Elements, made one by one: nothing in the page is ever read as HTML. An attribute that is
// null, undefined or false is not written, nor is such a child.
const fill = (element, attributes, children) => {
  for (const [name, value] of Object.entries(attributes)) if (value ?? false) element.setAttribute(name, value === true ? '' : value)
  element.append(...children.flat().filter((child) => (child ?? false) !== false))
  return element
}

export const h = (tag, attributes = {}, ...children) => fill(document.createElement(tag), attributes, children)
export const svg = (tag, attributes = {}, ...children) => fill(document.createElementNS('http://www.w3.org/2000/svg', tag), attributes, children)
