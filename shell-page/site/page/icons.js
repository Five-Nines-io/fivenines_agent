import { svg } from './dom.js'

// The app's icons (Lucide, ISC licence).
const path = (d) => ['path', { d }]
const ICONS = {
  clock: [path('M12 6v6l4 2'), ['circle', { cx: 12, cy: 12, r: 10 }]],
  check: [path('M20 6 9 17l-5-5')],
  copy: [['rect', { width: 14, height: 14, x: 8, y: 8, rx: 2 }], path('M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2')],
  info: [['circle', { cx: 12, cy: 12, r: 10 }], path('M12 16v-4'), path('M12 8h.01')],
  key: [
    path('M2.586 17.414A2 2 0 0 0 2 18.828V21a1 1 0 0 0 1 1h3a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h1a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h.172a2 2 0 0 0 1.414-.586l.814-.814a6.5 6.5 0 1 0-4-4z'),
    ['circle', { cx: 16.5, cy: 7.5, r: 0.5, fill: 'currentColor' }]
  ],
  warning: [path('m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3'), path('M12 9v4'), path('M12 17h.01')]
}

export const icon = (name, size) => svg('svg', {
  width: size, height: size, viewBox: '0 0 24 24', fill: 'none', stroke: 'currentColor', 'stroke-width': 1.8, 'stroke-linecap': 'round', 'stroke-linejoin': 'round', 'aria-hidden': 'true'
}, ICONS[name].map(([tag, attributes]) => svg(tag, attributes)))
