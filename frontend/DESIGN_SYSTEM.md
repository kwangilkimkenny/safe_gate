# SafeGate EDU: visual system ("Checkpoint")

## Concept

A checkpoint is a place where every item is inspected and gets exactly one of a
few outcomes. The interface is styled as a technical drawing of that checkpoint:
a warm paper sheet with a faint measuring grid, ink-black hairline rules, and
records stamped with fixed codes. A student's prompt is a document passing
through the gate, and the four actions are the stamps. The design avoids the
decorative vocabulary of AI products and reads like a security log or a
science-education publication. The aim is calm precision: a teacher should be
able to read a risk level at a glance without decoding a visual system first.

## Palette

Base and ink (text on paper is 15.7:1 for ink, 6.8:1 for muted text)

| Token | Hex | Use | Contrast |
|---|---|---|---|
| `--paper` | `#F4F1EA` | page sheet | base |
| `--sheet` | `#FBFAF6` | cards, panels, header | base |
| `--paper-2` | `#EBE7DD` | tracks, hover, wells | base |
| `--ink` | `#16181D` | text, rules, primary buttons | 15.74:1 on paper |
| `--muted` | `#55534C` | secondary text | 6.82:1 on paper |
| `--rule` | `#CFCABE` | hairlines | decorative |
| `--accent` | `#1E4D8C` | links, focus, slider values | 7.46:1 on paper |

Action signals (each means exactly one action, always paired with its code)

| Action | Code | Solid fill | Text on fill | Ink on tint | Tint |
|---|---|---|---|---|---|
| ALLOW | ALW | `#1B6E4F` green-teal | white 6.19:1 | `#0F5239` 7.67:1 | `#DCEFE6` |
| WARN | WRN | `#E0A526` amber | ink 8.10:1 | `#6B4500` 7.39:1 | `#FBEFC9` |
| MASK | MSK | `#5E5A7C` steel violet-grey | white 6.50:1 | `#3F3B5E` 8.21:1 | `#E4E2EE` |
| BLOCK | BLK | `#B3261E` red | white 6.54:1 | `#8E1D17` 7.02:1 | `#F6DEDE` |

Chart categories (`components/charts.ts`): ink-blue `#1E4D8C`, deep teal
`#0E7C7B`, ochre `#A86B12`, plum `#7A4E9A`. Each is at least 3:1 against the
sheet and separated by lightness, not only by hue, so they survive colour-blind
viewing. Action series in charts reuse the signal solids (ALLOW 5.5:1,
MASK 5.8:1 and BLOCK 5.8:1 against the paper).

Note: the amber WARN fill is 1.9:1 against the paper. That is a non-text
contrast gap, but WARN is never identified by colour alone: it always carries
the code `WRN` and the word. Amber is used as a fill and never as text on paper.

## Type

- Display: Iowan Old Style, Palatino Linotype, Palatino, Georgia (Latin serif).
  Korean glyphs fall through to the Korean sans below.
- Text: Apple SD Gothic Neo, Malgun Gothic, Noto Sans KR, Helvetica Neue, Arial.
- Data and codes: SF Mono, ui-monospace, Menlo, Consolas, Liberation Mono.

No font is bundled. This is a deliberate choice. Korean-capable fonts with a
clear redistribution licence were not available locally in a form that could be
shipped as woff2, and the app must run offline. The stack is therefore system
fallbacks only.

Scale (base 15px / 1.6): h1 2rem serif, card title 1.08rem serif, body 0.85 to
1.04rem, labels 0.72rem monospace uppercase with 0.08 to 0.1em tracking.

## The mark

`SafeGateMark` (in `components/ui.tsx`) is a checkpoint seen from above: a square
frame, a barrier arm between two posts, and a four-segment bar at the base in
the four signal colours in order. It replaces the shield. The same mark is the
favicon, inlined in `index.html` as a data URI.

## Action tickets

Every ActionChip is a stamped ticket: a fixed three-letter code cell
(`ALW`, `WRN`, `MSK`, `BLK`) followed by the action name and its localised
gloss. The code is `aria-hidden`, so screen readers still hear the word.
Level chips (LOW to CRITICAL) are outlined tickets with a thick action-coloured
left edge.

## Layout rules

- Sheet grid: a 32px faint grid on the page and 24px inside the chat transcript.
- Hairline rules (1px, `--rule`) separate sections. Cards have a 2px ink top
  edge in place of a shadow.
- Corners are 0 to 2px everywhere. No pills and no drop shadows.
- Page heads sit on a 1px ink rule, as a title block would.
- The header is a sheet with a 2px ink base, numbered nav items (`01` to `05`),
  and a square status light.
- At 980px and below, grids collapse to one column with `minmax(0, 1fr)` so
  that wide children cannot push the page wider than the viewport. At 640px the
  nav drops to its own row and the composer stacks.

## Accessibility

- Text pairs meet WCAG AA (4.5:1) on every surface listed above.
- Focus is a 2px accent outline offset from the element, with a paper halo.
- `prefers-reduced-motion` collapses animation and transition durations.
- Action state is never colour-only: each action has a code and a word.
- The composer's send button is at least 44px tall at 640px and below.

## What was deliberately avoided

- Purple or indigo-to-blue gradients, glassmorphism, neon glows, blurred shadows.
- Pill-shaped everything and icon-font or emoji glyphs (the old `✓ ✕ ◐ ⌂ ▤ ◆`
  decoration was replaced by codes and numbers).
- Uniform rounded cards with identical shadows. Cards, KPIs, flow steps and
  panels each carry their own top or left edge treatment, and solid ink or
  signal fills are reserved for buttons, bubbles, tickets and the About hero.
- Inter or system-ui-only typography.
- CDN fonts. The app works offline.
