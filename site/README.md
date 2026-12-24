# Atlas landing page

The page for atlas.corbetai.com. Plain HTML, CSS and JavaScript modules: no build step.

A merge to `main` that changes `site/` publishes it (`.github/workflows/landing-page.yml`, GitHub Pages).
The domain's DNS is at Hostinger: `atlas` is a CNAME to `master07.github.io`.

Preview it (any server that supports range requests, so the film can jump to a scene):

```bash
web/node_modules/.bin/vite site --port 4178
```

| File | One job |
| --- | --- |
| `index.html`, `styles.css` | the words and the look; colours follow the cockpit's map theme |
| `js/terrain.js` | the shape of the land, its contour lines and smooth routes; no drawing |
| `js/relief.js` | draws the map, owns the camera and the clock |
| `js/places.js` | the folders and apps on the map |
| `js/journey.js` | first screen: example jobs and the approval card |
| `js/boundary.js` | second screen: ask, go ahead or off limits, per folder |
| `js/team.js` | the employees and the film; scene times come from the film's `SCRIPT.md` |
| `js/setup.js` | model choice and setup commands |
| `js/suspend.js` | the off switch |
| `media/` | the film, its poster, and captions made from `SCRIPT.md` |

Rules it keeps: orange only for live work or something waiting on you; questions use the wording in
`src/atlas/approval_questions.py`; employees carry the "Preview · example data" tag; everything works
with reduced motion, in light and dark.

Outside requests: only the Instrument Serif font, from Google Fonts. Geist is served from `fonts/` (SIL Open Font License).
