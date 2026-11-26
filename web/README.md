# Atlas cockpit

The cockpit uses Preact, TypeScript and Vite. All runtime resources are local, including fonts
(system stacks starting with Inter and JetBrains Mono). Python needs no Node at runtime.

## Develop

Start `atlas web` on its default `127.0.0.1:8765`, then run `npm run dev` from `web/`.
Open `http://127.0.0.1:5173` and paste the token from Atlas's printed login URL into the login
screen. The fixed-port Vite development proxy sends `/api` to Atlas and translates only this
local development Origin to the backend Origin. Foreign Origins still reach the backend unchanged.
The production build uses the Python server's strict CSP; Vite's development HMR is development only.
If you change Atlas's port, update the local target and translated Origin in `vite.config.ts`.

## Verify and build

With the existing local dependencies:

```sh
npm test
npm run build
```

The build command type-checks before building. Output goes to `src/atlas/interfaces/web_ui/`.
**Commit the build output along with source changes.** The Python server serves these files at `/`
and `/assets/*`; a missing build returns 503 with rebuild instructions. No inline HTML fallback exists.

Source security and component tests run in Vitest/jsdom. Browser tests are the following P3c phase.
Skill testing accepts the inputs declared in SKILL.md as a JSON object and uses the current saved
version. Teaching goes through a new chat and its existing approval flow; there is no direct save.
