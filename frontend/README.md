# SafeGate EDU — Frontend

React 18 + TypeScript + Vite UI for the SafeGate EDU gateway (student chat, teacher policy,
security dashboard, research results, about). API contract: `../docs/DESIGN.md` §5
(types in `src/api/types.ts`).

## Run (development)

```bash
cd frontend
npm install
npm run dev          # → http://localhost:5173
```

The dev server proxies `/api/*` to the FastAPI backend at `http://localhost:8000`
(override with `SAFEGATE_BACKEND=http://host:port npm run dev`).

### Without the real backend (mock)

```bash
npm run mock         # plain-Node mock of every /api endpoint on port 8000
npm run dev          # in another terminal
```

Mock options: `MOCK_NO_EXPERIMENTS=1` (research page empty state),
`MOCK_LLM_DELAY_MS=5000` (simulate a slow LLM), `PORT=8001`.

## Build

```bash
npm run build        # type-check + production bundle in dist/
npm run preview      # serve dist/ locally
```

`dist/` is a static SPA; a backend serving it should fall back to `index.html` for
client-side routes (`/teacher`, `/dashboard`, `/research`, `/about`).

## Structure

```
src/
  api/types.ts        API types mirroring DESIGN.md §5
  api/client.ts       fetch client (friendly error when backend is down)
  i18n.tsx            ko/en strings + language toggle (persisted in localStorage)
  components/         chips, gauge, analysis panel, span highlighting, chart styles
  pages/              ChatPage, TeacherPage, DashboardPage, ResearchPage, AboutPage
  styles.css          plain CSS with CSS variables (brand palette)
mock/mock-server.mjs  dependency-free mock backend
```
