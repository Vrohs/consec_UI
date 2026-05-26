# consec-web

Web UI for [consec](https://github.com/yourname/consec) — AI-powered container vulnerability analysis.

---

## Local development

```bash
# 1. Install dependencies
npm install

# 2. Set your API key
cp .env.example .env.local
# edit .env.local and add your ANTHROPIC_API_KEY

# 3. Start dev server (Vite + proxy)
npm run dev
# → http://localhost:5173
```

The Vite dev server proxies `/api/*` to `localhost:3001` where the
API handler runs. On Vercel, `/api/ai.js` becomes a serverless function
automatically. On Render, `server.js` handles the same route.

---

## Deploy to Vercel (recommended)

1. Push this folder to GitHub.
2. Import the repo at [vercel.com/new](https://vercel.com/new).
3. Add environment variable: `ANTHROPIC_API_KEY` → your key.
4. Deploy. Done.

Vercel picks up `api/ai.js` as a serverless function and `vercel.json`
routes `/api/*` to it. No extra config needed.

---

## Deploy to Render

1. Build the frontend first:
   ```bash
   npm run build
   ```

2. Update `package.json` to add the `express` dependency:
   ```bash
   npm install express
   ```

3. Push to GitHub. Create a new **Web Service** on Render.

4. Set:
   - **Build command:** `npm install && npm run build`
   - **Start command:** `node server.js`
   - **Environment variable:** `ANTHROPIC_API_KEY` → your key

`server.js` serves the built frontend from `dist/` and handles
`POST /api/ai` for AI calls.

---

## Project structure

```
consec-web/
├── api/
│   └── ai.js          Vercel serverless function (Anthropic proxy)
├── src/
│   ├── App.jsx        Full UI — all 5 tabs, responsive
│   ├── main.jsx       React entry point
│   └── index.css      Global reset
├── index.html
├── vite.config.js     Dev proxy: /api → localhost:3001
├── vercel.json        Vercel rewrite rules
├── server.js          Express server for Render
└── .env.example       Copy to .env.local for local dev
```

---

## Responsive breakpoints

| Viewport | Layout |
|----------|--------|
| ≥ 1080px | Sidebar + main content (full layout) |
| 768–1079px | Narrow sidebar (no subtitles/details) |
| < 768px | Top header + horizontal scrollable tab row + stacked content |

Tables are horizontally scrollable on mobile. The Review tab
switches from side-by-side to stacked on mobile.

---

## Environment variables

| Variable | Required | Description |
|----------|----------|-------------|
| `ANTHROPIC_API_KEY` | Yes | Your Anthropic API key. Never exposed to the browser — server-side only. |
