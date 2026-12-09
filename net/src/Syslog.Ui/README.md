# Witness UI

React + TypeScript + Vite admin UI for the Witness syslog API.

- Components: Radix primitives + Tailwind; dense syslog-tool styling (dark theme).
- Auth: `POST /token` (username/password) → JWT held in memory only; role decoded from the token.
- Live: `recentMessages` query for initial load + graphql-ws subscription for new messages.
- Screens: Login, Live, Rules (with Kiwi import), Users (admin), Settings.

## Dev
    npm install
    npm run dev        # http://localhost:5173, proxies /graphql,/token,/healthz -> API on :8080
                       # override target: WITNESS_API=http://127.0.0.1:8099 npm run dev
    npm run build      # production bundle in dist/

Deploy the built `dist/` behind the API (serve static + proxy /graphql, /token) or via a reverse proxy.

## Notes
- The API must have `Api:Enabled=true` and a JWT secret; create a user via the bootstrap admin first
  (POST /token {secret} then upsertUser) or the UI login has no account.
- `mock-serve.mjs` / `shoot.mjs` are throwaway dev harnesses for screenshotting screens with mock data.
