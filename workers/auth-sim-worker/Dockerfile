# Ephemeral Playwright Chromium container for the 2-user BOLA/RLS simulation.
# Build from the repository root: docker build -f workers/auth-sim-worker/Dockerfile -t shipgate-auth-sim:latest .
FROM node:22-bookworm-slim AS build
WORKDIR /app
COPY workers/auth-sim-worker/package.json workers/auth-sim-worker/package-lock.json ./
RUN PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1 npm ci --no-audit --no-fund
COPY workers/auth-sim-worker/tsconfig.json ./
COPY workers/auth-sim-worker/src ./src
RUN npm run build && npm prune --omit=dev

FROM mcr.microsoft.com/playwright:v1.66.0-noble
WORKDIR /app
COPY --from=build /app/node_modules ./node_modules
COPY --from=build /app/dist ./dist
COPY workers/auth-sim-worker/package.json ./
# pwuser (uid 1000) ships with the Playwright image; never run as root.
USER pwuser
ENV HOME=/tmp PLAYWRIGHT_BROWSERS_PATH=/ms-playwright NODE_ENV=production
ENTRYPOINT ["node", "/app/dist/simulate_bola.js"]
