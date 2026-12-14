# syntax=docker/dockerfile:1.7
# Hardened multi-stage build for the Next.js web app.
#   deps  - exact lockfile install, no lifecycle scripts (nothing from npm runs)
#   build - next build (standalone output, no browser source maps)
#   run   - Node runtime only: no npm/npx/corepack, app files owned by root and
#           read-only to the app user, non-root uid 10001, health check.
FROM node:22-alpine AS deps
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund --ignore-scripts

FROM node:22-alpine AS build
WORKDIR /app
ENV NEXT_TELEMETRY_DISABLED=1
COPY --from=deps /app/node_modules ./node_modules
COPY . .
RUN npm run build && test -z "$(find .next/static -name '*.map' -print -quit)"

FROM node:22-alpine AS run
WORKDIR /app
ENV NODE_ENV=production NEXT_TELEMETRY_DISABLED=1 PORT=3000 HOSTNAME=0.0.0.0
RUN rm -rf /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/corepack \
        /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack /opt/yarn* \
        /usr/local/bin/yarn /usr/local/bin/yarnpkg \
 && addgroup -S app && adduser -S -G app -u 10001 app
COPY --from=build /app/.next/standalone ./
COPY --from=build /app/.next/static ./.next/static
COPY runtime/shutdown-linger.cjs ./
USER app
EXPOSE 3000
HEALTHCHECK --interval=15s --timeout=3s --start-period=20s --retries=3 \
  CMD ["node", "-e", "fetch('http://127.0.0.1:3000/').then(r=>process.exit(r.status<500?0:1)).catch(()=>process.exit(1))"]
CMD ["node", "-r", "./shutdown-linger.cjs", "server.js"]
