# Build context: frontend/. CS_API_URL is baked into the rewrite table at build time.
FROM node:22-alpine AS build
WORKDIR /app
ARG CS_API_URL=http://api:8000
ENV CS_API_URL=$CS_API_URL NEXT_TELEMETRY_DISABLED=1
COPY package.json package-lock.json .npmrc ./
# .npmrc sets ignore-scripts=true (ADR-044); fail the build if the policy is not in effect.
RUN test "$(npm config get ignore-scripts)" = "true" && npm ci --no-audit --no-fund
COPY . .
RUN npx next build

FROM node:22-alpine
WORKDIR /app
ENV NODE_ENV=production NEXT_TELEMETRY_DISABLED=1 PORT=3000 HOSTNAME=0.0.0.0
COPY --from=build /app/.next/standalone ./
COPY --from=build /app/.next/static ./.next/static
USER node
EXPOSE 3000
CMD ["node", "server.js"]
