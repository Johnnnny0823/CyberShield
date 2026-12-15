# Build context: frontend/. Static SPA built by Vite, served by unprivileged nginx (ADR-046).
FROM node:22-alpine AS build
WORKDIR /app
COPY package.json package-lock.json .npmrc ./
# .npmrc sets ignore-scripts=true (ADR-044); fail the build if the policy is not in effect.
RUN test "$(npm config get ignore-scripts)" = "true" && npm ci --no-audit --no-fund
COPY . .
ARG CS_API_URL=http://api:8000
RUN npx vite build \
 && node scripts/gen-nginx-headers.mjs /app/security-headers.conf \
 && sed "s#__CS_API_URL__#${CS_API_URL}#" nginx.conf > /app/default.conf \
 && ! grep -q "<script>" dist/index.html

# Official NGINX image variant that runs as a non-root user (uid 101); pid and temp files live in /tmp,
# so it works with the read-only root filesystem and tmpfs /tmp from docker-compose.yml.
FROM nginxinc/nginx-unprivileged:1.29-alpine
COPY --from=build /app/default.conf /etc/nginx/conf.d/default.conf
COPY --from=build /app/security-headers.conf /etc/nginx/snippets/security-headers.conf
COPY --from=build /app/dist /usr/share/nginx/html
EXPOSE 3000
