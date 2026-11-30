# syntax=docker/dockerfile:1
# Build context: repository root.
FROM node:24-alpine@sha256:116b800c3754b440ee0aa3ed2f20f5bf3d99a554bfd9adeea09ea8017f6e85f5 AS build
WORKDIR /web
COPY web/package.json web/package-lock.json ./
RUN npm ci --ignore-scripts --no-audit --no-fund
COPY web/ ./
ARG VITE_REPO_URL
ENV VITE_REPO_URL=${VITE_REPO_URL}
RUN npm run build

FROM caddy:2-alpine@sha256:003a97808e781aa9f7e75cc2f43d34d461099031faf5e20faefb9f61126836f0
COPY web/Caddyfile /etc/caddy/Caddyfile
COPY --from=build /web/dist /srv
# run unprivileged on high ports (8080/8443); the host maps 80/443 to them
RUN mkdir -p /data /config && chown -R 10001:10001 /data /config
USER 10001
EXPOSE 8080 8443
