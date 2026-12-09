# AriGuard Console frontend: Vue build served by nginx, which also proxies
# /api to the backend so the browser talks to a single origin.
FROM --platform=$BUILDPLATFORM node:25-alpine@sha256:bdf2cca6fe3dabd014ea60163eca3f0f7015fbd5c7ee1b0e9ccb4ced6eb02ef4 AS build
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci
COPY . ./
ENV VITE_API_BASE=""
RUN npm run build

# Unprivileged nginx: runs as uid 101 on 8080, so the pod passes PSA restricted.
FROM nginxinc/nginx-unprivileged:1.31-alpine@sha256:b5047b9b76845eac124358373c6852377c52e4b05834a47647e955dd91cb8f1e
# CVE-2026-111497: the base still ships brotli-libs 1.2.0-r1.
USER root
RUN apk add --no-cache --upgrade brotli-libs
USER 101
COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=build /app/dist /usr/share/nginx/html
EXPOSE 8080
