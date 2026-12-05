# AriGuard Console frontend: Vue build served by nginx, which also proxies
# /api to the backend so the browser talks to a single origin.
FROM node:22-alpine AS build
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci
COPY . ./
ENV VITE_API_BASE=""
RUN npm run build

# Unprivileged nginx: runs as uid 101 on 8080, so the pod passes PSA restricted.
FROM nginxinc/nginx-unprivileged:1.27-alpine
COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=build /app/dist /usr/share/nginx/html
EXPOSE 8080
