FROM node:24-alpine AS build
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci
COPY . .
RUN npm run build

FROM nginxinc/nginx-unprivileged:1.27-alpine
COPY nginx.conf /etc/nginx/templates/default.conf.template
COPY 10-frame-origin.envsh /docker-entrypoint.d/10-frame-origin.envsh
COPY --from=build /app/dist /usr/share/nginx/html
EXPOSE 8080
