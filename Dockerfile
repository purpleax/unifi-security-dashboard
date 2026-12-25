FROM node:26-alpine AS build
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci
COPY server server
COPY web web
RUN npm run build

# The server uses only what ships with Node, so no packages are needed at run time.
FROM node:26-alpine
WORKDIR /app
ENV NODE_ENV=production DATA_DIR=/data BIND=0.0.0.0
COPY package.json ./
COPY server server
COPY --from=build /app/dist dist
RUN mkdir /data && chown node:node /data
USER node
VOLUME /data
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s CMD wget -qO /dev/null http://127.0.0.1:8080/healthz || exit 1
CMD ["node", "server/index.ts"]
