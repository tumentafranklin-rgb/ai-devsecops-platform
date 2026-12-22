FROM node:22-alpine

ENV NODE_ENV=production \
    PORT=4173

WORKDIR /app

COPY --chown=node:node package.json ./
COPY --chown=node:node app.js index.html risk.js server.js styles.css ./

RUN mkdir -p /app/data && chown -R node:node /app

USER node

VOLUME ["/app/data"]

EXPOSE 4173

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD wget --no-verbose --tries=1 --spider http://127.0.0.1:4173/api/health || exit 1

CMD ["npm", "start"]