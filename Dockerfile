FROM node:24-bookworm-slim
ENV NODE_ENV=production PORT=8080 DATA_DIR=/data FAMILY_TIME_ZONE=Europe/Moscow
WORKDIR /app
COPY package.json ./
COPY scripts ./scripts
COPY server ./server
COPY index.html app.js styles.css ./
RUN mkdir -p /data/uploads && chown -R node:node /app /data
USER node
RUN npm run build
EXPOSE 8080
VOLUME ["/data"]
CMD ["node", "server/index.mjs"]
