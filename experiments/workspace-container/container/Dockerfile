FROM node:24-slim
WORKDIR /workspace
RUN corepack enable && corepack pnpm@10.34.9 add ws@8.23.3
COPY --chown=node:node server.ts ./server.ts
COPY --chown=node:node checkout ./checkout
USER node
EXPOSE 8080
CMD ["node", "server.ts"]
