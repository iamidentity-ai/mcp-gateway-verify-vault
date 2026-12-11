# MCP Agent Gateway — runs under tsx (no build step).
FROM node:24-slim
WORKDIR /app

COPY package.json ./
RUN npm install --omit=dev \
 && npm install --no-save tsx \
 && npm audit --omit=dev --audit-level=high  # gate the tree the image actually resolved

COPY tsconfig.json ./
COPY src ./src
COPY config ./config

EXPOSE 3014
CMD ["npx", "tsx", "src/index.ts"]
