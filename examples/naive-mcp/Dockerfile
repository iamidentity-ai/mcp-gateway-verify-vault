# Example naive MCP server — INTENTIONALLY INSECURE (the control the gateway protects).
FROM node:24-slim
WORKDIR /app

# Install workspace deps for just this package (copied standalone for a small image).
COPY package.json ./
RUN npm install --omit=dev \
 && npm install --no-save tsx \
 && npm audit --omit=dev --audit-level=high  # gate the tree the image actually resolved

COPY tsconfig.json ./
COPY src ./src

EXPOSE 3015
CMD ["npx", "tsx", "src/index.ts"]
