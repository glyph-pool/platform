FROM oven/bun:1.3-alpine
WORKDIR /app
COPY package.json ./
RUN bun install --production
COPY src ./src
COPY tsconfig.json ./
ENV NODE_ENV=production PORT=8080
USER bun
EXPOSE 8080
CMD ["bun", "run", "src/server.ts"]
