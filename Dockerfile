# web-scrape — MCP HTTP service (CLI works the same in the image)
FROM mcr.microsoft.com/playwright:v1.49.0-jammy

WORKDIR /app

COPY package.json ./
RUN npm install --omit=dev --no-audit --no-fund \
    && npx playwright install chromium

COPY bin ./bin
COPY index.js server.js schema.js safety.js fetch.js extract.js cache.js config.js \
     protection.js robots.js browser_fetch.js browser_fetch_schema.js challenge.js turnstile.js ./

RUN chmod +x ./bin/web-scrape.mjs

ENV PORT=8091
EXPOSE 8091

CMD ["node", "server.js"]
