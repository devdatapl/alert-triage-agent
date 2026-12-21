FROM node:22-slim AS build
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci
COPY . .
RUN npx tsc -p . && npm prune --omit=dev

FROM node:22-slim
WORKDIR /app
ENV NODE_ENV=production
COPY --from=build /app/node_modules ./node_modules
COPY --from=build /app/dist ./dist
COPY --from=build /app/data ./data
COPY package.json ./
USER node
# Pass credentials at run time (-e ANTHROPIC_API_KEY=...); never bake them into the image.
ENTRYPOINT ["node", "dist/src/cli.js"]
CMD ["--help"]
