FROM node:24-alpine
WORKDIR /app
COPY service.mjs index.html app.js ./
USER node
EXPOSE 8080 8081
CMD ["node", "service.mjs"]
