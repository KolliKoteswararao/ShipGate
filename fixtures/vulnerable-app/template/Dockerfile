FROM node:22
WORKDIR /app
COPY . .
ENV SESSION_SECRET=acme-notes-session-secret-2024
RUN curl -fsSL https://deb.nodesource.com/setup_22.x | bash -
CMD ["node", "server.js"]
