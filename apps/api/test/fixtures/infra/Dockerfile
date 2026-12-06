FROM node:20-alpine
WORKDIR /app
# ruleid: aise.infra.docker.remote-add
ADD http://example.com/payload.tar.gz /tmp/payload.tar.gz
COPY . .
RUN npm ci --omit=dev
# ruleid: aise.infra.docker.root-user
USER root
CMD ["node", "server.js"]
