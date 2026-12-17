FROM node:22-alpine
WORKDIR /app
COPY package.json server.js workbench.html ./
ENV PORT=10000 DATA_DIR=/data
VOLUME ["/data"]
EXPOSE 10000
CMD ["node","server.js"]
