FROM node:20
COPY . /app
WORKDIR /app
RUN cp env-example-document .env
CMD ["node","dist/main"]
