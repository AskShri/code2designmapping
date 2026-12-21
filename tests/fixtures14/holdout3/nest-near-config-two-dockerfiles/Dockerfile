FROM node:20
COPY . /app
WORKDIR /app
RUN cp env-example-relational .env
CMD ["node","dist/main"]
