const Queue = require('bull');
const { Worker } = require('bullmq');
const axios = require('axios');
const Redis = require('ioredis');
const { Kafka } = require('kafkajs');
const amqp = require('amqplib');
const redis = new Redis(process.env.REDIS_URL);

const emailQueue = new Queue('email', process.env.REDIS_URL);
emailQueue.process(async (job) => {
  await axios.post('https://mail.example.net/send', job.data);
});

new Worker('thumbnails', async (job) => {
  await axios.post('https://img.example.net/resize', job.data);
});

const io = require('socket.io')(3000);
io.on('connection', (socket) => {
  socket.on('chat message', async (msg) => {
    await redis.lpush('chat:log', msg);
  });
});

const consumer = new Kafka({ brokers: ['k:9092'] }).consumer({ groupId: 'g' });
consumer.subscribe({ topic: 'audit-events' });
consumer.run({
  eachMessage: async ({ message }) => {
    await axios.post('https://audit.example.org/x', message.value);
  },
});

async function main() {
  const conn = await amqp.connect(process.env.AMQP_URL);
  const channel = await conn.createChannel();
  channel.consume('orders', async (msg) => {
    await axios.post('https://billing.example.com/charge', msg.content);
  });
}
main();
