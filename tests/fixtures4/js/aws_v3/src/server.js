const express = require('express');
const { S3Client, PutObjectCommand, GetObjectCommand } = require('@aws-sdk/client-s3');
const { SQSClient, SendMessageCommand } = require('@aws-sdk/client-sqs');
const { DynamoDBClient, QueryCommand } = require('@aws-sdk/client-dynamodb');
const Queue = require('bull');
const app = express();
const s3 = new S3Client({ region: 'us-east-1' });
const sqs = new SQSClient({});
const ddb = new DynamoDBClient({});
const emailQueue = new Queue('email', process.env.REDIS_URL);

app.post('/upload', async (req, res) => {
  await s3.send(new PutObjectCommand({ Bucket: 'avatars', Key: req.body.key, Body: req.body.data }));
  res.sendStatus(201);
});
app.get('/download/:k', async (req, res) => {
  const o = await s3.send(new GetObjectCommand({ Bucket: 'avatars', Key: req.params.k }));
  res.send(o.Body);
});
app.get('/items', async (req, res) => {
  const r = await ddb.send(new QueryCommand({ TableName: process.env.ITEMS_TABLE }));
  res.json(r.Items);
});
app.post('/notify', async (req, res) => {
  await sqs.send(new SendMessageCommand({ QueueUrl: process.env.QUEUE_URL, MessageBody: 'x' }));
  await emailQueue.add({ to: req.body.email });
  res.sendStatus(202);
});
app.listen(3000);
