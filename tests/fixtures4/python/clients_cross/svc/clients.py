import boto3
import redis
from pymongo import MongoClient

r = redis.Redis(host="cache")
mdb = MongoClient("mongodb://mongo")["shop"]
sqs = boto3.client("sqs")
ses = boto3.client("ses")
