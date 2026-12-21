import aiohttp
import httpx
import requests
from fastapi import FastAPI
from sqlalchemy import create_engine

engine = create_engine("postgresql://db/app")
app = FastAPI()


@app.get("/price/{item_id}")
async def price(item_id: int):
    async with httpx.AsyncClient() as client:
        r = await client.get("https://prices.example.com/api/" + str(item_id))
    return r.json()


@app.get("/geo")
def geo():
    with httpx.Client(base_url="https://geo.example.net") as api:
        return api.get("/lookup").json()


@app.get("/rates")
def rates():
    with requests.Session() as s:
        return s.get("https://rates.example.com/latest").json()


@app.get("/fx")
async def fx():
    async with aiohttp.ClientSession() as session:
        async with session.get("https://fx.example.org/v1") as resp:
            return await resp.json()


@app.get("/control")
def control():
    c = httpx.Client()
    return c.get("https://control.example.org/x").json()
