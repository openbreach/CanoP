# expect: py.aiohttp.get@6
# scope: intra
import aiohttp
async def handler():
    async with aiohttp.ClientSession() as session:
        await session.get(input())
