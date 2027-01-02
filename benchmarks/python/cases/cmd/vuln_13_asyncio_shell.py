# expect: py.asyncio.create_subprocess_shell@5
# scope: intra
import asyncio
async def handler():
    await asyncio.create_subprocess_shell('ls ' + input())
