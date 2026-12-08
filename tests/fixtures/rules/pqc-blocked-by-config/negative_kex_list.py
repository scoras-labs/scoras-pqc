import asyncssh


# must not fire: a hybrid method first, and a list that is a variable
async def run(host: str, command: str, kex) -> str:
    async with asyncssh.connect(host, username="deploy", kex_algs=["mlkem768x25519-sha256", "curve25519-sha256"]) as conn:
        await conn.run(command, check=True)
    async with asyncssh.connect(host, username="deploy", kex_algs=kex) as conn:
        result = await conn.run(command, check=True)
        return result.stdout
