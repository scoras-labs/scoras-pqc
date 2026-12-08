import asyncssh


async def run_on_old_host(host: str, command: str) -> str:
    async with asyncssh.connect(host, username="deploy", kex_algs=["diffie-hellman-group14-sha256"]) as conn:
        result = await conn.run(command, check=True)
        return result.stdout
