"""Commands on the deploy hosts."""
import asyncssh


async def run_on_build_host(host: str, command: str) -> str:
    """The old build hosts."""
    kex = ["curve25519-sha256", "ecdh-sha2-nistp256"]
    async with asyncssh.connect(host, username="deploy", kex_algs=kex) as conn:
        result = await conn.run(command, check=True)
        return result.stdout


async def run_on_old_host(host: str, command: str) -> str:
    async with asyncssh.connect(host, username="deploy", kex_algs=["diffie-hellman-group14-sha256"]) as conn:
        result = await conn.run(command, check=True)
        return result.stdout


async def run(host: str, command: str) -> str:
    async with asyncssh.connect(host, username="deploy", kex_algs=["mlkem768x25519-sha256", "curve25519-sha256"]) as conn:
        result = await conn.run(command, check=True)
        return result.stdout
