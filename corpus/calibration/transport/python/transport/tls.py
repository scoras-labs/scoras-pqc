"""TLS settings of the outgoing connections."""
import ssl

import urllib3


def partner_context() -> ssl.SSLContext:
    """The partner gateway is limited to one version."""
    return ssl.SSLContext(ssl.PROTOCOL_TLSv1_2)


def batch_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ctx.options |= ssl.OP_NO_TLSv1_3
    return ctx


def site_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.options |= ssl.OP_NO_TLSv1 | ssl.OP_NO_TLSv1_1
    return ctx


def partner_pool() -> urllib3.PoolManager:
    return urllib3.PoolManager(ssl_maximum_version=ssl.TLSVersion.TLSv1_2)


def site_pool() -> urllib3.PoolManager:
    return urllib3.PoolManager(ssl_minimum_version=ssl.TLSVersion.TLSv1_2)
