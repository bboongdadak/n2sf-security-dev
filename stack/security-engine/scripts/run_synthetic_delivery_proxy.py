"""Start the installed team mitmproxy engine with only the synthetic HTTP addon."""

import argparse
import asyncio
import json
import logging
import signal
import sys
from pathlib import Path

from mitmproxy import options
from mitmproxy.addons.proxyserver import Proxyserver
from mitmproxy.master import Master

from security_engine.synthetic_delivery.protocol import HOST
from security_engine.synthetic_delivery.proxy_addon import SyntheticInterception


async def serve(args: argparse.Namespace, credentials: list[tuple[str, str]]) -> None:
    class LocalProxy(Master):
        async def running(self) -> None:
            await super().running()
            (address,) = proxyserver.listen_addrs()
            args.ready.write_text(str(address[1]), encoding="ascii")

    master = LocalProxy(options.Options())
    proxyserver = Proxyserver()
    master.addons.add(proxyserver, SyntheticInterception(args.decision_port, args.log, credentials))
    # Only the dedicated addon chooses the protocol layer. No TLS/cert, raw forwarding,
    # flow archive, script reload, web UI, or default team addon is registered.
    master.options.update(
        mode=["regular"],
        listen_host=HOST,
        listen_port=args.port,
        connection_strategy="lazy",
        rawtcp=False,
        http2=False,
        websocket=False,
        body_size_limit="16k",
    )
    for sig in (signal.SIGINT, signal.SIGTERM):
        asyncio.get_running_loop().add_signal_handler(sig, master.shutdown)
    await master.run()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--decision-port", type=int, required=True)
    parser.add_argument("--ready", type=Path, required=True)
    parser.add_argument("--log", type=Path, required=True)
    args = parser.parse_args()
    # Do not pass credentials in command lines, inherited environment, or files.
    credentials = json.loads(sys.stdin.buffer.read(4096))
    logging.disable(logging.CRITICAL)
    asyncio.run(serve(args, credentials))


if __name__ == "__main__":
    main()
