"""python examples/serve_provider.py my_provider --origin https://console.example ..."""
import argparse
import asyncio
import importlib
import ssl
from vm_ssh_relay import server


async def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('provider_module', help='trusted installed module exposing provider')
    parser.add_argument('--origin', action='append', required=True)
    parser.add_argument('--cert', required=True)
    parser.add_argument('--key', required=True)
    parser.add_argument('--host', default='127.0.0.1')
    parser.add_argument('--port', type=int, default=8443)
    args = parser.parse_args()
    provider = importlib.import_module(args.provider_module).provider
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.minimum_version = ssl.TLSVersion.TLSv1_2
    tls.load_cert_chain(args.cert, args.key)
    async with server(provider, host=args.host, port=args.port, origins=args.origin, ssl=tls):
        await asyncio.Future()


if __name__ == '__main__':
    asyncio.run(main())
