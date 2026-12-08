"""Embedding entry point; no unauthenticated standalone forwarding service."""
from http import HTTPStatus
from websockets.asyncio.server import serve
from .gateway import Gateway, Limits


def server(provider, *, host, port, origins, ssl, path='/ws/local-ssh', limits=Limits()):
    """TLS, exact browser origins and a single route; native clients require bearer auth."""
    if ssl is None or not origins or any(not isinstance(o, str) or not o.startswith('https://') for o in origins):
        raise ValueError('TLS and exact HTTPS browser origins required')
    if not isinstance(path, str) or not path.startswith('/') or '?' in path or '#' in path:
        raise ValueError('fixed WebSocket path required')

    async def admission(connection, request):
        if request.path != path:
            return connection.respond(HTTPStatus.NOT_FOUND, 'Not found\n')
        if not request.headers.get_all('Origin'):
            credentials = request.headers.get_all('Authorization')
            if (len(credentials) != 1 or not credentials[0].startswith('Bearer ')
                    or not credentials[0][7:] or any(c.isspace() for c in credentials[0][7:])):
                return connection.respond(HTTPStatus.UNAUTHORIZED, 'Authentication required\n')
        # Provider.authenticate verifies the actual credential for *every* connection.
        return None

    return serve(Gateway(provider, limits), host, port, ssl=ssl, origins=[None, *origins],
                 process_request=admission, max_size=limits.frame, max_queue=8,
                 write_limit=32768, compression=None, open_timeout=limits.admission,
                 close_timeout=limits.operation)
