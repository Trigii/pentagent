"""Concrete MCP transports for :class:`~pentagent.optic.client.OpticClient`.

OPTIC's MCP server speaks either **stdio** (spawn ``optic mcp`` as a
subprocess) or **streamable HTTP** (``http://127.0.0.1:8765/mcp``). Both are
async in the official ``mcp`` SDK; ARTEX's call sites are synchronous, so we
run a persistent background event loop via an anyio blocking portal and keep
one :class:`mcp.ClientSession` open for the life of the transport. Each
``call_tool`` is a blocking round-trip into that loop.

The ``mcp`` SDK is an **optional** dependency (``pip install
pentagent[optic]``). Importing this module does not require it; constructing a
transport does. Unit tests inject a fake transport instead, so the client and
sender are exercised without a live server or the SDK installed.
"""
from __future__ import annotations

from typing import Any

from ..logging_setup import get_logger

logger = get_logger(__name__)


def _require_mcp():
    try:
        import mcp  # noqa: F401
        import anyio.from_thread  # noqa: F401
    except ImportError as exc:  # pragma: no cover - exercised only without the extra
        raise ImportError(
            "The OPTIC MCP transport needs the 'mcp' SDK. Install it with "
            "`pip install pentagent[optic]` (or `pip install mcp>=1.2`)."
        ) from exc


def _text_of(result: Any) -> str:
    """Extract the text payload from an MCP CallToolResult.

    OPTIC tools return a single text content block holding a JSON string
    (or prose). We concatenate text blocks defensively."""
    content = getattr(result, "content", None)
    if content is None:
        return str(result)
    parts: list[str] = []
    for block in content:
        text = getattr(block, "text", None)
        if text is not None:
            parts.append(text)
    return "\n".join(parts) if parts else ""


class _PortalTransport:
    """Shared machinery: holds an anyio blocking portal and an open
    ClientSession, and turns a (read, write) stream pair into call_tool."""

    def __init__(self) -> None:
        _require_mcp()
        import anyio.from_thread
        self._portal_cm = anyio.from_thread.start_blocking_portal()
        self._portal = self._portal_cm.__enter__()
        self._session = None
        self._stop = None

    def _open(self, open_streams_async) -> None:
        """`open_streams_async` is an async callable returning an async
        context manager that yields the (read, write) stream pair."""
        import anyio
        from mcp import ClientSession

        ready = self._portal.call(anyio.Event)
        self._stop = self._portal.call(anyio.Event)

        async def _runner() -> None:
            async with open_streams_async() as streams:
                read, write = streams[0], streams[1]
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    self._session = session
                    ready.set()
                    await self._stop.wait()

        self._task = self._portal.start_task_soon(_runner)
        self._portal.call(ready.wait)

    def call_tool(self, name: str, arguments: dict[str, Any]) -> str:
        if self._session is None:
            raise RuntimeError("transport not connected")
        result = self._portal.call(self._session.call_tool, name, arguments)
        return _text_of(result)

    def close(self) -> None:
        try:
            if self._stop is not None:
                self._portal.call(self._stop.set)
        finally:
            self._portal_cm.__exit__(None, None, None)

    def __enter__(self) -> "_PortalTransport":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()


def _resolve_streamable_http_client(module=None):
    """Return the MCP streamable-HTTP client factory.

    The SDK renamed it between 1.x (``streamablehttp_client``) and 2.x
    (``streamable_http_client``); accept either so pentagent works across
    installed SDK versions. ``module`` is injectable for testing.
    """
    if module is None:
        import mcp.client.streamable_http as module

    fn = getattr(module, "streamable_http_client", None) or getattr(module, "streamablehttp_client", None)
    if fn is None:
        raise ImportError(
            "mcp SDK exposes neither streamable_http_client nor streamablehttp_client; "
            "install a supported mcp version"
        )
    return fn


def connect_http(url: str = "http://127.0.0.1:8765/mcp") -> _PortalTransport:
    """Connect to OPTIC's streamable-HTTP MCP endpoint."""
    _require_mcp()
    streamable_http_client = _resolve_streamable_http_client()

    t = _PortalTransport()
    t._open(lambda: streamable_http_client(url))
    logger.info(f"[bold]optic[/bold] MCP transport connected (http) → {url}")
    return t


def connect_stdio(command: str = "optic", args: list[str] | None = None,
                  env: dict[str, str] | None = None) -> _PortalTransport:
    """Connect to an OPTIC MCP server spawned over stdio."""
    _require_mcp()
    from mcp import StdioServerParameters
    from mcp.client.stdio import stdio_client

    params = StdioServerParameters(command=command, args=args or ["mcp"], env=env)
    t = _PortalTransport()
    t._open(lambda: stdio_client(params))
    logger.info(f"[bold]optic[/bold] MCP transport connected (stdio) → {command} {args or ['mcp']}")
    return t


def connect(transport: str, *, url: str | None = None, command: str | None = None,
            args: list[str] | None = None, env: dict[str, str] | None = None) -> _PortalTransport:
    """Dispatch on a transport name ('http' | 'stdio')."""
    if transport == "http":
        return connect_http(url or "http://127.0.0.1:8765/mcp")
    if transport == "stdio":
        return connect_stdio(command or "optic", args, env)
    raise ValueError(f"unknown OPTIC transport {transport!r}; expected 'http' or 'stdio'")


__all__ = ["connect", "connect_http", "connect_stdio"]
