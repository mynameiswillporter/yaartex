import asyncio
import sys

SOCK, METHOD, PATH, *FLAGS = sys.argv[1:]
CHUNKED = "--chunked" in FLAGS


async def main() -> None:
    body = sys.stdin.buffer.read()
    reader, writer = await asyncio.open_unix_connection(SOCK)
    head = f"{METHOD} {PATH} HTTP/1.1\r\nHost: docker\r\n"
    if CHUNKED:
        head += "Transfer-Encoding: chunked\r\n"
    elif body:
        head += f"Content-Length: {len(body)}\r\n"
    if body:
        head += "Content-Type: application/json\r\n"
    head += "Connection: close\r\n\r\n"
    writer.write(head.encode("latin-1"))
    if body and not CHUNKED:
        writer.write(body)
    await writer.drain()
    raw = await asyncio.wait_for(reader.read(), 10)
    writer.close()
    status = raw.split(b"\r\n", 1)[0].split(b" ")
    print(status[1].decode() if len(status) > 1 else "000")
    print(raw.split(b"\r\n\r\n", 1)[-1].decode("utf-8", "replace"))


asyncio.run(main())
