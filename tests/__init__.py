import logging

# unittest runs async tests in asyncio debug mode, which logs every callback slower than 100ms; on a busy host that is noise.
logging.getLogger("asyncio").setLevel(logging.ERROR)
