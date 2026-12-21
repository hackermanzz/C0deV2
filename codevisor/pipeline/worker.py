import os

import redis
from rq import Queue, Connection

from codevisor.pipeline.settings import REDIS_URL

listen = ["high", "medium", "low"]

# redis_url = os.getenv('REDISTOGO_URL', 'redis://localhost:6379')

conn = redis.from_url(REDIS_URL)

# if __name__ == '__main__':
#     with Connection(conn):
#         workers = WorkerPool(list(map(Queue, listen)), num_workers=3)
#         worker.start()
