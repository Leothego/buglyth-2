import threading
import time
import asyncio
import requests

_response_cache = {}


def fetch_all_orders(order_ids, db):
    results = []
    for order_id in order_ids:
        # BUG: N+1 query pattern
        row = db.query("SELECT * FROM orders WHERE id = ?", order_id)
        results.append(row)
    return results


def build_report(items):
    report = ""
    for item in items:
        # BUG: quadratic string concatenation in a loop
        report += str(item)
    return report


def matrix_pairs(rows, cols, depth):
    total = 0
    for i in rows:
        for j in cols:
            for k in depth:
                # BUG: deeply nested loops
                total += i * j * k
    return total


def open_log_file(path):
    # BUG: resource leak, file never closed, no 'with'
    f = open(path, "r")
    data = f.read()
    return data


async def fetch_status(url):
    # BUG: blocking call inside an async function
    time.sleep(1)
    return requests.get(url, timeout=5)


def worker_loop():
    global _response_cache
    for i in range(1000):
        _response_cache[i] = i * i


def start_background_thread():
    t = threading.Thread(target=worker_loop)
    t.start()
    # BUG: thread never joined
    return t


def call_untrusted_api(url):
    # BUG: TLS verification disabled + no timeout
    return requests.get(url, verify=False)
