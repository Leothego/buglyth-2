import threading


def start_worker(task):
    worker = threading.Thread(target=task)
    worker.start()