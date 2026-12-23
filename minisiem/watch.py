"""Follow a growing log file, like `tail -F`."""
import os
import time


class Follower:
    """Return the complete lines added since the last call. Copes with rotation and truncation."""

    def __init__(self, path):
        self.path = path
        self.inode = None
        self.position = 0

    def read(self):
        try:
            with open(self.path, "rb") as log:
                info = os.fstat(log.fileno())
                if info.st_ino != self.inode or info.st_size < self.position:
                    self.inode, self.position = info.st_ino, 0
                log.seek(self.position)
                data = log.read()
        except FileNotFoundError:
            return []
        # leave a half-written last line for next time
        end = data.rfind(b"\n") + 1
        self.position += end
        return data[:end].decode("utf-8", errors="replace").splitlines()


def watch(path, handle, interval=1.0):
    follower = Follower(path)
    while True:
        lines = follower.read()
        if lines:
            handle(lines)
        time.sleep(interval)
