from __future__ import annotations

import os
import queue
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterable, Optional


@dataclass(slots=True)
class RawLogLine:
    source_file: str
    line: str
    read_at: float


class FileTailState:
    def __init__(self, path: str) -> None:
        self.path = path
        self.file_obj = None
        self.inode: Optional[int] = None
        self.offset = 0

    def open_file(self) -> None:
        self.close()
        file_obj = open(self.path, "r", encoding="utf-8", errors="replace")
        stat = os.fstat(file_obj.fileno())
        self.inode = stat.st_ino
        file_obj.seek(0, os.SEEK_END)
        self.offset = file_obj.tell()
        self.file_obj = file_obj

    def close(self) -> None:
        if self.file_obj:
            self.file_obj.close()
        self.file_obj = None
        self.inode = None
        self.offset = 0


class LogWatcher:
    def __init__(self, files: Iterable[str], output_queue: queue.Queue[RawLogLine], poll_interval: float = 0.5):
        self.files = list(files)
        self.output_queue = output_queue
        self.poll_interval = poll_interval
        self._states: Dict[str, FileTailState] = {path: FileTailState(path) for path in self.files}
        self._stop_event = threading.Event()
        self._thread = threading.Thread(target=self._run_loop, daemon=True, name="LogWatcher")

    def start(self) -> None:
        for state in self._states.values():
            if Path(state.path).exists():
                state.open_file()
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        self._thread.join(timeout=5)
        for state in self._states.values():
            state.close()

    def _run_loop(self) -> None:
        while not self._stop_event.is_set():
            for path, state in self._states.items():
                try:
                    self._read_new_lines(path, state)
                except Exception:
                    continue
            time.sleep(self.poll_interval)

    def _read_new_lines(self, path: str, state: FileTailState) -> None:
        if not Path(path).exists():
            state.close()
            return

        if state.file_obj is None:
            state.open_file()
            return

        stat = os.stat(path)
        rotated = state.inode is not None and state.inode != stat.st_ino
        truncated = state.offset > stat.st_size
        if rotated or truncated:
            state.open_file()
            return

        state.file_obj.seek(state.offset)
        while True:
            line = state.file_obj.readline()
            if not line:
                break
            state.offset = state.file_obj.tell()
            payload = RawLogLine(source_file=path, line=line.rstrip("\n"), read_at=time.time())
            try:
                self.output_queue.put_nowait(payload)
            except queue.Full:
                pass
