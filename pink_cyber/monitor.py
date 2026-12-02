
"""Monitoramento de arquivos limitado à pasta escolhida pelo usuário."""
from pathlib import Path
from threading import Lock, Timer

from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

from .ai_engine import analyze_with_intelligence
from .scanner import load_rules


class PinkCyberHandler(FileSystemEventHandler):
    def __init__(self, callback, debounce_seconds=0.8):
        self.rules = load_rules()
        self.callback = callback
        self.debounce_seconds = debounce_seconds
        self._lock = Lock()
        self._pending = {}

    def on_created(self, event):
        if not event.is_directory:
            self._schedule(event.src_path, "Criado")

    def on_modified(self, event):
        if not event.is_directory:
            self._schedule(event.src_path, "Modificado")

    def on_moved(self, event):
        if not event.is_directory:
            self._schedule(event.dest_path, "Movido para")

    def _schedule(self, raw_path, event_type):
        path = str(Path(raw_path))

        with self._lock:
            previous = self._pending.pop(path, None)

            if previous:
                previous.cancel()

            timer = Timer(
                self.debounce_seconds,
                self._inspect,
                args=(path, event_type)
            )

            timer.daemon = True
            self._pending[path] = timer
            timer.start()

    def _inspect(self, raw_path, event_type):
        with self._lock:
            self._pending.pop(raw_path, None)

        path = Path(raw_path)

        try:
            if path.exists() and path.is_file():
                result = analyze_with_intelligence(path, self.rules)
                self.callback(event_type, result)
        except OSError:
            return

    def close(self):
        with self._lock:
            timers = list(self._pending.values())
            self._pending.clear()

        for timer in timers:
            timer.cancel()


def start_monitor(folder, callback):
    folder = Path(folder).expanduser().resolve()

    if not folder.is_dir():
        raise NotADirectoryError(str(folder))

    handler = PinkCyberHandler(callback)
    observer = Observer()
    observer.schedule(handler, str(folder), recursive=True)
    observer.start()

    observer.pink_cyber_handler = handler
    return observer
