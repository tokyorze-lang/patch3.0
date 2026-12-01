from pathlib import Path
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
from .scanner import analyze_file, load_rules
import time

class PinkCyberHandler(FileSystemEventHandler):
    def __init__(self, callback):
        self.rules = load_rules()
        self.callback = callback
    def on_created(self, event):
        if not event.is_directory:
            self.inspect(event.src_path, "Criado")
    def on_modified(self, event):
        if not event.is_directory:
            self.inspect(event.src_path, "Modificado")
    def inspect(self, raw_path, event_type):
        path = Path(raw_path)
        if path.exists() and path.is_file():
            result = analyze_file(path, self.rules)
            self.callback(event_type, result)

def start_monitor(folder, callback):
    folder = Path(folder).expanduser().resolve()
    if not folder.is_dir():
        raise NotADirectoryError(str(folder))
    observer = Observer()
    observer.schedule(PinkCyberHandler(callback), str(folder), recursive=True)
    observer.start()
    return observer
