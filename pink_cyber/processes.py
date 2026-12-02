
import psutil


def list_processes():
    results = []

    for proc in psutil.process_iter([
        "pid", "name", "exe", "username", "create_time"
    ]):
        try:
            info = proc.info

            results.append({
                "pid": info.get("pid"),
                "name": info.get("name"),
                "executable": info.get("exe"),
                "username": info.get("username"),
                "create_time": info.get("create_time"),
                "note": (
                    "Inventário informativo; nenhum processo "
                    "foi encerrado."
                )
            })

        except (
            psutil.NoSuchProcess,
            psutil.AccessDenied,
            psutil.ZombieProcess
        ):
            continue

    return results
