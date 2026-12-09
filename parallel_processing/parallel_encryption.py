from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from security.encryption import encrypt_file


def encrypt_files_parallel(files: list[str], output_dir: str, key: bytes,
                           max_workers: int = 4) -> list[str]:
    """Encrypt multiple independent files concurrently and return output paths."""
    if max_workers < 1:
        raise ValueError("max_workers must be at least 1")
    destination = Path(output_dir)
    destination.mkdir(parents=True, exist_ok=True)

    def _encrypt(source_name: str) -> str:
        source = Path(source_name)
        target = destination / f"{source.name}.enc"
        return encrypt_file(str(source), str(target), key)

    results = []
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = [executor.submit(_encrypt, name) for name in files]
        for future in as_completed(futures):
            results.append(future.result())
    return sorted(results)
