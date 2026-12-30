# Tutaj jest np benchmark argona, i aktualizacje (ale to w przyszłości, bo teraz nie mam czasu)
"""
others.py - Funkcje pomocnicze i benchmark Argon2ID dla SafePad
Autor: Szofer
Licencja: MIT
"""

import os
import time
import tempfile
import shutil
import json
from datetime import datetime
import multiprocessing


def secure_delete(file_path, passes=3, chunk_size=16 * 1024 * 1024):
    """
    Bezpiecznie usuwa plik poprzez nadpisanie go losowymi danymi.
    """
    if not os.path.exists(file_path):
        return
    
    try:
        file_size = os.path.getsize(file_path)
        
        with open(file_path, 'r+b') as f:
            for _ in range(passes):
                f.seek(0)
                remaining = file_size
                while remaining > 0:
                    write_size = min(chunk_size, remaining)
                    f.write(os.urandom(write_size))
                    remaining -= write_size
                f.flush()
                os.fsync(f.fileno())
        
        # Usuń plik
        os.remove(file_path)
        
    except Exception as e:
        print(f"Błąd bezpiecznego usuwania {file_path}: {e}")
        # Fallback - zwykłe usunięcie
        try:
            os.remove(file_path)
        except:
            pass


def format_file_size(size_bytes):
    """
    Formatuje rozmiar pliku w czytelny sposób.
    
    Args:
        size_bytes: Rozmiar w bajtach
    
    Returns:
        string: Sformatowany rozmiar (np. "1.5 MB")
    """
    for unit in ['B', 'KB', 'MB', 'GB', 'TB']:
        if size_bytes < 1024.0:
            return f"{size_bytes:.1f} {unit}"
        size_bytes /= 1024.0
    return f"{size_bytes:.1f} PB"


def get_temp_file_path(prefix="safepad"):
    """
    Zwraca ścieżkę do tymczasowego pliku.
    
    Args:
        prefix: Prefiks nazwy pliku
    
    Returns:
        string: Ścieżka do tymczasowego pliku
    """
    temp_dir = tempfile.gettempdir()
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    return os.path.join(temp_dir, f"{prefix}_{timestamp}.tmp")


def check_password_requirements(password, settings):
    """
    Sprawdza hasło pod kątem wymagań skonfigurowanych w ustawieniach
    aplikacji (długość minimalna, wielkie/małe litery, cyfry, znaki
    specjalne). Wcześniej te ustawienia były zapisywane i pokazywane w
    oknie Ustawień, ale nigdzie faktycznie nie były egzekwowane przy
    tworzeniu nowego hasła - były czysto kosmetyczne.
    
    Args:
        password: Hasło do sprawdzenia
        settings: Słownik ustawień (z Registryconf.load_settings())
    
    Returns:
        tuple(bool, list[str]): (czy_spelnia_wymagania, lista_opisow_bledow)
    """
    errors = []
    
    min_length = settings.get("password_min_length", 8)
    if len(password) < min_length:
        errors.append(f"Hasło musi mieć co najmniej {min_length} znaków")
    
    if settings.get("password_require_upper", True) and not any(c.isupper() for c in password):
        errors.append("Hasło musi zawierać przynajmniej jedną wielką literę")
    
    if settings.get("password_require_lower", True) and not any(c.islower() for c in password):
        errors.append("Hasło musi zawierać przynajmniej jedną małą literę")
    
    if settings.get("password_require_number", True) and not any(c.isdigit() for c in password):
        errors.append("Hasło musi zawierać przynajmniej jedną cyfrę")
    
    if settings.get("password_require_special", False):
        special_chars = set("!@#$%^&*()-_=+[]{}|;:'\",.<>/?`~\\")
        if not any(c in special_chars for c in password):
            errors.append("Hasło musi zawierać przynajmniej jeden znak specjalny")
    
    return (len(errors) == 0, errors)


def ensure_directory_exists(directory_path):
    """
    Tworzy katalog jeśli nie istnieje.
    
    Args:
        directory_path: Ścieżka do katalogu
    """
    if not os.path.exists(directory_path):
        os.makedirs(directory_path, exist_ok=True)




def get_app_data_dir():
    """
    Zwraca ścieżkę do katalogu danych aplikacji.
    
    Returns:
        string: Ścieżka do katalogu %APPDATA%/SafePad
    """
    app_data = os.environ.get('APPDATA', '')
    if not app_data:
        app_data = os.path.expanduser('~')
    
    return os.path.join(app_data, 'SafePad')


def clear_temp_files(keep_last=5):
    """
    Czyści stare pliki tymczasowe.
    
    Args:
        keep_last: Liczba plików do zachowania
    """
    temp_dir = tempfile.gettempdir()
    
    try:
        files = []
        for f in os.listdir(temp_dir):
            if f.startswith("safepad_") and f.endswith(".tmp"):
                file_path = os.path.join(temp_dir, f)
                files.append((os.path.getmtime(file_path), file_path))
        
        # Sortuj według czasu modyfikacji (od najstarszych)
        files.sort()
        
        # Usuń starsze pliki
        for i, (_, file_path) in enumerate(files[:-keep_last] if len(files) > keep_last else []):
            try:
                os.remove(file_path)
            except:
                pass
                
    except Exception as e:
        print(f"Błąd czyszczenia plików tymczasowych: {e}")


# ------------------------- BENCHMARK ARGON2ID -------------------------

class _BenchmarkCancelled(Exception):
    """Sygnalizuje, że użytkownik poprosił o anulowanie benchmarku Argon2ID
    (współpracujące przerwanie, sprawdzane między kolejnymi wywołaniami
    Argon2 - patrz Argon2Benchmark.run_benchmark)."""
    pass


class Argon2Benchmark:
    """
    Benchmark dla Argon2ID - dostosowuje parametry do możliwości komputera.
    """
    
    # Docelowy czas JEDNEGO wyprowadzenia klucza (sekundy).
    # "high" to kaskada = dwa wyprowadzenia, więc odblokowanie trwa ok. 8 s.
    TARGETS = {"low": 1.0, "medium": 3.0, "high": 4.0}
    # Górny limit pamięci (KiB) dla poziomu
    MEMORY_CAPS = {"low": 256 * 1024, "medium": 1024 * 1024, "high": 2048 * 1024}
    # Poniżej tych wartości nie schodzimy
    FLOORS = {"low": (16 * 1024, 2), "medium": (64 * 1024, 3), "high": (256 * 1024, 3)}
    MEMORY_STEP = 16 * 1024
    MAX_TIME_COST = 100
    MAX_PARALLELISM = min(4, multiprocessing.cpu_count())
    REPEATS = 3

    @staticmethod
    def _memory_limit_kib():
        """Najwyżej 1/4 całego RAM i 1/2 aktualnie wolnego."""
        import ctypes

        class MemoryStatus(ctypes.Structure):
            _fields_ = [("dwLength", ctypes.c_uint32), ("dwMemoryLoad", ctypes.c_uint32)] + [
                (name, ctypes.c_uint64) for name in (
                    "ullTotalPhys", "ullAvailPhys", "ullTotalPageFile",
                    "ullAvailPageFile", "ullTotalVirtual", "ullAvailVirtual",
                    "ullAvailExtendedVirtual")]

        status = MemoryStatus()
        status.dwLength = ctypes.sizeof(status)
        try:
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):
                return min(status.ullTotalPhys // 4, status.ullAvailPhys // 2) // 1024
        except (AttributeError, OSError):
            pass
        return 512 * 1024

    @classmethod
    def run_benchmark(cls, progress_callback=None, status_callback=None, cancel_check=None):
        """Dobiera osobny profil Argon2id dla każdego poziomu.

        Returns:
            dict: {"m", "t", "p"} poziomu medium oraz "levels" z trzema profilami.

        Raises:
            _BenchmarkCancelled: jeśli cancel_check zwróciło True.
        """
        import argon2

        salt = os.urandom(16)
        p = cls.MAX_PARALLELISM
        limit = cls._memory_limit_kib()

        def measure(m, t):
            # Najlepszy z kilku pomiarów: chwilowe obciążenie nie zaniża wyniku
            best = float("inf")
            for _ in range(cls.REPEATS):
                if cancel_check is not None and cancel_check():
                    raise _BenchmarkCancelled()
                start = time.perf_counter()
                argon2.low_level.hash_secret_raw(
                    secret=b"benchmark", salt=salt, time_cost=t,
                    memory_cost=m, parallelism=p, hash_len=32,
                    type=argon2.low_level.Type.ID)
                best = min(best, time.perf_counter() - start)
            return best

        measure(16 * 1024, 1)  # rozgrzewka

        levels = {}
        for index, (level, target) in enumerate(cls.TARGETS.items()):
            if status_callback:
                status_callback(f"Dobieranie parametrów: {level}...")
            floor_m, floor_t = cls.FLOORS[level]
            m = max(floor_m, min(cls.MEMORY_CAPS[level], limit))
            m -= m % cls.MEMORY_STEP

            # Najpierw jak najwięcej pamięci (przy minimalnym t), potem iteracje
            while True:
                try:
                    elapsed = measure(m, floor_t)
                except argon2.exceptions.HashingError:
                    if m <= floor_m:
                        raise
                    m = max(floor_m, m // 2)
                    continue
                if elapsed <= target or m <= floor_m:
                    break
                smaller = int(m * target / elapsed)
                m = max(floor_m, smaller - smaller % cls.MEMORY_STEP)

            t = max(floor_t, min(cls.MAX_TIME_COST, int(floor_t * target / elapsed)))
            # Weryfikacja pełnym pomiarem i korekta w obie strony
            for _ in range(2):
                elapsed = measure(m, t)
                corrected = max(floor_t, min(cls.MAX_TIME_COST, round(t * target / elapsed)))
                if corrected == t:
                    break
                t = corrected

            levels[level] = {"m": m, "t": t, "p": p}
            if status_callback:
                status_callback(f"{level}: {m // 1024} MB, t={t}, p={p}")
            if progress_callback:
                progress_callback(int((index + 1) / len(cls.TARGETS) * 100))

        return {**levels["medium"], "levels": levels}

    @classmethod
    def get_level_params(cls, benchmark_results):
        """Zwraca zmierzone profile (kopie) dla low, medium i high."""
        return {level: dict(params) for level, params in benchmark_results["levels"].items()}

    @classmethod
    def save_benchmark_results(cls, registry_conf, results):
        """
        Zapisuje wyniki benchmarku do rejestru.
        
        Args:
            registry_conf: Klasa Registryconf
            results: Wyniki benchmarku
        """
        levels = cls.get_level_params(results)
        
        for level, params in levels.items():
            registry_conf.save_argon_conf(level, params)
        
        # Zapisz informację o ostatnim benchmarku
        try:
            import winreg
            key = winreg.CreateKey(winreg.HKEY_CURRENT_USER, registry_conf.REG_PATH)
            winreg.SetValueEx(key, "last_benchmark_time", 0, winreg.REG_SZ, 
                            datetime.now().isoformat())
            winreg.SetValueEx(key, "last_benchmark_params", 0, winreg.REG_SZ, 
                            json.dumps(results))
            winreg.CloseKey(key)
        except:
            pass


# ------------------------- SZYBKIE PARAMETRY DLA SŁABSZYCH KOMPUTERÓW -------------------------

def get_fallback_params():
    """
    Zwraca bezpieczne domyślne parametry dla słabszych komputerów.
    
    Returns:
        dict: Parametry dla poziomów low, medium, high
    """
    cpu_count = multiprocessing.cpu_count()
    
    return {
        "low": {
            "m": 16 * 1024,      # 16 MB
            "t": 1,              # 1 iteracja
            "p": 1               # 1 wątek
        },
        "medium": {
            "m": 64 * 1024,      # 64 MB
            "t": 2,              # 2 iteracje
            "p": min(2, cpu_count)  # 2 wątki lub mniej
        },
        "high": {
            "m": 256 * 1024,     # 256 MB
            "t": 3,              # 3 iteracje
            "p": min(4, cpu_count)  # 4 wątki lub mniej
        }
    }


def get_quick_params():
    """
    Zwraca szybkie parametry dla bardzo słabych komputerów (netbooki, starsze maszyny).
    
    Returns:
        dict: Szybkie parametry
    """
    return {
        "m": 8 * 1024,      # 8 MB
        "t": 1,             # 1 iteracja
        "p": 1              # 1 wątek
    }


def is_benchmark_needed(registry_conf, max_age_days=30):
    """
    Sprawdza czy potrzebny jest nowy benchmark.
    
    Args:
        registry_conf: Klasa Registryconf
        max_age_days: Maksymalny wiek benchmarku w dniach
    
    Returns:
        bool: True jeśli potrzebny nowy benchmark
    """
    try:
        import winreg
        key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, registry_conf.REG_PATH, 0, winreg.KEY_READ)
        
        try:
            last_time_str, _ = winreg.QueryValueEx(key, "last_benchmark_time")
            last_time = datetime.fromisoformat(last_time_str)
            days_old = (datetime.now() - last_time).days
            winreg.CloseKey(key)
            
            return days_old > max_age_days
        except:
            winreg.CloseKey(key)
            return True
            
    except:
        return True