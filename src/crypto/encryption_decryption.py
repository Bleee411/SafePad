import os
import json
import hmac
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from pyserpent import serpent_cbc_encrypt, serpent_cbc_decrypt
from cryptography.hazmat.primitives import hashes
import argon2
import struct
import winreg
import base64
import ctypes
from ctypes import wintypes


# ------------------------------- Ochrona sekretów przez Windows DPAPI -------------------------------
# Base64 nie jest szyfrowaniem - jest trywialnie odwracalny przez każdego, kto ma
# dostęp do rejestru. Zamiast tego korzystamy z Windows DPAPI (CryptProtectData /
# CryptUnprotectData), które szyfruje dane kluczem powiązanym z kontem
# zalogowanego użytkownika Windows - inny użytkownik/proces nie odczyta sekretu
# nawet mając pełny odczyt rejestru bieżącego użytkownika.

class _DATA_BLOB(ctypes.Structure):
    _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]


def _to_blob(data: bytes):
    """Tworzy _DATA_BLOB wskazujący na dane.

    HOTFIX: wcześniej bufor (`ctypes.create_string_buffer`) był zmienną
    lokalną i nie miał żadnej referencji po powrocie z tej funkcji - CPython
    mógł go zwolnić (garbage collector) zanim CryptProtectData/CryptUnprotectData
    zdążyło odczytać wskazywaną pamięć, co dawało losowe awaria/uszkodzone dane.
    Zwracamy teraz PARĘ (blob, buf) i wołający MUSI utrzymać `buf` żywy przez
    cały czas trwania wywołania Win32 (patrz użycie poniżej)."""
    buf = ctypes.create_string_buffer(data, len(data))
    blob = _DATA_BLOB(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    return blob, buf


def _configure_dpapi_signatures(crypt32, kernel32):
    """Ustawia argtypes/restype dla funkcji Win32, żeby ctypes nie obcinał
    wskaźników na platformach 64-bitowych (domyślnie ctypes zakłada int)."""
    crypt32.CryptProtectData.argtypes = [
        ctypes.POINTER(_DATA_BLOB), wintypes.LPCWSTR, ctypes.POINTER(_DATA_BLOB),
        ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(_DATA_BLOB)
    ]
    crypt32.CryptProtectData.restype = wintypes.BOOL
    crypt32.CryptUnprotectData.argtypes = crypt32.CryptProtectData.argtypes
    crypt32.CryptUnprotectData.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p


def dpapi_protect(data: bytes) -> bytes:
    """Szyfruje dane za pomocą Windows DPAPI (powiązane z bieżącym użytkownikiem)."""
    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    _configure_dpapi_signatures(crypt32, kernel32)

    in_blob, _in_buf = _to_blob(data)  # _in_buf musi żyć do końca wywołania poniżej
    out_blob = _DATA_BLOB()

    ok = crypt32.CryptProtectData(
        ctypes.byref(in_blob), None, None, None, None, 0, ctypes.byref(out_blob)
    )
    if not ok:
        raise OSError("CryptProtectData nie powiodło się")

    try:
        result = ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        kernel32.LocalFree(out_blob.pbData)

    return result


def dpapi_unprotect(data: bytes) -> bytes:
    """Odszyfrowuje dane zapisane przez dpapi_protect()."""
    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    _configure_dpapi_signatures(crypt32, kernel32)

    in_blob, _in_buf = _to_blob(data)  # _in_buf musi żyć do końca wywołania poniżej
    out_blob = _DATA_BLOB()

    ok = crypt32.CryptUnprotectData(
        ctypes.byref(in_blob), None, None, None, None, 0, ctypes.byref(out_blob)
    )
    if not ok:
        raise OSError("CryptUnprotectData nie powiodło się (inny użytkownik/komputer?)")

    try:
        result = ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        kernel32.LocalFree(out_blob.pbData)

    return result


# ------------------------------- Konfiguracja Parametrów Argona -------------------------------

class Registryconf:
    REG_PATH = r"Software\SafePad"
    
    DEFAULT_ARGON_PARAMS = {
        "low": {"m": 16 * 1024, "t": 2, "p": 1},
        "medium": {"m": 64 * 1024, "t": 3, "p": 2},
        "high": {"m": 512 * 1024, "t": 4, "p": 4}
    }
    
    @classmethod
    def load_legacy_params(cls):
        """Kopia parametrów dla starych plików ({} jeśli jej nie ma)."""
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, cls.REG_PATH, 0, winreg.KEY_READ) as key:
                return json.loads(winreg.QueryValueEx(key, "argon_legacy")[0])
        except (OSError, ValueError):
            return {}

    @classmethod
    def _backup_legacy_params(cls):
        try:
            with winreg.CreateKey(winreg.HKEY_CURRENT_USER, cls.REG_PATH) as key:
                try:
                    winreg.QueryValueEx(key, "argon_legacy")
                    return  # kopia już jest - nie nadpisujemy
                except FileNotFoundError:
                    pass
            snapshot = {level: cls.load_argon_conf(level) for level in cls.DEFAULT_ARGON_PARAMS}
            with winreg.CreateKey(winreg.HKEY_CURRENT_USER, cls.REG_PATH) as key:
                winreg.SetValueEx(key, "argon_legacy", 0, winreg.REG_SZ, json.dumps(snapshot))
        except OSError as e:
            print(f"Błąd kopii parametrów Argon2: {e}")

    @classmethod
    def save_argon_conf(cls, encryption_level, params):
        """Zapisuje parametry Argon2 dla danego poziomu"""
        # Jednorazowa kopia sprzed pierwszej zmiany - potrzebna starym plikom
        cls._backup_legacy_params()
        try:
            key = winreg.CreateKey(winreg.HKEY_CURRENT_USER, cls.REG_PATH)
            params_json = json.dumps(params)
            winreg.SetValueEx(key, f"argon_{encryption_level}", 0, winreg.REG_SZ, params_json)
            winreg.CloseKey(key)
            return True
        except Exception as e:
            print(f"Błąd zapisu Argon2: {e}")
            return False
    
    @classmethod
    def load_argon_conf(cls, encryption_level=None):
        """Ładuje parametry Argon2 z rejestru"""
        try:
            key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, cls.REG_PATH, 0, winreg.KEY_READ)
            
            if encryption_level is None:
                try:
                    encryption_level, _ = winreg.QueryValueEx(key, "encryption_level")
                except:
                    encryption_level = "medium"
            
            try:
                params_json, _ = winreg.QueryValueEx(key, f"argon_{encryption_level}")
                params = json.loads(params_json)
                winreg.CloseKey(key)
                return params
            except:
                winreg.CloseKey(key)
                return cls.DEFAULT_ARGON_PARAMS.get(encryption_level, cls.DEFAULT_ARGON_PARAMS["medium"])
            
        except FileNotFoundError:
            return cls.DEFAULT_ARGON_PARAMS.get(encryption_level, cls.DEFAULT_ARGON_PARAMS["medium"])
        except Exception as e:
            print(f"Błąd odczytu Argon2: {e}")
            return cls.DEFAULT_ARGON_PARAMS.get(encryption_level, cls.DEFAULT_ARGON_PARAMS["medium"])
    
    # ------------------------- Zapisz ustawień -------------------------
    
    @classmethod
    def save_settings(cls, settings):
        """Zapisuje wszystkie ustawienia aplikacji do rejestru"""
        try:
            key = winreg.CreateKey(winreg.HKEY_CURRENT_USER, cls.REG_PATH)
            
            # Zapisz poziom szyfrowania
            winreg.SetValueEx(key, "encryption_level", 0, winreg.REG_SZ, settings.get("encryption_level", "medium"))
            
            # Zapisz wymagania hasła
            winreg.SetValueEx(key, "password_min_length", 0, winreg.REG_DWORD, settings.get("password_min_length", 8))
            winreg.SetValueEx(key, "password_require_upper", 0, winreg.REG_DWORD, 1 if settings.get("password_require_upper", True) else 0)
            winreg.SetValueEx(key, "password_require_lower", 0, winreg.REG_DWORD, 1 if settings.get("password_require_lower", True) else 0)
            winreg.SetValueEx(key, "password_require_number", 0, winreg.REG_DWORD, 1 if settings.get("password_require_number", True) else 0)
            winreg.SetValueEx(key, "password_require_special", 0, winreg.REG_DWORD, 1 if settings.get("password_require_special", False) else 0)
            
            # Zapisz ustawienia wyglądu
            winreg.SetValueEx(key, "dark_mode", 0, winreg.REG_DWORD, 1 if settings.get("dark_mode", True) else 0)
            winreg.SetValueEx(key, "notifications", 0, winreg.REG_DWORD, 1 if settings.get("notifications", True) else 0)

            # HOTFIX: brakujący zapis minimize_to_tray - był odczytywany w
            # load_settings(), ale nigdy nie zapisywany, przez co ustawienie
            # nie przetrwało restartu aplikacji.
            winreg.SetValueEx(key, "minimize_to_tray", 0, winreg.REG_DWORD, 1 if settings.get("minimize_to_tray", False) else 0)

            # Przywracanie sesji (kopia zapasowa edytora w %TEMP%) - domyślnie WYŁĄCZONE
            winreg.SetValueEx(key, "restore_session", 0, winreg.REG_DWORD, 1 if settings.get("restore_session", False) else 0)
            
            
            winreg.CloseKey(key)
            return True
        except Exception as e:
            print(f"Błąd zapisu ustawień: {e}")
            return False
    
    @classmethod
    def load_settings(cls):
        """Ładuje wszystkie ustawienia aplikacji z rejestru"""
        default_settings = {
            "encryption_level": "medium",
            "password_min_length": 8,
            "password_require_upper": True,
            "password_require_lower": True,
            "password_require_number": True,
            "password_require_special": False,
            "dark_mode": True,
            "notifications": True,
            "minimize_to_tray": False,
            "restore_session": False,
        }
        
        try:
            key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, cls.REG_PATH, 0, winreg.KEY_READ)
            
            # Wczytaj poziom szyfrowania
            try:
                encryption_level, _ = winreg.QueryValueEx(key, "encryption_level")
                default_settings["encryption_level"] = encryption_level
            except:
                pass
            
            # Wczytaj wymagania hasła
            try:
                val, _ = winreg.QueryValueEx(key, "password_min_length")
                default_settings["password_min_length"] = val
            except:
                pass
            
            try:
                val, _ = winreg.QueryValueEx(key, "password_require_upper")
                default_settings["password_require_upper"] = bool(val)
            except:
                pass
            
            try:
                val, _ = winreg.QueryValueEx(key, "password_require_lower")
                default_settings["password_require_lower"] = bool(val)
            except:
                pass
            
            try:
                val, _ = winreg.QueryValueEx(key, "password_require_number")
                default_settings["password_require_number"] = bool(val)
            except:
                pass
            
            try:
                val, _ = winreg.QueryValueEx(key, "password_require_special")
                default_settings["password_require_special"] = bool(val)
            except:
                pass
            
            # Wczytaj ustawienia wyglądu
            try:
                val, _ = winreg.QueryValueEx(key, "dark_mode")
                default_settings["dark_mode"] = bool(val)
            except:
                pass
            
            try:
                val, _ = winreg.QueryValueEx(key, "notifications")
                default_settings["notifications"] = bool(val)
            except:
                pass
            
            try:
                val, _ = winreg.QueryValueEx(key, "minimize_to_tray")
                default_settings["minimize_to_tray"] = bool(val)
            except:
                pass

            try:
                val, _ = winreg.QueryValueEx(key, "restore_session")
                default_settings["restore_session"] = bool(val)
            except:
                pass
            
            
            winreg.CloseKey(key)
            
        except FileNotFoundError:
            # Jeśli rejestr nie istnieje, zapisz domyślne wartości
            cls.save_settings(default_settings)
        except Exception as e:
            print(f"Błąd odczytu ustawień: {e}")
        
        return default_settings
    
    @staticmethod
    def save_backup_password(password):
        try:
            key = winreg.CreateKey(winreg.HKEY_CURRENT_USER, Registryconf.REG_PATH)
            # Chronimy hasło przez Windows DPAPI (powiązane z kontem użytkownika),
            # a nie samym base64, który jest trywialnie odwracalny.
            protected = dpapi_protect(password.encode('utf-8'))
            encoded_password = base64.b64encode(protected).decode()
            winreg.SetValueEx(key, "BackupPassword", 0, winreg.REG_SZ, encoded_password)
            winreg.CloseKey(key)
            return True
        except Exception as e:
            print(f"Nie można zapisać hasła do backupów: {e}")
            return False
    
    @staticmethod
    def load_backup_password():
        try:
            key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, Registryconf.REG_PATH, 0, winreg.KEY_READ)
        except Exception as e:
            print(f"Nie można wczytać hasła do backupów: {e}")
            return None

        # HOTFIX: klucz rejestru był zamykany tylko w gałęzi FileNotFoundError -
        # jeśli QueryValueEx/base64/DPAPI zgłosiły inny wyjątek (np. uszkodzone
        # dane, błąd DPAPI po zmianie użytkownika), uchwyt rejestru zostawał
        # otwarty do końca życia procesu. Teraz zamykamy go w finally,
        # niezależnie od tego, co się stanie.
        try:
            try:
                encoded_password, _ = winreg.QueryValueEx(key, "BackupPassword")
            except FileNotFoundError:
                return None
            protected = base64.b64decode(encoded_password)
            return dpapi_unprotect(protected).decode('utf-8')
        except Exception as e:
            print(f"Nie można wczytać hasła do backupów: {e}")
            return None
        finally:
            winreg.CloseKey(key)
    
    @staticmethod
    def delete_backup_password():
        try:
            key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, Registryconf.REG_PATH, 0, winreg.KEY_SET_VALUE)
            try:
                winreg.DeleteValue(key, "BackupPassword")
            except FileNotFoundError:
                pass
            winreg.CloseKey(key)
            return True
        except Exception as e:
            print(f"Nie można usunąć hasła do backupów: {e}")
            return False

        
        
#------------------------------- Szyfrowanie -------------------------------


class EncryptionCEO:
    
    ENCRYPTION_VERSION = "V2.0"
    CASCADE_VERSION = "V3.0"
    # Formaty z parametrami Argon2 w nagłówku
    ENCRYPTION_VERSION_KDF = b"V2.K"
    CASCADE_VERSION_KDF = b"V3.K"
    SALT_SIZE = 16
    NONCE_SIZE = 12
    SERPENT_KEY_SIZE = 32
    SERPENT_BLOCK_SIZE = 16
    
    def __init__(self, encryption_level=None):
        if encryption_level is None:
            settings = Registryconf.load_settings()
            encryption_level = settings.get("encryption_level", "medium")
        
        self.encryption_level = encryption_level
        self.argon_params = Registryconf.load_argon_conf(self.encryption_level)
        self.use_cascade = (self.encryption_level == "high")
        
    def generate_key(self, password, salt, params=None):
        """Generuje klucz AES (256 bit)"""
        params = params or self.argon_params
        try:
            key = argon2.low_level.hash_secret_raw(
                secret=password.encode('utf-8'),
                salt=salt,
                time_cost=params['t'],
                memory_cost=params['m'],
                parallelism=params['p'],
                hash_len=32,
                type=argon2.low_level.Type.ID
            )
            return key
        except Exception as e:
            print(f"Błąd generowania klucza AES: {e}")
            raise
    
    def generate_serpent_key(self, password, salt, params=None):
        """
        Generuje osobny klucz dla Serpent (256 bit).

        UWAGA: `salt` przekazywany tutaj (serpent_salt) jest już od początku
        generowany niezależnym wywołaniem os.urandom(), oddzielnym od
        aes_salt użytego w generate_key(). Poniższe XOR z 0xAA nie dodaje
        więc żadnej realnej separacji kryptograficznej ponad to, co daje
        sama niezależna losowość salta - jest nieszkodliwe, ale zbędne.
        CELOWO NIE usuwamy/zmieniamy tej transformacji: zmiana sposobu
        wyprowadzania klucza złamałaby kompatybilność wsteczną i
        uniemożliwiła odszyfrowanie plików zaszyfrowanych wcześniejszymi
        wersjami aplikacji.
        """
        params = params or self.argon_params
        try:
            different_salt = bytes([b ^ 0xAA for b in salt])
            key = argon2.low_level.hash_secret_raw(
                secret=password.encode('utf-8'),
                salt=different_salt,
                time_cost=params['t'],
                memory_cost=params['m'],
                parallelism=params['p'],
                hash_len=32,
                type=argon2.low_level.Type.ID
            )
            return key
        except Exception as e:
            print(f"Błąd generowania klucza Serpent: {e}")
            raise
    
    @staticmethod
    def _pad_pkcs7(data, block_size=16):
        """Dodaje padding PKCS7"""
        padding_length = block_size - (len(data) % block_size)
        padding = bytes([padding_length] * padding_length)
        return data + padding
    
    @staticmethod
    def _unpad_pkcs7(padded_data, block_size=16):
        """Usuwa padding PKCS7.

        Weryfikuje WSZYSTKIE bajty paddingu (nie tylko ostatni) w czasie
        stałym (hmac.compare_digest), żeby nie dawać atakującemu żadnej
        dodatkowej informacji o tym, w którym miejscu padding jest
        nieprawidłowy (ochrona przed atakiem typu padding oracle)."""
        if len(padded_data) < block_size or len(padded_data) % block_size != 0:
            raise ValueError("Nieprawidłowy padding")

        padding_length = padded_data[-1]
        if padding_length < 1 or padding_length > block_size:
            raise ValueError("Nieprawidłowy padding")

        expected = bytes([padding_length]) * padding_length
        actual = padded_data[-padding_length:]
        if not hmac.compare_digest(actual, expected):
            raise ValueError("Nieprawidłowy padding")

        return padded_data[:-padding_length]
    
    def encrypt_data(self, password, data):
        """Szyfruje dane AES-GCM lub AES-GCM + Serpent-CBC"""
        if self.use_cascade:
            return self._encrypt_cascade(password, data)
        else:
            return self._encrypt_aes_only(password, data)
    
    def _encrypt_aes_only(self, password, data):
        """Szyfrowanie tylko AES-GCM"""
        salt = os.urandom(self.SALT_SIZE)
        nonce = os.urandom(self.NONCE_SIZE)
        
        params = dict(self.argon_params)
        key = self.generate_key(password, salt, params)
        
        aesgcm = AESGCM(key)
        encrypted_data = aesgcm.encrypt(nonce, data, None)
        
        result = (
            self.ENCRYPTION_VERSION_KDF +
            self._pack_params(params) +
            salt +
            nonce +
            encrypted_data
        )
        
        return result
    
    def _encrypt_cascade(self, password, data):
        """Szyfrowanie kaskadowe: najpierw AES-GCM, potem Serpent-CBC"""
        # Krok 1: Szyfrowanie AES-GCM
        aes_salt = os.urandom(self.SALT_SIZE)
        aes_nonce = os.urandom(self.NONCE_SIZE)
        params = dict(self.argon_params)
        aes_key = self.generate_key(password, aes_salt, params)
        
        aesgcm = AESGCM(aes_key)
        aes_encrypted = aesgcm.encrypt(aes_nonce, data, None)
        
        # Krok 2: Szyfrowanie Serpent-CBC
        serpent_salt = os.urandom(self.SALT_SIZE)
        serpent_iv = os.urandom(self.SERPENT_BLOCK_SIZE)
        serpent_key = self.generate_serpent_key(password, serpent_salt, params)
        
        # Padding PKCS7
        padded_data = self._pad_pkcs7(aes_encrypted, self.SERPENT_BLOCK_SIZE)
        
        # Szyfrowanie Serpent - IV jako część danych
        # Format: IV(16 bajtów) + dane
        combined_data = serpent_iv + padded_data
        serpent_encrypted = serpent_cbc_encrypt(serpent_key, combined_data)
        
        # Format: V3.0 + AES_SALT(16) + AES_NONCE(12) + SERPENT_SALT(16) + DANE
        # UWAGA: Nie zapisujemy osobno IV, bo jest w zaszyfrowanych danych
        result = (
            self.CASCADE_VERSION_KDF +
            self._pack_params(params) +
            aes_salt +
            aes_nonce +
            serpent_salt +
            serpent_encrypted
        )
        
        return result
    
    @staticmethod
    def _pack_params(params):
        return struct.pack(">IIB", params["m"], params["t"], params["p"])

    @staticmethod
    def _unpack_params(raw):
        if len(raw) != 9:
            raise ValueError("Dane są za krótkie albo uszkodzone")
        m, t, p = struct.unpack(">IIB", raw)
        # Limity chronią przed spreparowanym plikiem (np. żądanie 4 TB RAM)
        if not (1 <= p <= 64 and 8 * p <= m <= 4 * 1024 * 1024 and 1 <= t <= 100):
            raise ValueError("Nieprawidłowe parametry w nagłówku pliku")
        return {"m": m, "t": t, "p": p}

    def _legacy_candidates(self, levels):
        """Parametry, którymi mógł powstać plik w starym formacie."""
        sources = [
            Registryconf.load_legacy_params(),
            {level: Registryconf.load_argon_conf(level) for level in levels},
            Registryconf.DEFAULT_ARGON_PARAMS,
        ]
        candidates = []
        for source in sources:
            for level in levels:
                params = source.get(level)
                if params and params not in candidates:
                    candidates.append(params)
        return candidates

    def decrypt_data(self, password, encrypted_data):
        """Odszyfrowuje dane (nowe i stare formaty)."""
        if len(encrypted_data) < 4:
            raise ValueError("Dane są za krótkie")

        version = encrypted_data[:4]

        if version in (self.CASCADE_VERSION_KDF, self.ENCRYPTION_VERSION_KDF):
            header = 4 + struct.calcsize(">IIB")
            params = self._unpack_params(encrypted_data[4:header])
            decrypt = (self._decrypt_cascade if version == self.CASCADE_VERSION_KDF
                       else self._decrypt_aes_only)
            # Reszta układu jest jak w starym formacie (4 bajty wersji + dane)
            return decrypt(password, version + encrypted_data[header:], params)

        if version == self.CASCADE_VERSION.encode('utf-8'):
            decrypt, levels = self._decrypt_cascade, ("high",)
        elif version == self.ENCRYPTION_VERSION.encode('utf-8'):
            decrypt, levels = self._decrypt_aes_only, ("medium", "low")
        else:
            raise ValueError("Nieobsługiwana wersja szyfrowania")

        error = ValueError("Nieprawidłowe hasło lub uszkodzone dane")
        for params in self._legacy_candidates(levels):
            try:
                return decrypt(password, encrypted_data, params)
            except ValueError as e:
                error = e
        raise error

    def _decrypt_aes_only(self, password, encrypted_data, params):
        """Odszyfrowanie tylko AES-GCM"""
        header_size = 4 + self.SALT_SIZE + self.NONCE_SIZE
        if len(encrypted_data) < header_size:
            raise ValueError("Dane są za krótkie albo uszkodzone")
        
        salt = encrypted_data[4:4 + self.SALT_SIZE]
        nonce = encrypted_data[4 + self.SALT_SIZE:header_size]
        ciphertext = encrypted_data[header_size:]
        
        try:
            key = self.generate_key(password, salt, params)
            aesgcm = AESGCM(key)
            decrypted_data = aesgcm.decrypt(nonce, ciphertext, None)
        except Exception:
            raise ValueError("Nieprawidłowe hasło lub uszkodzone dane")

        return decrypted_data
    
    def _decrypt_cascade(self, password, encrypted_data, params):
        """
        Odszyfrowanie kaskadowe: najpierw Serpent-CBC, potem AES-GCM
        Format: V3.0 + AES_SALT(16) + AES_NONCE(12) + SERPENT_SALT(16) + ZASZYFROWANE_DANE
        Zaszyfrowane dane zawierają: IV(16) + AES_ENCRYPTED
        """
        min_length = 4 + self.SALT_SIZE + self.NONCE_SIZE + self.SALT_SIZE + 16
        if len(encrypted_data) < min_length:
            raise ValueError("Dane są za krótkie dla formatu kaskadowego")
        
        # Parsuj nagłówek
        pos = 4
        
        aes_salt = encrypted_data[pos:pos + self.SALT_SIZE]
        pos += self.SALT_SIZE
        
        aes_nonce = encrypted_data[pos:pos + self.NONCE_SIZE]
        pos += self.NONCE_SIZE
        
        serpent_salt = encrypted_data[pos:pos + self.SALT_SIZE]
        pos += self.SALT_SIZE
        
        # Reszta to zaszyfrowane dane Serpent (zawierające IV + dane AES)
        serpent_encrypted = encrypted_data[pos:]
        
        # UWAGA - ochrona przed atakiem typu padding oracle:
        # Poniższe dwa etapy (deszyfrowanie/unpad Serpent-CBC oraz weryfikacja
        # tagu AES-GCM) CELOWO zgłaszają identyczny, ogólny komunikat błędu.
        # Wcześniej każdy etap miał inny tekst błędu ("błąd Serpent" vs
        # "błąd AES-GCM"), co pozwalało atakującemu - przez obserwację, który
        # komunikat się pojawia dla spreparowanych danych - odróżnić błąd
        # paddingu CBC od błędu autentykacji GCM. To klasyczny warunek do
        # ataku Vaudenay'a (CBC padding oracle), niezależny od siły hasła.
        # Nie zmieniaj poniższego zachowania bez zachowania jednego,
        # nieodróżnialnego komunikatu błędu dla obu etapów.
        generic_error = "Nieprawidłowe hasło lub uszkodzone dane"


        try:
            serpent_key = self.generate_serpent_key(password, serpent_salt, params)
            aes_key = self.generate_key(password, aes_salt, params)
        except Exception:
            raise ValueError(generic_error)

        # Krok 1: Odszyfrowanie Serpent-CBC
        try:
            # Deszyfruj Serpent (zwraca IV + padded AES data)
            decrypted_combined = serpent_cbc_decrypt(serpent_key, serpent_encrypted)

            # Wyciągnij IV i dane
            padded_aes = decrypted_combined[self.SERPENT_BLOCK_SIZE:]

            # Usuń padding PKCS7 (walidacja pełnego paddingu w czasie stałym)
            aes_encrypted = self._unpad_pkcs7(padded_aes)
        except Exception:
            raise ValueError(generic_error)

        # Krok 2: Odszyfrowanie AES-GCM
        try:
            aesgcm = AESGCM(aes_key)
            decrypted_data = aesgcm.decrypt(aes_nonce, aes_encrypted, None)
        except Exception:
            raise ValueError(generic_error)

        return decrypted_data
    
    # NOTE: tutaj istniał martwy kod run_argon2_benchmark, który został usunięty, ponieważ nie był wywoływany i nie był powiązany z żadną klasą. Logika benchmarku Argon2ID została przeniesiona do ui.py (SettingsDialog.run_benchmark / BenchmarkThread).


class VaultFormat:
    """
    Format kontenera "sejfu" wielu notatek (plik .spvault).

    Zamiast wprowadzać nowe prymitywy kryptograficzne, sejf to po prostu
    JEDEN blob JSON (indeks + treść wszystkich wpisów) zaszyfrowany
    dokładnie tym samym wywołaniem, które dziś szyfruje pojedynczą notatkę:
    EncryptionCEO.encrypt_data()/decrypt_data(). Zero nowego kodu w silniku
    kryptograficznym do audytu - to tylko (de)serializacja.

    Konsekwencja tego wyboru: odblokowanie sejfu to zawsze JEDNO wywołanie
    Argon2id, niezależnie od liczby wpisów w środku (tak jak dziś przy
    jednej notatce) - koszt otwarcia nie rośnie z liczbą wpisów.

    Format pliku na dysku:
        MAGIC (7 bajtów, b"SPVLT01")
        + EncryptionCEO.encrypt_data(password, vault_json_bytes)

    gdzie vault_json (PRZED zaszyfrowaniem) to:
        {
          "format_version": 1,
          "entries": {
            "<uuid4>": {
              "title": str,
              "content": str,
              "created_at": iso8601 str,
              "modified_at": iso8601 str
            },
            ...
          }
        }
    """
    MAGIC = b"SPVLT01"
    FORMAT_VERSION = 1
    # Sanity limit - notatki tekstowe nie potrzebują sejfu wielkości setek MB;
    # ogranicza to szkodę, jaką mógłby zrobić podrzucony, spreparowany plik
    # (np. próba wymuszenia ogromnej alokacji przy json.loads()).
    MAX_VAULT_SIZE = 100 * 1024 * 1024  # 100 MB

    @classmethod
    def is_vault_file(cls, data: bytes) -> bool:
        """Sprawdza nagłówek pliku bez próby deszyfrowania - pozwala odróżnić
        sejf od zwykłej notatki .sscr i dać sensowny komunikat błędu."""
        return data[:len(cls.MAGIC)] == cls.MAGIC

    @classmethod
    def to_bytes(cls, crypto: "EncryptionCEO", password: str, entries: dict) -> bytes:
        """Serializuje i szyfruje cały sejf jako jeden blob."""
        vault_json = {
            "format_version": cls.FORMAT_VERSION,
            "entries": entries,
        }
        payload = json.dumps(vault_json, ensure_ascii=False).encode('utf-8')
        return cls.MAGIC + crypto.encrypt_data(password, payload)

    @classmethod
    def from_bytes(cls, crypto: "EncryptionCEO", password: str, data: bytes) -> dict:
        """Odszyfrowuje sejf i zwraca słownik wpisów {id: {title, content, ...}}."""
        if len(data) > cls.MAX_VAULT_SIZE:
            raise ValueError("Plik sejfu jest podejrzanie duży")
        if not cls.is_vault_file(data):
            raise ValueError("To nie jest plik sejfu SafePad (nieprawidłowy nagłówek)")

        payload = crypto.decrypt_data(password, data[len(cls.MAGIC):])

        try:
            vault_json = json.loads(payload.decode('utf-8'))
        except (json.JSONDecodeError, UnicodeDecodeError) as e:
            raise ValueError(f"Uszkodzona struktura sejfu: {e}")

        if vault_json.get("format_version") != cls.FORMAT_VERSION:
            raise ValueError(
                f"Nieobsługiwana wersja formatu sejfu: {vault_json.get('format_version')!r}"
            )

        entries = vault_json.get("entries")
        if not isinstance(entries, dict):
            raise ValueError("Uszkodzona struktura sejfu (brak listy wpisów)")

        return entries