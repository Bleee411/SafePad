import os
import json
import base64
import stat
import hmac
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from pyserpent import serpent_cbc_encrypt, serpent_cbc_decrypt
import argon2
import struct
from pathlib import Path

try:
    import keyring
    import keyring.errors
    _HAS_KEYRING = True
except ImportError:
    _HAS_KEYRING = False

# ------------------------------- Konfiguracja Parametrów Argona -------------------------------

class Registryconf:
    # Używamy XDG_CONFIG_HOME zgodnie ze standardem Linux
    CONFIG_DIR = Path.home() / ".config" / "SafePad"
    CONFIG_FILE = CONFIG_DIR / "settings.json"
    ARGON_CONFIG_FILE = CONFIG_DIR / "argon_config.json"
    
    # Nazwa "service" pod jaką hasło do backupów jest przechowywane w
    # systemowym keyringu (GNOME Keyring / KWallet / Secret Service).
    KEYRING_SERVICE = "SafePad"
    KEYRING_USERNAME = "backup_password"
    
    DEFAULT_ARGON_PARAMS = {
        "low": {"m": 16 * 1024, "t": 2, "p": 1},
        "medium": {"m": 64 * 1024, "t": 3, "p": 2},
        "high": {"m": 512 * 1024, "t": 4, "p": 4}
    }
    
    @classmethod
    def _ensure_config_dir(cls):
        """Tworzy katalog konfiguracyjny (jeśli nie istnieje) z restrykcyjnymi
        uprawnieniami 0700, żeby inni użytkownicy tego samego komputera nie
        mogli odczytać plików konfiguracyjnych."""
        cls.CONFIG_DIR.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(cls.CONFIG_DIR, stat.S_IRWXU)  # 0700 - tylko właściciel
        except OSError:
            pass
    
    @classmethod
    def _read_config(cls, filepath):
        """Odczytuje plik JSON lub zwraca pusty słownik."""
        try:
            if filepath.exists():
                with open(filepath, 'r', encoding='utf-8') as f:
                    return json.load(f)
        except (json.JSONDecodeError, OSError) as e:
            print(f"Błąd odczytu pliku konfiguracyjnego {filepath}: {e}")
        return {}
    
    @classmethod
    def _write_config(cls, filepath, data):
        """Zapisuje dane do pliku JSON z restrykcyjnymi uprawnieniami (0600).

        Plik jest tworzony od razu z trybem 0600 (przez os.open z flagą
        O_CREAT i jawnym `mode`), a nie tworzony z domyślnym umask (zwykle
        0644) i dopiero POTEM przestawiany na 0600 przez chmod. Ta druga
        kolejność zostawiała krótkie okno czasowe, w którym inny lokalny
        użytkownik/proces mógłby odczytać plik (np. zapasowe hasło do
        backupów zakodowane base64) zanim uprawnienia zostały zawężone."""
        cls._ensure_config_dir()
        try:
            fd = os.open(str(filepath), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, stat.S_IRUSR | stat.S_IWUSR)
        except OSError as e:
            print(f"Błąd zapisu pliku konfiguracyjnego {filepath}: {e}")
            return False

        try:
            with os.fdopen(fd, 'w', encoding='utf-8') as f:
                json.dump(data, f, indent=4)
            return True
        except OSError as e:
            print(f"Błąd zapisu pliku konfiguracyjnego {filepath}: {e}")
            return False
    
    @classmethod
    def save_argon_conf(cls, encryption_level, params):
        """Zapisuje parametry Argon2 dla danego poziomu."""
        all_params = cls._read_config(cls.ARGON_CONFIG_FILE)
        # Jednorazowa kopia sprzed pierwszej zmiany - potrzebna starym plikom
        legacy_file = cls.ARGON_CONFIG_FILE.with_name("argon_config.legacy.json")
        if not legacy_file.exists():
            cls._write_config(legacy_file, all_params)
        all_params[encryption_level] = params
        return cls._write_config(cls.ARGON_CONFIG_FILE, all_params)
    
    @classmethod
    def load_argon_conf(cls, encryption_level=None):
        """Ładuje parametry Argon2 z pliku konfiguracyjnego."""
        all_params = cls._read_config(cls.ARGON_CONFIG_FILE)
        
        if encryption_level is None:
            # Jeżeli nie podano poziomu, spróbuj wczytać z głównej konfiguracji
            main_settings = cls._read_config(cls.CONFIG_FILE)
            encryption_level = main_settings.get("encryption_level", "medium")
        
        if encryption_level in all_params:
            return all_params[encryption_level]
        else:
            # Zwróć domyślne parametry dla danego poziomu
            return cls.DEFAULT_ARGON_PARAMS.get(encryption_level, cls.DEFAULT_ARGON_PARAMS["medium"])
    
    # ------------------------- METODY DO ZAPISU USTAWIEŃ -------------------------
    
    @classmethod
    def save_settings(cls, settings):
        """Zapisuje ustawienia aplikacji, SCALAJĄC je z już zapisaną
        konfiguracją.
        
        Wcześniej ta metoda całkowicie nadpisywała plik ustawień samym
        przekazanym słownikiem `settings`. Ponieważ SettingsDialog.get_settings()
        zwraca tylko ~10 kluczy widocznych w oknie Ustawień, każde zapisanie
        ustawień (np. samo przełączenie dark mode) bezpowrotnie usuwało inne
        dane trzymane w tym samym pliku, takie jak wyniki ostatniego
        benchmarku Argon2ID (last_benchmark_time/last_benchmark_params)."""
        existing = cls._read_config(cls.CONFIG_FILE)
        existing.update(settings)
        return cls._write_config(cls.CONFIG_FILE, existing)
    
    @classmethod
    def load_settings(cls):
        """Ładuje wszystkie ustawienia aplikacji z pliku JSON."""
        default_settings = {
            "encryption_level": "medium",
            "password_min_length": 8,
            "password_require_upper": True,
            "password_require_lower": True,
            "password_require_number": True,
            "password_require_special": False,
            "dark_mode": True,
            "notifications": True,
            "restore_session": False,  # przywracanie sesji z kopii w /tmp - domyślnie wyłączone
        }
        
        loaded_settings = cls._read_config(cls.CONFIG_FILE)
        # Scal załadowane ustawienia z domyślnymi
        default_settings.update(loaded_settings)
        return default_settings
    

    @classmethod
    def get_current_level(cls):
        """Pobiera obecny poziom szyfrowania z głównych ustawień."""
        settings = cls._read_config(cls.CONFIG_FILE)
        return settings.get("encryption_level", "medium")
    
    
    @classmethod
    def save_backup_password(cls, password):
        """Zapisuje własne hasło do backupów sesji.
        
        Przechowywane w systemowym keyringu (GNOME Keyring / KWallet / inny
        backend Secret Service) zamiast w pliku tekstowym zakodowanym base64
        - base64 nie jest szyfrowaniem i jest trywialnie odwracalny przez
        każdego z odczytem do pliku konfiguracyjnego.
        
        Jeśli żaden keyring nie jest dostępny (np. serwer bez sesji
        graficznej / bez usługi Secret Service), używamy zapasowego
        przechowywania w pliku konfiguracyjnym (0600, właściciel-only) -
        wciąż tylko base64, ale to jest już wyjątek, nie reguła."""
        if _HAS_KEYRING:
            try:
                keyring.set_password(cls.KEYRING_SERVICE, cls.KEYRING_USERNAME, password)
                # Upewnij się, że nie został pozostawiony żaden stary wpis fallback
                settings = cls._read_config(cls.CONFIG_FILE)
                if "backup_password" in settings:
                    del settings["backup_password"]
                    cls._write_config(cls.CONFIG_FILE, settings)
                return True
            except Exception as e:
                print(f"Nie można zapisać hasła w keyringu, używam zapasowego pliku: {e}")
        
        # Fallback: brak keyringu
        settings = cls._read_config(cls.CONFIG_FILE)
        encoded_password = base64.b64encode(password.encode('utf-8')).decode('utf-8')
        settings["backup_password"] = encoded_password
        return cls._write_config(cls.CONFIG_FILE, settings)
    
    @classmethod
    def load_backup_password(cls):
        """Wczytuje własne hasło do backupów sesji (keyring, z fallbackiem na plik)."""
        if _HAS_KEYRING:
            try:
                password = keyring.get_password(cls.KEYRING_SERVICE, cls.KEYRING_USERNAME)
                if password:
                    return password
            except Exception as e:
                print(f"Nie można wczytać hasła z keyringu: {e}")
        
        # Fallback: stary/zapasowy wpis w pliku konfiguracyjnym
        settings = cls._read_config(cls.CONFIG_FILE)
        encoded_password = settings.get("backup_password")
        if encoded_password:
            try:
                return base64.b64decode(encoded_password.encode('utf-8')).decode('utf-8')
            except Exception as e:
                print(f"Błąd dekodowania hasła backupu: {e}")
        return None
    
    @classmethod
    def delete_backup_password(cls):
        """Usuwa własne hasło do backupów (przywraca domyślne)."""
        if _HAS_KEYRING:
            try:
                keyring.delete_password(cls.KEYRING_SERVICE, cls.KEYRING_USERNAME)
            except keyring.errors.PasswordDeleteError:
                pass  # nie było zapisane w keyringu - nic do usunięcia
            except Exception as e:
                print(f"Nie można usunąć hasła z keyringu: {e}")
        
        settings = cls._read_config(cls.CONFIG_FILE)
        if "backup_password" in settings:
            del settings["backup_password"]
            return cls._write_config(cls.CONFIG_FILE, settings)
        return True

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
        current = Registryconf.ARGON_CONFIG_FILE
        sources = [
            Registryconf._read_config(current.with_name("argon_config.legacy.json")),
            Registryconf._read_config(current),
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

        # HOTFIX: obie derywacje kluczy (Argon2ID, kosztowne - rzędu
        # dziesiątek/setek ms) muszą zostać wykonane PRZED jakąkolwiek próbą
        # deszyfrowania, niezależnie od wyniku. Wcześniej generate_key()
        # było wołane tylko wewnątrz kroku 2 (AES), więc błąd paddingu
        # Serpent-CBC (krok 1) zwracał się natychmiast, a błąd tagu AES-GCM
        # (krok 2) - dopiero po pełnym koszcie KDF. Sam identyczny tekst
        # błędu nie chroni przed atakiem czasowym: różnica czasu odpowiedzi
        # wystarcza, by odróżnić błąd paddingu CBC od błędu autentykacji GCM
        # (klasyczny warunek ataku Vaudenay'a). Licząc oba klucze z góry,
        # obie ścieżki błędu trwają tak samo długo.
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