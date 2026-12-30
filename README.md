<div align="center">
  <img src="icons/safe.ico" alt="SafePad Logo" width="96" height="96" />
  <h1>SafePad 🔒</h1>
  <p><strong>Bezpieczny, szyfrowany edytor tekstu i notatnik oparty na PyQt6</strong></p>

  ![License: MIT](https://img.shields.io/badge/MIT-green?style=for-the-badge)
  ![Python](https://img.shields.io/badge/Python-FFD43B?style=for-the-badge&logo=python&logoColor=blue)
  ![Platform](https://img.shields.io/badge/Linux-FCC624?style=for-the-badge&logo=linux&logoColor=black)
  ![Windows](https://img.shields.io/badge/Windows-0078D6?style=for-the-badge&logo=windows&logoColor=white)
  ![Status](https://img.shields.io/badge/Status-Active-brightgreen?style=for-the-badge)
</div>

---

**SafePad** to niezależny, szyfrowany edytor tekstu napisany w Pythonie przy użyciu biblioteki **PyQt6**. Aplikacja przechowuje Twoje notatki i pliki w bezpiecznym, zaszyfrowanym formacie, wykorzystując nowoczesne algorytmy kryptograficzne, aby zapewnić pełną prywatność i integralność danych.

## ✨ Kluczowe Funkcje

- **Silne szyfrowanie plików:** Dane są szyfrowane przy użyciu **AES-256 w trybie GCM** (AEAD), co gwarantuje zarówno poufność, jak i integralność zapisanych treści.
- **Bezpieczne wyprowadzanie kluczy (Argon2ID):** Hasła użytkowników są przekształcane w klucze szyfrujące przy pomocy **Argon2ID** — nowoczesnego algorytmu odpornego na ataki sprzętowe (zamiast starszych rozwiązań pokroju PBKDF2).
- **Wbudowany benchmark Argon2ID:** Możliwość automatycznego dobrania parametrów pamięci, iteracji oraz wątków do wydajności Twojego komputera.
- **Tryb sejfu:** Przechowywanie i edycja wielu notatek wewnątrz jednego zaszyfrowanego sejfu z wyraźnym oznaczeniem statusu na pasku stanu.
- **Szyfrowanie i deszyfrowanie folderów:** Szybkie zabezpieczanie całych katalogów bezpośrednio z menu aplikacji.
- **Ochrona przed atakami brute-force:** Aplikacja blokuje możliwość logowania na określony czas po zbyt wielu nieudanych próbach wpisania hasła.
- **Wsparcie dla obrazów:** Bezpieczne wstawianie i przechowywanie grafik bezpośrednio w notatkach.
- **Kopie zapasowe z własnym hasłem:** Możliwość konfiguracji dedykowanego hasła dla kopii zapasowych.
- **Wielojęzyczność i tryb ciemny:** Obsługa wielu języków z poziomu ustawień oraz industrialny, ciemny motyw interfejsu.
- **Automatyczne aktualizacje i migracja:** System aktualizacji oparty na **PyUpdater** oraz narzędzie do migracji plików zaszyfrowanych w starszych wersjach SafePad.

## 🛠️ Stos Technologiczny

- **Język:** Python 3
- **Framework GUI:** PyQt6
- **Kryptografia:** `cryptography` (AES-256-GCM), `argon2-cffi` (Argon2ID)
- **Obsługa obrazów:** `Pillow`
- **Kompilacja:** `PyInstaller`

## 🌍 Platformy

- 🪟 **Windows** — pełne wsparcie
- 🐧 **Linux** — pełne wsparcie na Debianie 13

## 🚀 Instalacja i uruchomienie

1. **Sklonuj repozytorium:**
   ```bash
   git clone https://github.com/twoj-uzytkownik/SafePad.git
   cd SafePad
   ```

2. **Utwórz i aktywuj środowisko wirtualne:**
   ```bash
   python3 -m venv .venv
   # Linux / macOS:
   source .venv/bin/activate
   # Windows (PowerShell):
   .venv\Scripts\Activate.ps1
   ```

3. **Zainstaluj wymagane zależności:**
   ```bash
   pip install -r requirements.txt
   ```

4. **Uruchom aplikację:**
   ```bash
   python main.py
   ```

## ⌨️ Skróty klawiszowe

| Skrót | Działanie |
| :--- | :--- |
| `Ctrl + N` | Nowa notatka |
| `Ctrl + O` | Otwórz plik |
| `Ctrl + S` | Zapisz plik / wpis w sejfie |
| `Ctrl + Z` / `Ctrl + Y` | Cofnij / Ponów |
| `Ctrl + X` / `C` / `V` | Wytnij / Kopiuj / Wklej |
| `Ctrl + A` | Zaznacz wszystko |
| `F11` | Przełącz tryb pełnoekranowy |
| `Esc` | Wyjście z trybu pełnoekranowego |

## 📂 Zasoby

- `icons/file.ico` — główna ikona aplikacji SafePad.

## 📄 Licencja

Ten projekt jest udostępniany na licencji [MIT](https://choosealicense.com/licenses/mit/) — zobacz plik `LICENSE`, aby uzyskać szczegółowe informacje.

## ⚠️ Disclaimer

> **Uwaga:**  
> Ten projekt SafePad (autorstwa szofer) jest niezależnym notatnikiem szyfrującym napisanym w Pythonie na licencji MIT.  
> Nie jest powiązany z żadnym innym projektem o tej samej nazwie.
