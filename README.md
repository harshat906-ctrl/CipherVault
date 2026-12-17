# CipherVault — Authenticated File Encryption & Decryption Web Application

**Lenovo LEAP / Bharat Cares Cyber Security Capstone Project**  
**Area:** Data Protection  
**Author:** Harshat Patnam

---

## Problem Statement

> *"Sensitive files are stored without protection, increasing the risk of unauthorized access."*

In personal devices, academic environments, and small organizations, confidential files such as HR payroll sheets, financial summaries, identity scans, and API credentials are routinely left on disk in plaintext. If a device is lost, shared, infected by malware, or accessed by an unauthorized user, plaintext files can be read immediately without resistance.

## Proposed Solution

**CipherVault** is a full-stack file encryption and decryption web application that protects sensitive files before storage or sharing using authenticated symmetric cryptography (**AES-256-CBC + HMAC-SHA256** in Encrypt-then-MAC mode) and **PBKDF2-HMAC-SHA256** (100,000 iterations) key derivation.

### Key Features

1. **User Registration & Salted Authentication:** Account creation and login protected by per-user 128-bit random salts and 100,000-round PBKDF2-HMAC-SHA256 password hashing with session tokens.
2. **Backend File Encryption & Decryption Engine:** Converts any file into a tamper-evident `.cvlt` package (`CVLT` magic header + version + 16-byte Salt + 16-byte IV + AES-256-CBC ciphertext + 32-byte HMAC-SHA256 authentication tag). Rejects wrong passphrases or modified files prior to decryption.
3. **Data Dashboard & Security Audit Trail:** Displays vault storage metrics, file sensitivity classifications (`Public`, `Internal`, `Confidential`, `Restricted`), SHA-256 digests, and an immutable security audit log tracking encryptions, decryptions, and blocked unauthorized attempts.
4. **Passphrase & Data Protection Advisor:** Real-time entropy calculator, strong random passphrase generator, and policy-based hardening recommendations tailored to file sensitivity.
5. **Backend Data & Disk Inspector:** Live diagnostic view of persisted JSON metadata (`data/vault_db.json`) and raw `.cvlt` ciphertext hex headers stored in `data/encrypted_vault/`.

---

## Technology Stack

- **Frontend:** HTML5, CSS3, Vanilla JavaScript (Web Crypto `getRandomValues`, `FileReader`, Fetch API)
- **Backend Server & Crypto Engine:** C# (.NET Framework `System.Net.HttpListener` & `System.Security.Cryptography`: `AesCryptoServiceProvider`, `HMACSHA256`, `SHA256Managed`, `RNGCryptoServiceProvider`, RFC 2898 PBKDF2-HMAC-SHA256)
- **Storage:** JSON Vault Database (`data/vault_db.json`) + Binary Encrypted Vault (`data/encrypted_vault/*.cvlt`)
- **Launcher & Automation:** Windows PowerShell (`start.ps1` / `start.bat`)

---

## Quick Start (Windows)

1. Clone or download this repository.
2. Double-click **`start.bat`** or run in PowerShell:
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\start.ps1
   ```
3. Open `http://127.0.0.1:8080/` in your browser (opens automatically).
4. Create an account, upload any sample file from `sample_files/`, enter a strong passphrase, and encrypt/decrypt it.

## Automated Verification

Run the end-to-end test suite (tests registration, login, AES-256 encryption, wrong-passphrase HMAC rejection, byte-for-byte SHA-256 decryption verification, and headless Chrome UI screenshots):

```powershell
powershell -ExecutionPolicy Bypass -File .\tests\verify_all.ps1
```

---

## Repository Structure

```text
ciphervault/
├── README.md
├── LICENSE
├── .gitignore
├── start.ps1
├── start.bat
├── src/
│   └── CipherVaultServer.cs
├── public/
│   ├── index.html
│   ├── styles.css
│   └── app.js
├── sample_files/
│   ├── confidential_hr_records.txt
│   └── financial_summary_q4.csv
├── tests/
│   └── verify_all.ps1
└── docs/
    ├── report.html
    ├── generate_pdf.ps1
    └── screenshots/
```

---

## Future Scope

- Zero-knowledge client-side WebAssembly / Web Crypto encryption mode before upload
- Asymmetric RSA-4096 / X25519 key-wrapping for multi-recipient secure file sharing
- Multi-Factor Authentication (TOTP) and hardware security key (WebAuthn) support
- Automated encrypted cloud backup sync and secure file shredding of original plaintext files
