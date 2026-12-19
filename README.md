# CipherVault!

> **Local browser-based file encryption, decryption, and integrity verification tool built with AES-256-GCM and PBKDF2-SHA256.**

**Made by Rutuja Umesh Kadam**

---

## Overview & Problem Statement

- **Domain:** Data Protection
- **Problem:** Sensitive files are often stored without protection on personal devices, removable drives, or shared cloud folders, increasing the risk of unauthorized access.
- **Solution:** CipherVault is a client-side file encryption and decryption web application that seals sensitive files and text snippets inside authenticated containers directly in your browser—with zero uploads (means your files and passphrases are never sent over the internet to any server or cloud storage. All encryption, decryption, and checksum verification happen completely inside your web browser on your own device—so nobody else can ever see, store, or intercept your files (it even works offline).), zero server storage, and built-in tamper detection.

---

## Description

CipherVault uses the browser's native **Web Crypto API** to perform all cryptographic operations entirely in memory on the user's device. Neither your files, passphrases, keyfiles, nor plaintext notes ever leave your browser.

When encrypting a file, CipherVault wraps both the file contents and its original metadata (filename, MIME type, size, timestamp, and optional note) inside a custom **`.cvlt` binary container** encrypted with **AES-256-GCM** using a key derived via **PBKDF2-SHA256** (with a unique random salt and initialization vector for every file). During decryption, the 128-bit GCM authentication tag is verified before any data is released, immediately rejecting wrong passphrases, missing keyfiles, or tampered files.

For shorter secrets such as recovery codes, passwords, or private notes, the built-in **Text Cipher** generates compact, copyable **`CVLT1:`** armored strings. An integrated **SHA-256 Integrity Checker** lets you fingerprint files, verify expected checksums, and compare two files byte for byte.

---

## Key Features

### 1. File Vault (Encrypt & Decrypt)
- **AES-256-GCM Authenticated Encryption:** Encrypts any file type (PDFs, images, spreadsheets, archives, documents, source code) with a 128-bit integrity tag that prevents silent tampering.
- **Sealed Metadata Privacy:** Original filename, MIME type, file size, encryption timestamp, and optional memo are encrypted inside the payload so directory listings reveal nothing about the contents.
- **Drag-and-Drop Workflow:** Clean drag-and-drop zone with automatic switching to Decrypt mode when a `.cvlt` file is dropped.
- **Unencrypted File Detection:** If an unencrypted file (such as a PDF, PNG, JPEG, GIF, ZIP/Office document, or executable) is accidentally loaded in Decrypt mode, CipherVault identifies the format and provides a one-click **Switch to Encrypt file** button while keeping the file loaded.
- **Live `.cvlt` Container Header Inspector:** Before you enter a passphrase in Decrypt mode, CipherVault reads the first 37 header bytes and displays the format version, cipher, PBKDF2 iteration count, salt preview, IV, and ciphertext size.
- **Round-Trip Verification:** After encrypting a file, click **Test decrypt** to send the generated `.cvlt` container straight to Decrypt mode and confirm successful recovery.
- **Built-in Sample File:** One-click **Load sample file** lets anyone test the full encrypt/decrypt cycle safely without picking a personal document.

### 2. Passphrase Strength & Key Derivation Controls
- **Real-Time Entropy Estimator:** Calculates approximate bits of entropy from character diversity, length, and repetition, displaying qualitative feedback (`Weak`, `Fair`, `Strong`, `Very strong`).
- **CSPRNG Passphrase Generator:** Generates memorable 4-word passphrases or 20-character random passwords using `crypto.getRandomValues()` with automatic clipboard copy.
- **Configurable PBKDF2-SHA256 Rounds:** Choose between **100,000** (fast), **310,000** (recommended default), or **600,000** (hardened key stretching) iterations.
- **Optional Secondary Keyfile (Two-Factor Unlock):** Mix the SHA-256 digest of any user-selected keyfile into the key derivation material so decryption requires both *something you know* (passphrase) and *something you have* (keyfile).
- **Optional Sealed Note:** Embed a private reminder inside the encrypted header that is only revealed after successful decryption.

### 3. Text Cipher (`CVLT1:` Armored Format)
- Encrypt and decrypt short sensitive text snippets (credentials, recovery codes, private messages) into portable Base64-encoded strings prefixed with `CVLT1:`.
- Supports one-click clipboard copy, `.txt` download, passphrase generation, and instant **Send to Decrypt tab to verify**.

### 4. SHA-256 Integrity Checker
- Compute real SHA-256 checksums for any local file.
- Paste an expected 64-character hex digest to verify an exact match or catch mismatches immediately.
- Load two separate files side by side to confirm they are byte-for-byte identical.

### 5. Local Session Activity Log
- Stored locally in `localStorage` for quick reference across browser sessions.
- **Metadata Only:** Records timestamps, operation type, file name, size, duration, PBKDF2 rounds, and SHA-256 digest—**never** passphrases, keyfiles, or file contents.
- Supports live search, status/operation filtering (`All`, `Encrypted`, `Decrypted`, `Verified`, `Failed`), one-click hash copying, and two-step clear confirmation.

### 6. Interactive Architecture Guide (`How It Works`)
- Explains the end-to-end cryptographic pipeline in plain language.
- Features an interactive visual breakdown of the **`.cvlt` binary container layout** where clicking any field highlights its byte offset, size, encryption status, and purpose.
- Documents practical security best practices and honest tool limitations.

---

## Workflow Architecture

### High-Level Application Flow

```text
┌──────────────────────────────────────────────────────────────────────────┐
│                        User Browser (100% Local)                         │
│                                                                          │
│  [Input File / Text] + [Passphrase] + [Optional Keyfile] + [Options]     │
│                                │                                         │
│                                ▼                                         │
│        ┌───────────────────────────────────────────────────────┐         │
│        │            Web Crypto API (src/lib/crypto.ts)         │         │
│        │                                                       │         │
│        │  1. Hash input (SHA-256) for verification             │         │
│        │  2. Mix passphrase (+ optional keyfile SHA-256)       │         │
│        │  3. Generate random 16-byte Salt & 12-byte IV         │         │
│        │  4. Derive 256-bit AES key via PBKDF2-SHA256          │         │
│        │  5. Zero out password material buffer in memory       │         │
│        │  6. Seal JSON metadata + raw file bytes (AES-256-GCM) │         │
│        └───────────────────────────────────────────────────────┘         │
│                                │                                         │
│                 ┌──────────────┴──────────────┐                          │
│                 ▼                             ▼                          │
│   [Downloadable .cvlt Container]    [Non-Sensitive Activity Log]         │
│   (or CVLT1: Armored Text String)   (localStorage: metadata & hash only) │
│                                                                          │
│            No files, keys, or passphrases ever leave the device.         │
└──────────────────────────────────────────────────────────────────────────┘
```

### Encryption Workflow

1. **Input & Digest:** Read the selected file into an `ArrayBuffer` and calculate its original SHA-256 digest.
2. **Salt & IV Generation:** Create a cryptographically random 16-byte salt and 12-byte GCM initialization vector.
3. **Key Material & Stretching:** Encode the passphrase (optionally concatenated with `0x00` + the 32-byte SHA-256 digest of the attached keyfile) and derive a 256-bit AES-GCM key using PBKDF2-SHA256 for the selected iteration count.
4. **Metadata Packing:** Construct a UTF-8 JSON metadata object (`originalName`, `mimeType`, `originalSize`, `encryptedAt`, optional `memo`, `usedKeyfile`) and prefix it with a 4-byte big-endian byte length before concatenating the raw file bytes.
5. **Authenticated Encryption:** Encrypt the combined plaintext buffer with AES-256-GCM (128-bit auth tag).
6. **Container Assembly & Export:** Prepend the 37-byte header, compute the output SHA-256 digest, log non-sensitive metadata locally, and expose the `.cvlt` file for download or round-trip decryption testing.

### Decryption Workflow

1. **Header Inspection:** Parse the first 37 bytes to validate the `CVLT` magic signature, version (`0x01`), PBKDF2 iteration count, salt, and IV—without touching the passphrase yet. If a regular unencrypted file is detected, display its format and offer to switch to Encrypt mode.
2. **Key Derivation:** Re-derive the 256-bit AES-GCM key using the user's passphrase (plus optional keyfile), header salt, and stored iteration count.
3. **Authentication & Decrypt:** Decrypt and verify the 128-bit GCM authentication tag. If any bit changed, the wrong passphrase was entered, or a required keyfile is missing, Web Crypto throws and decryption aborts with zero output emitted.
4. **Metadata Restoration:** Read the 4-byte metadata length prefix, parse the sealed JSON metadata, extract the original file payload, compute the restored SHA-256 digest, and provide the restored file for download under its original name.

### Binary Container Format (`.cvlt` v1)

| Byte Offset | Size | Field | Encrypted? | Description |
| :--- | :--- | :--- | :--- | :--- |
| `0–3` | 4 bytes | Magic | No | ASCII signature `"CVLT"` for container identification |
| `4` | 1 byte | Version | No | Format version (`0x01`) |
| `5–8` | 4 bytes | Iterations | No | Unsigned 32-bit big-endian PBKDF2-SHA256 iteration count |
| `9–24` | 16 bytes | Salt | No | Random per-file salt for PBKDF2 key derivation |
| `25–36` | 12 bytes | IV | No | Random 96-bit initialization vector for AES-256-GCM |
| `37 .. N-17` | Variable | Payload | **Yes** | `[4B metaLen][JSON metadata][raw file bytes]` ciphertext |
| `Last 16 B` | 16 bytes | Auth Tag | **Yes** | 128-bit GCM authentication tag for tamper detection |

### Armored Text Format (`CVLT1:`)

Short text messages use the same authenticated primitives encoded as Base64 with a `CVLT1:` prefix:

```text
CVLT1:<base64( [4B iterations][16B salt][12B IV][ciphertext + 16B GCM tag] )>
```

---

## Security Model & Honest Limitations

- **Zero Backdoors:** Passphrases are never stored or transmitted. If you lose a passphrase (or an attached keyfile), the encrypted file cannot be recovered.
- **Third-Party Formats:** CipherVault only decrypts `.cvlt` files and `CVLT1:` strings created by CipherVault. It does not remove passwords added by Adobe Acrobat, ZIP utilities, or other encryption software.
- **Device Storage:** Encrypting a file creates a protected `.cvlt` copy; it does not securely erase or shred the original plaintext file already saved on your disk.
- **File Size:** Because encryption runs in browser memory via Web Crypto, it works best for small-to-medium files (typically under ~250 MB depending on device RAM).

---

## Tech Stack

- **Frontend:** React 19, TypeScript, Vite 8
- **Styling:** Tailwind CSS v4, custom font pairing (`Plus Jakarta Sans`, `DM Sans`, `JetBrains Mono`)
- **Icons:** Lucide React
- **Cryptography:** Native Browser Web Crypto API (`PBKDF2`, `SHA-256`, `AES-GCM`)
- **Persistence:** Browser `localStorage` (non-sensitive operation metadata only)

---

## Project Structure

```text
├── index.html                        # App metadata, title, and font imports
├── metadata.json                     # App name and description
├── package.json                      # Dependencies and npm scripts
├── vite.config.ts                    # Vite build configuration
├── src/
│   ├── main.tsx                      # React entry point
│   ├── index.css                     # Tailwind CSS theme tokens and base styles
│   ├── types.ts                      # Shared TypeScript interfaces and enums
│   ├── App.tsx                       # Main layout shell and tab navigation
│   ├── lib/
│   │   ├── crypto.ts                 # Web Crypto engine, .cvlt format, SHA-256, entropy
│   │   └── history.ts                # localStorage helper for metadata-only activity log
│   └── components/
│       ├── Header.tsx                # 3-zone sticky top navigation bar
│       ├── FileVault.tsx             # Primary file encrypt/decrypt workbench & inspector
│       ├── TextCipher.tsx            # CVLT1: armored text encryption/decryption
│       ├── IntegrityChecker.tsx      # SHA-256 checksum verifier & two-file comparator
│       ├── ActivityLog.tsx           # Searchable & filterable local history table
│       └── ArchitectureSection.tsx   # Pipeline overview & interactive .cvlt diagram
└── README.md                         # Project documentation
```

---

## Getting Started

### Prerequisites
- Node.js 18+ and npm

### Installation & Local Development

```bash
# Install dependencies
npm install

# Start the development server on port 3000
npm run dev
```

### Production Build & Type Check

```bash
# Run TypeScript type checking
npm run lint

# Build for production
npm run build

# Preview the production build locally
npm run preview
```

---

## Author

**Made by Rutuja Umesh Kadam**

---

## License

DO NOT USE WITHOUT RIGHTS!
