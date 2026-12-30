# vrc-keyscan

[![Platform: Linux](https://img.shields.io/badge/platform-Linux-1793D1?logo=linux&logoColor=white)](https://www.kernel.org/)
[![Language: Rust](https://img.shields.io/badge/language-Rust-000000?logo=rust&logoColor=white)](https://www.rust-lang.org/)
[![Runtime: Steam + Proton](https://img.shields.io/badge/runtime-Steam%20%2B%20Proton-1B2838?logo=steam&logoColor=white)](https://github.com/ValveSoftware/Proton)

A terminal-only Linux helper for detecting newly created VRChat cache bundles, scanning the current user's running Proton `VRChat.exe` process for `encryptionKey` candidates, validating candidates cryptographically, and decrypting the detected cache files.

> [!IMPORTANT]
> `vrc-keyscan` is intended for inspecting cache data from your **own VRChat session**. It reads the running game's process memory, but does not inject code, modify VRChat, or bypass operating-system security restrictions.

## Contents

- [Features](#features)
- [Requirements](#requirements)
- [How do I use this?](#how-do-i-use-this)
  - [1. Start the program](#1-start-the-program)
  - [2. Prepare VRChat](#2-prepare-vrchat)
  - [3. Load your avatar](#3-load-your-avatar)
  - [4. Scan VRChat's memory](#4-scan-vrchats-memory)
  - [5. Validate the key and decrypt](#5-validate-the-key-and-decrypt)
- [Troubleshooting](#troubleshooting)
- [Reports and sensitive data](#reports-and-sensitive-data)
- [Safety and limitations](#safety-and-limitations)
- [Build from source](#build-from-source)
- [Technical notes](#technical-notes)
- [References](#references)

## Features

- Automatically discovers a Steam installation, VRChat's Proton prefix, and the relevant cache directory.
- Detects newly created or modified `__data` cache files.
- Scans readable memory in the current user's running `VRChat.exe` process for `encryptionKey` markers.
- Searches UTF-8/ASCII, UTF-16LE, UTF-16BE, UTF-32LE, and UTF-32BE encodings.
- Filters Base64 candidates by the expected 32-byte AES-256 key length.
- Uses AES-GCM authentication to validate candidate keys against detected encrypted cache data.
- Decrypts matching files while preserving their relative cache directory structure.
- Writes sensitive scan reports with owner-only permissions.

## Requirements

- Linux.
- VRChat installed and launched through Steam using Proton.
- The scanner and Steam running as the same desktop user.
- A Rust toolchain (`cargo`) if building from source.

> [!NOTE]
> Access to another process's memory is controlled by Linux ptrace access checks. Depending on your kernel policy, sandboxing, or game protections, the scan may be denied even when both programs run as the same user.

## How do I use this?

`vrc-keyscan` is interactive. It detects VRChat running through Steam/Proton, waits for newly created avatar cache files, scans the running process for possible encryption keys, and attempts to validate those keys against the detected cache data.

You do **not** need to manually find the VRChat process ID, locate the cache directory, or provide an encryption key yourself.

### 1. Start the program

Open a terminal in the project directory and run:

```bash
./target/release/vrc-keyscan
```

For additional diagnostic information, use:

```bash
./target/release/vrc-keyscan --verbose
```

If you prefer not to have coloured terminal output:

```bash
./target/release/vrc-keyscan --no-color
```

<details>
<summary>When should I use verbose mode?</summary>

Use `--verbose` when diagnosing process discovery, cache detection, memory scanning, or decryption problems. It prints additional diagnostic information that may help identify where the workflow is failing.

</details>

### 2. Prepare VRChat

The program automatically searches for your Steam installation and locates VRChat's Proton prefix and cache directory.

Start VRChat through Steam if it is not already running. Once VRChat is detected, the program displays its process ID and the cache directory it found.

> [!WARNING]
> **Make sure the avatar generates a new cache file.** If you have loaded the avatar before, its assets may already be cached. The scanner might not detect anything new when you load it again.

If the avatar is already cached, follow these steps:

1. Switch to another avatar.
2. Close VRChat completely.
3. Open the `Cache-WindowsPlayer` directory displayed by the program.
4. Delete the **contents** of that directory, but keep the `Cache-WindowsPlayer` directory itself.
5. Restart VRChat.
6. Load into your default world (VRChat Home) and do step 4 again - the world's files also get saved.
7. Load the avatar you want to inspect.

> [!IMPORTANT]
> The program never deletes your cache files automatically. Only clear the cache yourself if you are comfortable removing its contents; make sure VRChat is closed first.

### 3. Load your avatar

Once VRChat is running, the program asks you to load the target avatar.

1. Load the avatar.
2. Wait until it has completely finished loading.
3. Press <kbd>Enter</kbd> in the terminal when it is ready.

The scanner looks for newly created or modified files named `__data` inside `Cache-WindowsPlayer`.

You may see:

```text
Waiting for a new __data file...
Press Enter to check for new __data files...
```

If no files are detected, this is not necessarily an error. Make sure the avatar has finished loading, then press <kbd>Enter</kbd> to check again.

Once files are detected, their relative cache paths are displayed.

### 4. Scan VRChat's memory

After detecting new cache files, the program asks you to press <kbd>Enter</kbd> again. This starts a scan of readable memory belonging to the running `VRChat.exe` process.

The scanner searches for the `encryptionKey` marker in these text encodings:

| Encoding | Description |
| --- | --- |
| UTF-8 / ASCII | Standard UTF-8 text and ASCII-compatible data |
| UTF-16LE | UTF-16, little-endian |
| UTF-16BE | UTF-16, big-endian |
| UTF-32LE | UTF-32, little-endian |
| UTF-32BE | UTF-32, big-endian |

It then examines the surrounding memory for Base64 strings that decode to exactly **32 bytes**, the expected AES-256 key length.

You may see a large number of candidates. This is normal: unrelated strings in memory can accidentally satisfy the Base64 and length checks.

> [!WARNING]
> A candidate is **not** a confirmed key just because it decodes to 32 bytes. Candidates must pass the cryptographic validation step below.

### 5. Validate the key and decrypt

After the memory scan, the program attempts to validate the extracted candidates against the detected encrypted cache data.

For Unity 6 AES-256-GCM files, validation uses GCM authentication. This is important because a random 32-byte value is extremely unlikely to successfully authenticate an encrypted envelope.

When a matching key is found, the program displays output similar to:

```text
╔══════════════════════════════════════════╗
║          FOUND MATCHING KEY!             ║
╚══════════════════════════════════════════╝

Base64 key: <key>
Matched file: <cache file>

[OK] GCM envelopes authenticated successfully.
```

The program then asks where you want the decrypted files saved. For example:

```text
Output directory: ~/Downloads/avatar-test/
```

Enter the desired directory and let the program finish decrypting.

The output preserves the relative cache directory structure, making it easier to identify which decrypted file corresponds to each original cache file.

> [!TIP]
> Choose an output directory **outside** `Cache-WindowsPlayer`. Output files are created exclusively, so existing files are not overwritten.

> [!CAUTION]
> Do not delete the original cache files manually until you have confirmed that the decrypted output is usable.

## Troubleshooting

### No new or changed `__data` file was detected

This usually means VRChat did not create a new cache file during the scan.

Possible causes:

- The avatar was already cached.
- The avatar did not finish loading.
- The cache directory was not cleared before loading the avatar.
- The avatar did not download any new assets.

**Fix:** Close VRChat, delete the contents of `Cache-WindowsPlayer` (not the directory itself), restart VRChat, and load the avatar again.

### `VRChat.exe` was not detected

Make sure:

- VRChat is installed through Steam.
- VRChat has actually started.
- You are running the scanner as the same Linux desktop user that launched Steam.
- VRChat is running through Proton.

The scanner looks for the Proton process named `VRChat.exe`, not simply a process containing the word `VRChat`.

### Process memory access was denied

Linux restricts access to another process's memory using ptrace access checks. You may see a warning involving `ptrace_scope` or an `Operation not permitted` / `EPERM` error.

This can happen because the scanner was started separately from Steam and is not the parent process of VRChat.

The scanner does not attempt to bypass these restrictions, disable anti-cheat, or modify your system's security settings.

Check that both Steam and the scanner are running as the same user. If your system's security policy prevents access, the scan may not be possible under the current configuration.

> [!WARNING]
> Running the scanner with `sudo` is **not** a guaranteed solution and is not recommended as a general workaround. Elevated access also increases the consequences of mistakes.

### Lots of candidates were found, but no matching key

The memory scan is intentionally broad. It searches around occurrences of `encryptionKey`, so unrelated strings can produce candidates that happen to decode to 32 bytes.

A candidate must pass the actual cryptographic authentication check to be considered a valid key for a GCM-encrypted file.

If no candidate matches:

1. Make sure the target avatar finished loading before scanning.
2. Try restarting VRChat and repeating the process.
3. Ensure the newly detected cache file belongs to the avatar you intended to load.
4. Try a fresh cache by clearing the contents of `Cache-WindowsPlayer` before restarting VRChat.

### One file decrypted successfully, but another failed

A successful key match for one cache file does not necessarily mean that the same key can decrypt every other cache file.

An avatar load can produce multiple cache files, and they may not all use the same encryption key or format.

For example:

```text
[1/2] __data
  [OK] Decrypted successfully

[2/2] __data
  [!] GCM authentication failed
```

This does not invalidate the first successful decryption. The second file could use a different key, have a different format, or be incomplete or corrupted.

Do not assume that the first file's key is valid for every file detected during the same avatar load.

### Decryption fails with a GCM authentication error

AES-GCM authentication verifies that the supplied key and encrypted data match.

An authentication failure can indicate:

- The wrong encryption key was used.
- The file is incomplete or corrupted.
- The file uses a different encryption format.
- The file boundaries or encrypted data layout were not recognised correctly.

A failed authentication check must **not** be treated as a successful decryption.

### Decrypted file does not open in AssetRipper

A successful GCM authentication means the encrypted data was authenticated and decrypted. It does **not** guarantee that the reconstructed UnityFS bundle is valid or supported by every asset extraction tool.

Check that:

- The output file has the expected size.
- The decrypted file begins with the `UnityFS` signature.
- The file was not truncated.
- Your AssetRipper version supports the Unity version used by the bundle.

## Reports and sensitive data

After scanning, the program writes a report to `/tmp/`:

```text
/tmp/vrc-keyscan-<pid>-<timestamp>.txt
```

The report contains extracted candidate values and related memory information. Reports are created with owner-only permissions (`0600`).

> [!CAUTION]
> **Treat these reports as sensitive.** They may contain actual encryption key material. Do not upload them publicly or share them without first removing sensitive values.

Delete reports when you no longer need them.

## Safety and limitations

| Behaviour | Details |
| --- | --- |
| Process access | Reads the current user's running VRChat process. |
| VRChat modification | Does not modify VRChat or its cache files. |
| Cache deletion | Does not delete cache files. |
| Code injection | Does not inject code into VRChat. |
| Security restrictions | Does not bypass anti-cheat or operating-system security restrictions. |
| System configuration | Does not change Linux security settings or ptrace permissions. |
| Memory scanning | Best-effort; unreadable or changing memory regions may cause candidates to be missed. |
| Candidate validation | A candidate decoding to 32 bytes is not necessarily a valid encryption key. |
| Cryptographic validation | AES-GCM authentication verifies whether a candidate key matches the encrypted data being tested. |
| Multiple cache files | A key validated against one cache file is not guaranteed to work with other cache files. |
| Asset compatibility | Successful decryption does not guarantee compatibility with every asset extraction tool. |

This tool is intended for inspecting cache data from your own VRChat session.

## Build from source

Install the required system packages:

```bash
sudo apt update
sudo apt install -y build-essential pkg-config curl
```

Install Rust using [rustup](https://rustup.rs/) if `cargo` is not already installed.

Build the release binary from the project directory:

```bash
cargo build --release
```

Run it:

```bash
./target/release/vrc-keyscan
```

Optional runtime flags:

| Flag | Purpose |
| --- | --- |
| `--verbose` | Print additional diagnostic information. |
| `--no-color` | Disable coloured terminal output. |

## Technical notes

<details>
<summary>Cache detection</summary>

If the avatar is already cached, the tool will not consider its old `__data` file new. Close VRChat and delete the **contents** of `Cache-WindowsPlayer`, while keeping the directory itself. Then restart VRChat and load the avatar again.

The program does not delete cache files for you.

</details>

<details>
<summary>Process permissions and memory scanning</summary>

The scanner uses Linux `process_vm_readv()` and `/proc/<pid>/maps`. Linux controls this access using ptrace access checks; access can fail with `EPERM` depending on your user, kernel policy, sandboxing, or game protections.

Because this workflow starts the scanner separately from Steam, Yama's default ptrace policy may deny access when the scanner is not the target's parent. In that case the program reports the error and stops. It does not inject code, attach a debugger, change ptrace policy, disable anti-cheat, or try to bypass access controls.

Run it as the same desktop user that launched Steam. Do not assume that running as root is a supported workaround; game protections may still deny access, and elevated access expands the consequences of a mistake.

`process_vm_readv()` may return partial reads if a mapping changes or a page is unavailable. The scan records readable bytes and skips read failures. As a result, a live scan is best-effort and may miss a value that moves or is not readable at scan time.

</details>

<details>
<summary>Cryptographic validation and UnityFS reconstruction</summary>

GCM authentication is used to distinguish the actual key from Base64-shaped false positives; merely decoding to 32 bytes is not considered proof.

The UnityFS block-info reconstruction retains the heuristic from the separately tested decryptor, including its assumption about per-envelope overhead. Validate the resulting bundle with your asset toolchain.

</details>

<details>
<summary>Output-file behaviour</summary>

Output files are created exclusively: existing files are never overwritten. Choose an output directory outside `Cache-WindowsPlayer`.

</details>

## References

- [`process_vm_readv(2)` — Linux manual page](https://man7.org/linux/man-pages/man2/process_vm_readv.2.html)
- [Valve Proton](https://github.com/ValveSoftware/Proton)
- [Steam library folders and Proton prefixes](https://github.com/ValveSoftware/Proton) — Steam library discovery uses `steamapps/libraryfolders.vdf`; Proton prefixes live under each Steam library's `steamapps/compatdata/<AppID>/pfx` tree.
