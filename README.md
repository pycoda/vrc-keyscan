# vrc-keyscan

[![Platform: Linux](https://img.shields.io/badge/platform-Linux-1793D1?logo=linux&logoColor=white)](https://www.kernel.org/)
[![Language: Rust](https://img.shields.io/badge/language-Rust-000000?logo=rust&logoColor=white)](https://www.rust-lang.org/)
[![Runtime: Steam + Proton](https://img.shields.io/badge/runtime-Steam%20%2B%20Proton-1B2838?logo=steam&logoColor=white)](https://github.com/ValveSoftware/Proton)
[![Crates.io](https://shields.io/crates/v/vrc-keyscan)](https://crates.io/crates/vrc-keyscan)

**A Linux VRChat avatar cache decryption tool.**

<img width="495" height="351" alt="demo" src="https://github.com/user-attachments/assets/449a14d9-20ac-4f92-8bcc-831098ec5de6" />

`vrc-keyscan` detects newly downloaded VRChat avatar assets, scans the running game's memory for encryption key candidates, validates those candidates using AES-256-GCM authentication, and decrypts the corresponding Unity AssetBundles.

The resulting bundles can be opened in external Unity asset extraction tools, allowing you to inspect and recover avatar assets from your own VRChat session.

Built with Rust for Linux users running VRChat through Steam + Proton.

> [!IMPORTANT]
> This tool is intended for recovering and inspecting avatar assets that your own VRChat account is authorised to load. It does not grant access to arbitrary avatars, private uploads, or bundles that your account cannot download.

## Contents

- [Features](#features)
- [Requirements](#requirements)
- [How do I use this?](#how-do-i-use-this)
  - [1. Install and start the program](#1-install-and-start-the-program)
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

- **Avatar cache detection** — automatically detects newly created or modified VRChat `__data` cache files when loading avatars.
- **Encryption key discovery** — scans readable memory belonging to the running `VRChat.exe` process for `encryptionKey` markers and associated candidates.
- **Multiple encoding support** — searches UTF-8/ASCII, UTF-16LE, UTF-16BE, UTF-32LE, and UTF-32BE representations.
- **AES-256 key validation** — filters Base64 candidates by their decoded 32-byte length.
- **Cryptographic verification** — uses AES-GCM authentication to distinguish valid keys from false positives.
- **Automatic decryption** — decrypts matching cache files without requiring you to manually supply encryption keys.
- **Preserved cache structure** — maintains relative directory paths when writing decrypted bundles.
- **Secure scan reports** — writes sensitive diagnostic reports with owner-only permissions.
- **No game injection** — does not inject DLLs, patch VRChat, or modify its executable.

## What can I do with this?

VRChat stores downloaded avatar assets in its local cache. However, newer Unity 6 asset bundles are encrypted, meaning that simply copying a cached `__data` file is not enough to open it in a Unity asset extraction tool.

`vrc-keyscan` automates the key discovery, validation, and decryption steps needed to turn those cached files into usable Unity AssetBundles.

### Typical workflow

1. Launch VRChat and load an avatar.
2. Let VRChat finish downloading and loading its assets.
3. Run `vrc-keyscan` and scan the game's memory.
4. Let the program identify and validate matching encryption keys.
5. Decrypt the detected cache bundles.
6. Open the resulting files in an external asset extraction tool, such as [AssetRipper](https://github.com/AssetRipper/AssetRipper).

### What you get

The output consists of decrypted Unity AssetBundle files, not ready-made `.fbx`, `.blend`, or `.unitypackage` projects.

You will need an external tool to inspect the bundles and extract their contents.

Depending on the avatar and its assets, you may be able to recover:

- 3D meshes and models.
- Textures and materials.
- Avatar prefabs and related Unity assets.
- Other resources included in the downloaded bundle.

**Important:** Decryption does not guarantee that every asset can be reconstructed perfectly. Unity versions, compiled shaders, missing dependencies, and asset compatibility can all affect the final result.

This is an asset recovery workflow, not a way to retrieve the creator's original Unity project.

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

### 1. Install and start the program

Install from [crates.io](https://crates.io) (`crates.io/crates/vrc-keyscan`):

```bash
cargo install vrc-keyscan
```

Or download a prebuilt binary from the [Releases](https://github.com/pycoda/vrc-keyscan/releases/latest) page (see also [Build from source](#build-from-source)).

Run the program:

```bash
vrc-keyscan
```

*(If using a downloaded binary or local build, run `./vrc-keyscan` or `./target/release/vrc-keyscan` instead.)*

For additional diagnostic information, use:

```bash
vrc-keyscan --verbose
```

If you prefer not to have coloured terminal output:

```bash
vrc-keyscan --no-color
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

### Decrypted avatar does not appear correctly in AssetRipper

Successfully decrypting a bundle does not guarantee that its contents will be reconstructed perfectly.

Possible issues include:

- **Unsupported Unity version:** Your AssetRipper version may not support the Unity version used to build the avatar.
- **Missing dependencies:** Some assets may reference resources that were not included in the decrypted bundle.
- **Compiled shaders:** Shader source code and original shader projects may not be recoverable.
- **Missing textures or materials:** Some resources may be stored in separate bundles.
- **Incomplete cache:** VRChat may not have finished downloading every asset when the scan was performed.

Check that:

1. The decrypted file begins with the `UnityFS` signature.
2. The output file is not truncated.
3. Your extraction tool supports the relevant Unity version.
4. All relevant cache bundles have been decrypted.

A successful AES-GCM authentication confirms that the encrypted data was authenticated and decrypted correctly. It does not guarantee a complete or editable avatar project.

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

`vrc-keyscan` is designed to help recover and inspect avatar assets downloaded by your own VRChat client. There are some important limitations to understand before using it.

| Behaviour | Details |
| --- | --- |
| Avatar access | Only works with avatar assets your authenticated VRChat session is authorised to download and load. |
| Avatar loading | The target avatar must be loaded in VRChat so its encryption key becomes available in client memory. |
| Encryption keys | Keys are recovered from the running VRChat process and validated against encrypted cache data. |
| Multiple bundles | Different cache files may require different encryption keys. A successful decryption does not guarantee that every file from an avatar has been decrypted. |
| Asset extraction | Decrypts Unity AssetBundles; extracting meshes, textures, materials, and other assets requires a separate tool such as AssetRipper. |
| Original projects | Does not reconstruct the creator's original Unity project, Blender files, or editable source assets. |
| Asset compatibility | Some assets may not be fully recoverable due to Unity version differences, missing dependencies, or unsupported asset formats. |
| Shader compatibility | Compiled shaders and other platform-specific resources may not be recoverable in their original editable form. |
| Process access | Reads the current user's running VRChat process. |
| VRChat modification | Does not modify VRChat, inject code, or alter the game's executable. |
| Cache deletion | Does not automatically delete or modify your original cache files. |
| Security restrictions | Does not bypass anti-cheat or operating-system security restrictions. |
| Memory scanning | Best-effort; unreadable or changing memory regions may cause encryption key candidates to be missed. |
| Cryptographic validation | AES-GCM authentication verifies whether a candidate key matches the encrypted data being tested. |

> [!IMPORTANT]
> Decrypting an avatar's cached assets does not grant ownership or redistribution rights. Respect the original creator's permissions and applicable VRChat terms when inspecting, modifying, or sharing recovered assets.
 
This tool is intended for recovering and inspecting avatar assets from your own VRChat session.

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

### Why does VRChat encrypt avatar bundles?

Newer VRChat avatar bundles use Unity's AES-based AssetBundle encryption.

Unlike older, unencrypted UnityFS bundles, these files require a 256-bit (32-byte) encryption key before their contents can be accessed.

The key is provided by VRChat's servers to an authenticated client when it downloads a specific avatar file. It is not permanently stored alongside the cached bundle.

When VRChat loads the avatar, the client temporarily holds the key in memory while processing the encrypted bundle.

`vrc-keyscan` takes advantage of this by scanning the running Proton `VRChat.exe` process for potential encryption key values, then validating candidates against the encrypted cache data.

For more background, see Kirin's research:

- [No, you can't decrypt Unity 6 VRChat avatar bundles](https://thekirin.net/blog/vrchat-static-analysis/)

> [!NOTE]
> This is not an offline decryption method. You must be logged into VRChat and have successfully loaded the specific avatar. Possessing an encrypted cache file alone is insufficient to recover its key.

## References

- [`process_vm_readv(2)` — Linux manual page](https://man7.org/linux/man-pages/man2/process_vm_readv.2.html)
- [Valve Proton](https://github.com/ValveSoftware/Proton)
- [Steam library folders and Proton prefixes](https://github.com/ValveSoftware/Proton) — Steam library discovery uses `steamapps/libraryfolders.vdf`; Proton prefixes live under each Steam library's `steamapps/compatdata/<AppID>/pfx` tree.
