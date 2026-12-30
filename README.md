# vrc-keyscan

A terminal-only Linux helper for detecting a newly created VRChat cache bundle, checking the current user's running Proton `VRChat.exe` process for `encryptionKey` candidates, validating candidates cryptographically, and decrypting the detected cache file(s).

## What it does

1. Finds Steam and its library folders, including common native and Flatpak Steam locations.
2. Locates the VRChat (Steam App ID `438100`) Proton prefix and its `Cache-WindowsPlayer` directory.
3. Waits for `VRChat.exe` to appear in `/proc`.
4. Takes a baseline snapshot of existing files named `__data`.
5. Waits for you to load an avatar and press Enter; reports new or changed `__data` files.
6. After a second Enter, scans readable process mappings for `encryptionKey` in UTF-8/ASCII, UTF-16LE, UTF-16BE, UTF-32LE, and UTF-32BE.
7. Checks a 500-byte context on either side of each marker for Base64 candidates that decode to exactly 32 bytes. Results are deduplicated and written to a report.
8. Tests each unique decoded candidate against the newly detected encrypted UnityFS file. A key is accepted only if **every GCM envelope in at least one target file authenticates successfully**.
9. Prints the matching Base64 key, asks for an output directory, and decrypts the detected file(s). For one file, the output is `<output-directory>/__data`; for multiple files, their paths relative to `Cache-WindowsPlayer` are preserved.

The report is saved as `/tmp/vrc-keyscan-<pid>-<timestamp>.txt` with mode `0600`. It contains key material; treat it as sensitive and remove it when you no longer need it. The matching key is also printed in the terminal because the interactive workflow explicitly surfaces it.

## Build

```bash
sudo apt update
sudo apt install -y build-essential pkg-config curl
# Install Rust using https://rustup.rs if cargo is not already installed.
cargo build --release
```

Run from the project directory:

```bash
./target/release/vrc-keyscan
```

Verbose diagnostics:

```bash
./target/release/vrc-keyscan --verbose
```

Disable colours:

```bash
./target/release/vrc-keyscan --no-color
```

## Cache note

If the avatar is already cached, the tool will not consider its old `__data` file new. Close VRChat and delete the **contents** of `Cache-WindowsPlayer`, while keeping the `Cache-WindowsPlayer` directory itself. Then restart VRChat and load the avatar again. The program does not delete cache files for you.

## Permissions and limitations

The scanner uses Linux `process_vm_readv()` and `/proc/<pid>/maps`. Linux controls this access using ptrace access checks; access can fail with `EPERM` depending on your user, kernel policy, sandboxing, or game protections. Because this workflow starts the scanner separately from Steam, Yama's default ptrace policy may deny access when the scanner is not the target's parent. In that case the program reports the error and stops. It does not inject code, attach a debugger, change ptrace policy, disable anti-cheat, or try to bypass access controls.

Run it as the same desktop user that launched Steam. Do not assume that running as root is a supported workaround; game protections may still deny access, and elevated access expands the consequences of a mistake.

`process_vm_readv()` may return partial reads if a mapping changes or a page is unavailable. The scan records readable bytes and skips read failures. As a result, a live scan is best-effort and may miss a value that moves or is not readable at scan time.

GCM authentication is used to distinguish the actual key from Base64-shaped false positives; merely decoding to 32 bytes is not considered proof. The UnityFS block-info reconstruction retains the heuristic from the separately tested decryptor, including its assumption about per-envelope overhead, so validate the resulting bundle with your asset toolchain.

Output files are created exclusively: existing files are never overwritten. Choose an output directory outside `Cache-WindowsPlayer`.

## References

- Linux `process_vm_readv(2)`: https://man7.org/linux/man-pages/man2/process_vm_readv.2.html
- Steam Proton prefixes live under each Steam library's `steamapps/compatdata/<AppID>/pfx` tree; Steam library discovery uses `steamapps/libraryfolders.vdf`.
