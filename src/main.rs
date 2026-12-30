use aes::Aes256;
use aes_gcm::{aead::Aead, Aes256Gcm, KeyInit, Nonce};
use anyhow::{anyhow, bail, Context, Result};
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use cipher::{block_padding::Pkcs7, BlockDecryptMut, KeyIvInit};
use clap::Parser;
use colored::Colorize;
use indicatif::{ProgressBar, ProgressStyle};
use memchr::memmem;
use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use walkdir::WalkDir;

const VRCHAT_APP_ID: &str = "438100";
const CACHE_SUFFIX: &str = "AppData/LocalLow/VRChat/VRChat/Cache-WindowsPlayer";
const MARKER: &str = "encryptionKey";
const CHUNK_SIZE: usize = 1024 * 1024;
const CARRY_SIZE: usize = 64;
const CONTEXT_EACH_SIDE: usize = 500;
const POLL_INTERVAL: Duration = Duration::from_secs(1);

#[derive(Debug, Parser)]
#[command(name = "vrc-keyscan", version, about = "Find new VRChat cache files, then inspect the running Proton process for encryptionKey candidates.")]
struct Args {
    /// Print additional process, Steam-library, and memory-map diagnostics.
    #[arg(short, long)]
    verbose: bool,

    /// Disable terminal colours.
    #[arg(long)]
    no_color: bool,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum TextEncoding {
    Utf8,
    Utf16Le,
    Utf16Be,
    Utf32Le,
    Utf32Be,
}

impl TextEncoding {
    fn label(self) -> &'static str {
        match self {
            Self::Utf8 => "UTF-8/ASCII",
            Self::Utf16Le => "UTF-16LE",
            Self::Utf16Be => "UTF-16BE",
            Self::Utf32Le => "UTF-32LE",
            Self::Utf32Be => "UTF-32BE",
        }
    }

    fn marker_bytes(self) -> Vec<u8> {
        match self {
            Self::Utf8 => MARKER.as_bytes().to_vec(),
            Self::Utf16Le => MARKER.encode_utf16().flat_map(u16::to_le_bytes).collect(),
            Self::Utf16Be => MARKER.encode_utf16().flat_map(u16::to_be_bytes).collect(),
            Self::Utf32Le => MARKER.chars().flat_map(|c| (c as u32).to_le_bytes()).collect(),
            Self::Utf32Be => MARKER.chars().flat_map(|c| (c as u32).to_be_bytes()).collect(),
        }
    }
}

#[derive(Clone, Debug)]
struct ProcessInfo {
    pid: i32,
    comm: String,
    cmdline: String,
}

#[derive(Clone, Debug)]
struct MemoryRegion {
    start: usize,
    end: usize,
    perms: String,
    name: String,
}

#[derive(Clone, Debug)]
struct CacheFile {
    path: PathBuf,
    size: u64,
    modified: Option<SystemTime>,
}

#[derive(Clone, Debug)]
struct MarkerHit {
    address: usize,
    encoding: TextEncoding,
    region_start: usize,
    region_end: usize,
}

#[derive(Clone, Debug)]
struct Candidate {
    value: String,
    encoding: TextEncoding,
    marker_address: usize,
    decoded_len: usize,
}

struct GcmDecryption {
    bytes: Vec<u8>,
    envelope_count: usize,
}

struct DecryptedFile {
    bytes: Vec<u8>,
    format: &'static str,
    envelope_count: Option<usize>,
}

struct MatchingKey {
    candidate: Candidate,
    key: Vec<u8>,
    matched_file: PathBuf,
    decrypted_bytes: Vec<u8>,
    envelope_count: usize,
    attempts: usize,
}

fn main() -> Result<()> {
    let args = Args::parse();
    if args.no_color {
        colored::control::set_override(false);
    }

    banner();
    println!("{}", "This tool only reads the current user's VRChat process. It does not modify the game or bypass anti-cheat / OS protections.".dimmed());
    if let Ok(value) = fs::read_to_string("/proc/sys/kernel/yama/ptrace_scope") {
        if value.trim() != "0" {
            println!("{} Linux ptrace_scope is {}; process memory access may be denied because this scanner did not launch VRChat.", "PERMISSIONS:".yellow().bold(), value.trim());
        }
    }
    println!();
    println!(
        "{} If this avatar has been loaded before, switch to another avatar, delete the *contents* of Cache-WindowsPlayer {}then switch back to the original avatar before starting the scan.",
        "NOTE:".yellow().bold(),
        "(not the folder) ".yellow().bold()
    );
    println!("{}", "The tool will only continue after it detects a new or changed __data file.".dimmed());
    println!();

    println!("{}", "Start VRChat through Steam/Proton now (or leave it running).".cyan());
    let process = wait_for_vrchat()?;
    println!("{} Found VRChat.exe (PID {}).", "[OK]".green().bold(), process.pid);

    // The Proton prefix/cache may only exist after Steam has created the prefix.
    let cache_dir = choose_cache_directory(&args)?;
    println!("{} {}", "Cache directory:".bold(), cache_dir.display());
    if args.verbose {
        println!("{} {}", "Process name:".dimmed(), process.comm);
        println!("{} {}", "Command line:".dimmed(), process.cmdline);
    }

    let before = snapshot_cache(&cache_dir);
    println!("{}", "\nLoad the target avatar in VRChat. Once it is fully loaded, press Enter here.".cyan().bold());
    println!("{}", "Waiting for a new __data file (Ctrl+C to quit)...".dimmed());
    let new_files = wait_for_new_cache_files(&cache_dir, &before, &args)?;

    println!();
    println!("{}", "The avatar is loaded. The next step reads the VRChat process's readable memory.".cyan());
    prompt_enter("Press Enter to scan VRChat.exe memory...")?;

    let candidates = scan_process_memory(&process, &args)?;
    let report_path = write_report(process.pid, &cache_dir, &new_files, &candidates)?;

    println!();
    if candidates.is_empty() {
        println!("{} No valid 32-byte Base64 candidates were found.", "[!]".yellow().bold());
        println!("\n{} {}", "Report saved:".green().bold(), report_path.display());
        bail!("No AES-256 candidate keys were found in VRChat's readable memory.");
    }

    println!("{} Found {} unique candidate(s):", "[OK]".green().bold(), candidates.len());
    for (index, candidate) in candidates.iter().enumerate() {
        println!("\n{} {} ({}, {} decoded bytes)", format!("Candidate {}:", index + 1).bold(), candidate.value, candidate.encoding.label().dimmed(), candidate.decoded_len);
        println!("{} 0x{:x}", "Marker address:".dimmed(), candidate.marker_address);
    }
    println!("\n{} {}", "Report saved:".green().bold(), report_path.display());
    println!("{}", "The report is created with owner-only permissions (0600) because it may contain key material.".dimmed());

    println!();
    println!("{}", "Checking candidates against the newly detected encrypted cache file(s)...".cyan().bold());
    let matching = find_matching_key(&candidates, &new_files, &args)?;

    println!();
    println!("{}", "╔══════════════════════════════════════════╗".bright_green());
    println!("{}", "║          FOUND MATCHING KEY!              ║".bright_green().bold());
    println!("{}", "╚══════════════════════════════════════════╝".bright_green());
    println!("{} {}", "Base64 key:".bold(), matching.candidate.value.bright_green().bold());
    println!("{} {}", "Matched file:".dimmed(), matching.matched_file.display());
    println!("{} {} GCM envelopes authenticated successfully.", "[OK]".green().bold(), matching.envelope_count);
    println!("{} Performed {} candidate/file test(s).", "[INFO]".cyan().bold(), matching.attempts);
    println!();

    let output_input = prompt_line("Output directory: ")?;
    if output_input.is_empty() {
        bail!("Output directory cannot be empty.");
    }
    let output_dir = expand_home(&output_input)?;
    fs::create_dir_all(&output_dir)
        .with_context(|| format!("Could not create output directory {}", output_dir.display()))?;

    // Do not write decrypted output back into the VRChat cache itself.
    let canonical_cache = fs::canonicalize(&cache_dir)
        .with_context(|| format!("Could not resolve cache directory {}", cache_dir.display()))?;
    let canonical_output = fs::canonicalize(&output_dir)
        .with_context(|| format!("Could not resolve output directory {}", output_dir.display()))?;
    if canonical_output.starts_with(&canonical_cache) {
        bail!("Choose an output directory outside Cache-WindowsPlayer; the source cache must remain untouched.");
    }

    println!("\n{}", "================================".bold());
    println!("{}", "Starting decryption...".bold());
    println!("{}\n", "================================".bold());

    let mut successful = 0usize;
    let mut failed = 0usize;

    for (index, cache_file) in new_files.iter().enumerate() {
        println!("[{}/{}] {}", index + 1, new_files.len(), cache_file.path.display());

        let output_path = if new_files.len() == 1 {
            output_dir.join("__data")
        } else {
            let relative = cache_file.path.strip_prefix(&cache_dir)
                .context("Detected cache file was outside Cache-WindowsPlayer")?;
            output_dir.join(relative)
        };

        let decrypted = if cache_file.path == matching.matched_file {
            Ok(DecryptedFile {
                bytes: matching.decrypted_bytes.clone(),
                format: "Unity 6 AES-256-GCM",
                envelope_count: Some(matching.envelope_count),
            })
        } else {
            let data = fs::read(&cache_file.path)
                .with_context(|| format!("Could not read {}", cache_file.path.display()));
            data.and_then(|data| decrypt_file_data(&data, &matching.key))
        };

        match decrypted {
            Ok(result) => {
                println!("  Format: {}", result.format);
                if let Some(count) = result.envelope_count {
                    println!("  Decrypted {} GCM envelopes", count);
                }
                println!("  Output size: {} bytes", result.bytes.len());
                match write_output_new(&output_path, &result.bytes) {
                    Ok(()) => {
                        println!("  {} -> {}\n", "SUCCESS".green().bold(), output_path.display());
                        successful += 1;
                    }
                    Err(error) => {
                        println!("  {} {}\n", "FAILED:".red().bold(), error);
                        failed += 1;
                    }
                }
            }
            Err(error) => {
                println!("  {} {}\n", "FAILED:".red().bold(), error);
                failed += 1;
            }
        }
    }

    println!("================================");
    println!("           SUMMARY");
    println!("================================");
    println!("Total files:  {}", new_files.len());
    println!("Successful:   {}", successful);
    println!("Failed:       {}", failed);
    println!("Output:       {}", output_dir.display());
    println!("================================");

    if failed > 0 {
        bail!("Decryption finished with {failed} failed file(s).");
    }
    Ok(())
}

fn banner() {
    println!("{}", "╔══════════════════════════════════════════╗".bright_cyan());
    println!("{}", "║              VRC KEYSCAN                 ║".bright_cyan().bold());
    println!("{}", "╚══════════════════════════════════════════╝".bright_cyan());
}

fn prompt_enter(message: &str) -> Result<()> {
    print!("{} ", message.bold());
    io::stdout().flush()?;
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    Ok(())
}

fn prompt_line(message: &str) -> Result<String> {
    print!("{}", message.bold());
    io::stdout().flush()?;
    let mut input = String::new();
    io::stdin().read_line(&mut input)?;
    Ok(input.trim().to_string())
}

fn home_dir() -> Result<PathBuf> {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or_else(|| anyhow!("Could not determine HOME directory"))
}

fn steam_roots() -> Result<Vec<PathBuf>> {
    let home = home_dir()?;
    let mut roots = vec![
        home.join(".steam/steam"),
        home.join(".steam/root"),
        home.join(".local/share/Steam"),
        home.join(".var/app/com.valvesoftware.Steam/data/Steam"),
    ];
    if let Some(value) = std::env::var_os("STEAM_DIR") {
        roots.push(PathBuf::from(value));
    }
    if let Some(value) = std::env::var_os("STEAM_COMPAT_CLIENT_INSTALL_PATH") {
        roots.push(PathBuf::from(value));
    }

    let existing: Vec<PathBuf> = roots.into_iter().filter(|p| p.is_dir()).collect();
    let mut unique = Vec::new();
    let mut seen = HashSet::new();
    for path in existing {
        let canonical = fs::canonicalize(&path).unwrap_or(path);
        if seen.insert(canonical.clone()) {
            unique.push(canonical);
        }
    }
    Ok(unique)
}

fn parse_quoted_values(line: &str) -> Vec<String> {
    let mut values = Vec::new();
    let mut chars = line.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch != '"' {
            continue;
        }
        let mut value = String::new();
        let mut escaped = false;
        while let Some(c) = chars.next() {
            if escaped {
                value.push(c);
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                break;
            } else {
                value.push(c);
            }
        }
        if !value.is_empty() {
            values.push(value);
        }
    }
    values
}

fn steam_library_paths(roots: &[PathBuf], verbose: bool) -> Vec<PathBuf> {
    let mut libraries = roots.to_vec();
    for root in roots {
        let file = root.join("steamapps/libraryfolders.vdf");
        let Ok(contents) = fs::read_to_string(&file) else { continue };
        for line in contents.lines() {
            let values = parse_quoted_values(line);
            if values.len() < 2 {
                continue;
            }
            // Current format: "path" "/library/path". Legacy format: "1" "/library/path".
            let candidate = if values[0] == "path" {
                Some(values[1].clone())
            } else if values[0].parse::<usize>().is_ok() {
                Some(values[1].clone())
            } else {
                None
            };
            if let Some(path) = candidate {
                let path = PathBuf::from(path);
                if path.is_dir() {
                    libraries.push(path);
                }
            }
        }
    }

    let mut unique = Vec::new();
    let mut seen = HashSet::new();
    for path in libraries {
        let canonical = fs::canonicalize(&path).unwrap_or(path);
        if seen.insert(canonical.clone()) {
            if verbose {
                eprintln!("{} {}", "[verbose] Steam library:".dimmed(), canonical.display());
            }
            unique.push(canonical);
        }
    }
    unique
}

fn find_cache_directories(verbose: bool) -> Result<Vec<PathBuf>> {
    let roots = steam_roots()?;
    if roots.is_empty() {
        bail!("Could not find a Steam installation in the usual Linux locations.");
    }
    let libraries = steam_library_paths(&roots, verbose);
    let mut found = Vec::new();

    for library in libraries {
        let users_dir = library
            .join("steamapps")
            .join("compatdata")
            .join(VRCHAT_APP_ID)
            .join("pfx/drive_c/users");
        if !users_dir.is_dir() {
            continue;
        }
        for user in fs::read_dir(&users_dir).into_iter().flatten().flatten() {
            let path = user.path().join(CACHE_SUFFIX);
            if path.is_dir() {
                found.push(fs::canonicalize(&path).unwrap_or(path));
            }
        }
    }

    found.sort();
    found.dedup();
    Ok(found)
}

fn choose_cache_directory(args: &Args) -> Result<PathBuf> {
    let paths = find_cache_directories(args.verbose)?;
    match paths.len() {
        0 => bail!("Could not find Cache-WindowsPlayer in Steam's VRChat (438100) Proton prefix. Launch VRChat once so Steam creates the prefix, then try again."),
        1 => Ok(paths[0].clone()),
        _ => {
            println!("{} Found multiple VRChat cache directories:", "[!]".yellow().bold());
            for (i, path) in paths.iter().enumerate() {
                println!("  [{}] {}", i + 1, path.display());
            }
            loop {
                print!("Choose cache directory [1-{}]: ", paths.len());
                io::stdout().flush()?;
                let mut input = String::new();
                io::stdin().read_line(&mut input)?;
                if let Ok(index) = input.trim().parse::<usize>() {
                    if (1..=paths.len()).contains(&index) {
                        return Ok(paths[index - 1].clone());
                    }
                }
                println!("{} Enter a number from 1 to {}.", "[!]".yellow(), paths.len());
            }
        }
    }
}

fn find_vrchat_processes() -> Vec<ProcessInfo> {
    let mut found = Vec::new();
    let Ok(entries) = fs::read_dir("/proc") else { return found };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(pid_text) = name.to_str() else { continue };
        let Ok(pid) = pid_text.parse::<i32>() else { continue };
        let proc_dir = entry.path();
        let comm = fs::read_to_string(proc_dir.join("comm")).unwrap_or_default().trim().to_string();
        let cmdline_raw = fs::read(proc_dir.join("cmdline")).unwrap_or_default();
        let cmdline = String::from_utf8_lossy(&cmdline_raw).replace('\0', " ").trim().to_string();
        let exe_name = fs::read_link(proc_dir.join("exe"))
            .ok()
            .and_then(|p| p.file_name().map(|n| n.to_string_lossy().to_string()))
            .unwrap_or_default();

        let is_vrchat = comm.eq_ignore_ascii_case("VRChat.exe")
            || exe_name.eq_ignore_ascii_case("VRChat.exe")
            || cmdline.split_whitespace().any(|arg| {
                Path::new(arg.trim_matches('"')).file_name()
                    .is_some_and(|name| name.to_string_lossy().eq_ignore_ascii_case("VRChat.exe"))
            });
        if is_vrchat {
            found.push(ProcessInfo { pid, comm, cmdline });
        }
    }
    found.sort_by_key(|p| p.pid);
    found
}

fn wait_for_vrchat() -> Result<ProcessInfo> {
    let spinner = ProgressBar::new_spinner();
    spinner.set_style(ProgressStyle::with_template("{spinner:.cyan} {msg}").unwrap());
    spinner.set_message("Waiting for VRChat.exe...");
    spinner.enable_steady_tick(Duration::from_millis(100));
    loop {
        let processes = find_vrchat_processes();
        if !processes.is_empty() {
            spinner.finish_and_clear();
            if processes.len() == 1 {
                return Ok(processes[0].clone());
            }
            println!("{} Found multiple VRChat.exe processes:", "[!]".yellow().bold());
            for (index, process) in processes.iter().enumerate() {
                println!("  [{}] PID {} — {}", index + 1, process.pid, process.comm);
            }
            loop {
                print!("Choose process [1-{}]: ", processes.len());
                io::stdout().flush()?;
                let mut input = String::new();
                io::stdin().read_line(&mut input)?;
                if let Ok(index) = input.trim().parse::<usize>() {
                    if (1..=processes.len()).contains(&index) {
                        return Ok(processes[index - 1].clone());
                    }
                }
                println!("{} Invalid selection.", "[!]".yellow());
            }
        }
        thread::sleep(POLL_INTERVAL);
    }
}

fn snapshot_cache(root: &Path) -> HashMap<PathBuf, CacheFile> {
    let mut files = HashMap::new();
    for entry in WalkDir::new(root).follow_links(false).into_iter().filter_map(std::result::Result::ok) {
        if entry.file_type().is_file() && entry.file_name() == "__data" {
            if let Ok(metadata) = entry.metadata() {
                let path = entry.path().to_path_buf();
                let item = CacheFile {
                    path: path.clone(),
                    size: metadata.len(),
                    modified: metadata.modified().ok(),
                };
                files.insert(path, item);
            }
        }
    }
    files
}

fn wait_for_new_cache_files(root: &Path, baseline: &HashMap<PathBuf, CacheFile>, args: &Args) -> Result<Vec<CacheFile>> {
    loop {
        prompt_enter("Press Enter to check for new __data files...")?;
        let current = snapshot_cache(root);
        let mut changed: Vec<CacheFile> = current
            .values()
            .filter(|item| match baseline.get(&item.path) {
                None => true,
                Some(old) => old.size != item.size || old.modified != item.modified,
            })
            .cloned()
            .collect();
        changed.sort_by(|a, b| a.path.cmp(&b.path));

        if !changed.is_empty() {
            println!("{} Found {} new/changed __data file(s):", "[OK]".green().bold(), changed.len());
            for item in &changed {
                let relative = item.path.strip_prefix(root).unwrap_or(&item.path);
                println!("  {}", format!("Cache-WindowsPlayer/{}/__data", relative.parent().unwrap_or(Path::new("" )).display()).bright_green());
                if args.verbose {
                    println!("    {} ({} bytes)", item.path.display(), item.size);
                }
            }
            return Ok(changed);
        }

        println!("{} No new or changed __data file was detected.", "[!]".yellow().bold());
        println!("{} If this avatar is already cached, close VRChat and delete the files INSIDE Cache-WindowsPlayer, but do not delete the folder itself. Then relaunch VRChat and load the avatar again.", "TIP:".yellow().bold());
        println!("{}", "Press Enter to check again after loading/reloading the avatar, or Ctrl+C to exit.".dimmed());
    }
}

fn parse_memory_maps(pid: i32) -> Result<Vec<MemoryRegion>> {
    let file = File::open(format!("/proc/{pid}/maps"))
        .with_context(|| format!("Could not open /proc/{pid}/maps"))?;
    let reader = BufReader::new(file);
    let mut regions = Vec::new();
    for line in reader.lines() {
        let line = line?;
        let mut parts = line.split_whitespace();
        let Some(range) = parts.next() else { continue };
        let Some(perms) = parts.next() else { continue };
        if !perms.starts_with('r') {
            continue;
        }
        let Some((start, end)) = range.split_once('-') else { continue };
        let (Ok(start), Ok(end)) = (usize::from_str_radix(start, 16), usize::from_str_radix(end, 16)) else { continue };
        if start >= end {
            continue;
        }
        // Skip pseudo-mappings that do not contain ordinary application data.
        let name = parts.collect::<Vec<_>>().join(" ");
        if name == "[vvar]" || name == "[vdso]" || name == "[vsyscall]" {
            continue;
        }
        regions.push(MemoryRegion { start, end, perms: perms.to_string(), name });
    }
    Ok(regions)
}

fn read_remote(pid: i32, address: usize, length: usize) -> io::Result<Vec<u8>> {
    if length == 0 {
        return Ok(Vec::new());
    }
    let mut buffer = vec![0u8; length];
    let mut local = libc::iovec {
        iov_base: buffer.as_mut_ptr().cast(),
        iov_len: buffer.len(),
    };
    let mut remote = libc::iovec {
        iov_base: address as *mut libc::c_void,
        iov_len: length,
    };
    let result = unsafe {
        libc::process_vm_readv(pid as libc::pid_t, &mut local, 1, &mut remote, 1, 0)
    };
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    buffer.truncate(result as usize);
    Ok(buffer)
}

fn marker_patterns() -> Vec<(TextEncoding, Vec<u8>)> {
    [TextEncoding::Utf8, TextEncoding::Utf16Le, TextEncoding::Utf16Be, TextEncoding::Utf32Le, TextEncoding::Utf32Be]
        .into_iter()
        .map(|encoding| (encoding, encoding.marker_bytes()))
        .collect()
}

fn decode_utf16(bytes: &[u8], big_endian: bool) -> String {
    let units: Vec<u16> = bytes.chunks_exact(2)
        .map(|chunk| if big_endian { u16::from_be_bytes([chunk[0], chunk[1]]) } else { u16::from_le_bytes([chunk[0], chunk[1]]) })
        .collect();
    String::from_utf16_lossy(&units)
}

fn decode_utf32(bytes: &[u8], big_endian: bool) -> String {
    bytes.chunks_exact(4)
        .filter_map(|chunk| {
            let raw = [chunk[0], chunk[1], chunk[2], chunk[3]];
            let value = if big_endian { u32::from_be_bytes(raw) } else { u32::from_le_bytes(raw) };
            char::from_u32(value)
        })
        .collect()
}

fn is_base64_char(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'=' | b'-' | b'_')
}

fn decode_candidate_key(candidate: &str) -> Option<Vec<u8>> {
    [
        STANDARD.decode(candidate),
        STANDARD_NO_PAD.decode(candidate),
        URL_SAFE.decode(candidate),
        URL_SAFE_NO_PAD.decode(candidate),
    ]
    .into_iter()
    .find_map(|result| result.ok().filter(|bytes| bytes.len() == 32))
}

fn decode_32(candidate: &str) -> bool {
    decode_candidate_key(candidate).is_some()
}

fn base64_candidates(text: &str) -> Vec<String> {
    let bytes = text.as_bytes();
    let mut found = HashSet::new();
    let mut index = 0;
    while index < bytes.len() {
        if !is_base64_char(bytes[index]) {
            index += 1;
            continue;
        }
        let start = index;
        while index < bytes.len() && is_base64_char(bytes[index]) {
            index += 1;
        }
        let run = &text[start..index];
        // An AES-256 key is 32 bytes: 43 Base64 characters without padding,
        // or 44 with padding. Test every such substring to tolerate adjacent text.
        for width in [43usize, 44usize] {
            if run.len() < width || run.len() > 512 {
                continue;
            }
            for offset in 0..=(run.len() - width) {
                if !run.is_char_boundary(offset) || !run.is_char_boundary(offset + width) {
                    continue;
                }
                let candidate = &run[offset..offset + width];
                if decode_32(candidate) {
                    found.insert(candidate.to_string());
                }
            }
        }
    }
    let mut result: Vec<String> = found.into_iter().collect();
    result.sort();
    result
}

fn candidates_from_context(context: &[u8], marker_offset: usize, hit: &MarkerHit) -> Vec<Candidate> {
    let mut out = Vec::new();
    // Raw UTF-8/ASCII: Base64 characters are ASCII-compatible.
    let utf8 = String::from_utf8_lossy(context).into_owned();
    for value in base64_candidates(&utf8) {
        out.push(Candidate { decoded_len: 32, value, encoding: TextEncoding::Utf8, marker_address: hit.address });
    }

    // Align decoding at the marker's code-unit boundary so the context's clipped
    // beginning cannot shift UTF-16/UTF-32 units.
    let aligned16 = marker_offset - (marker_offset % 2);
    let le16 = decode_utf16(&context[aligned16..], false);
    for value in base64_candidates(&le16) {
        out.push(Candidate { decoded_len: 32, value, encoding: TextEncoding::Utf16Le, marker_address: hit.address });
    }
    let be16 = decode_utf16(&context[aligned16..], true);
    for value in base64_candidates(&be16) {
        out.push(Candidate { decoded_len: 32, value, encoding: TextEncoding::Utf16Be, marker_address: hit.address });
    }

    let aligned32 = marker_offset - (marker_offset % 4);
    let le32 = decode_utf32(&context[aligned32..], false);
    for value in base64_candidates(&le32) {
        out.push(Candidate { decoded_len: 32, value, encoding: TextEncoding::Utf32Le, marker_address: hit.address });
    }
    let be32 = decode_utf32(&context[aligned32..], true);
    for value in base64_candidates(&be32) {
        out.push(Candidate { decoded_len: 32, value, encoding: TextEncoding::Utf32Be, marker_address: hit.address });
    }
    out
}

fn scan_process_memory(process: &ProcessInfo, args: &Args) -> Result<Vec<Candidate>> {
    let regions = parse_memory_maps(process.pid)?;
    if regions.is_empty() {
        bail!("No readable memory mappings were found for PID {}.", process.pid);
    }
    let total_bytes: u64 = regions.iter().map(|r| (r.end - r.start) as u64).sum();
    if args.verbose {
        println!("{} {} readable memory mappings; approximately {:.2} GiB.", "[verbose]".dimmed(), regions.len(), total_bytes as f64 / 1024f64.powi(3));
    }

    let progress = ProgressBar::new(total_bytes);
    progress.set_style(ProgressStyle::with_template("{spinner:.cyan} [{bar:32.cyan/blue}] {percent:>3}% {bytes}/{total_bytes} {msg}")?
        .progress_chars("━━╸─"));
    progress.set_message("Scanning readable memory");

    let patterns = marker_patterns();
    let mut hits = Vec::<MarkerHit>::new();
    let mut seen_hits = HashSet::<(usize, TextEncoding)>::new();
    let mut bytes_read = 0u64;
    let mut skipped_bytes = 0u64;

    for region in &regions {
        if args.verbose {
            eprintln!("{} 0x{:x}-0x{:x} {} {}", "[verbose] map".dimmed(), region.start, region.end, region.perms, region.name);
        }
        let mut address = region.start;
        let mut carry = Vec::<u8>::new();
        while address < region.end {
            let requested = CHUNK_SIZE.min(region.end - address);
            match read_remote(process.pid, address, requested) {
                Ok(buffer) if !buffer.is_empty() => {
                    let read_len = buffer.len();
                    let mut joined = Vec::with_capacity(carry.len() + read_len);
                    joined.extend_from_slice(&carry);
                    joined.extend_from_slice(&buffer);
                    let joined_base = address.saturating_sub(carry.len());

                    for (encoding, pattern) in &patterns {
                        for offset in memmem::find_iter(&joined, pattern) {
                            let marker_address = joined_base + offset;
                            // The carried prefix also catches markers split across chunks.
                            // Deduplication prevents reporting an earlier hit twice.
                            if seen_hits.insert((marker_address, *encoding)) {
                                hits.push(MarkerHit {
                                    address: marker_address,
                                    encoding: *encoding,
                                    region_start: region.start,
                                    region_end: region.end,
                                });
                                if args.verbose {
                                    eprintln!("{} {} marker at 0x{:x}", "[verbose]".dimmed(), encoding.label(), marker_address);
                                }
                            }
                        }
                    }

                    carry = if joined.len() > CARRY_SIZE {
                        joined[joined.len() - CARRY_SIZE..].to_vec()
                    } else {
                        joined
                    };
                    address += read_len;
                    bytes_read += read_len as u64;
                    progress.inc(read_len as u64);
                }
                Ok(_) => {
                    let skip = 4096.min(region.end - address);
                    address += skip;
                    skipped_bytes += skip as u64;
                    progress.inc(skip as u64);
                    carry.clear();
                }
                Err(error) if error.raw_os_error() == Some(libc::EPERM) => {
                    progress.finish_and_clear();
                    bail!("Linux denied access to PID {} memory (EPERM). process_vm_readv is subject to ptrace access checks. The scanner will not bypass those OS/game protections. Try running it as the same desktop user as Steam, and check whether your system's ptrace policy or anti-cheat prevents access. See the Linux man page: https://man7.org/linux/man-pages/man2/process_vm_readv.2.html", process.pid);
                }
                Err(error) if error.raw_os_error() == Some(libc::ESRCH) => {
                    progress.finish_and_clear();
                    bail!("VRChat process {} exited during the scan.", process.pid);
                }
                Err(error) => {
                    let skip = 4096.min(region.end - address);
                    if args.verbose {
                        eprintln!("{} read at 0x{:x} failed ({error}); skipping {skip} bytes", "[verbose]".yellow(), address);
                    }
                    address += skip;
                    skipped_bytes += skip as u64;
                    progress.inc(skip as u64);
                    carry.clear();
                }
            }
        }
    }
    progress.finish_with_message("Memory scan complete");

    if args.verbose {
        println!("{} Read approximately {:.2} GiB; skipped {:.2} MiB; found {} marker hit(s).", "[verbose]".dimmed(), bytes_read as f64 / 1024f64.powi(3), skipped_bytes as f64 / 1024f64.powi(2), hits.len());
    }

    let context_bar = ProgressBar::new(hits.len() as u64);
    context_bar.set_style(ProgressStyle::with_template("{spinner:.cyan} Checking marker contexts [{bar:32.cyan/blue}] {pos}/{len}")?
        .progress_chars("━━╸─"));

    let mut by_value: HashMap<String, Candidate> = HashMap::new();
    for hit in &hits {
        let start = hit.address.saturating_sub(CONTEXT_EACH_SIDE).max(hit.region_start);
        let marker_len = hit.encoding.marker_bytes().len();
        let end = hit.address.saturating_add(marker_len + CONTEXT_EACH_SIDE).min(hit.region_end);
        if end <= start {
            context_bar.inc(1);
            continue;
        }
        match read_remote(process.pid, start, end - start) {
            Ok(context) => {
                let marker_offset = hit.address.saturating_sub(start);
                for candidate in candidates_from_context(&context, marker_offset, hit) {
                    by_value.entry(candidate.value.clone()).or_insert(candidate);
                }
            }
            Err(error) if error.raw_os_error() == Some(libc::EPERM) => {
                context_bar.finish_and_clear();
                bail!("Linux denied access while reading marker context: {error}");
            }
            Err(error) => {
                if args.verbose {
                    eprintln!("{} Could not read context at 0x{:x}: {error}", "[verbose]".yellow(), hit.address);
                }
            }
        }
        context_bar.inc(1);
    }
    context_bar.finish_and_clear();

    let mut candidates: Vec<Candidate> = by_value.into_values().collect();
    candidates.sort_by(|a, b| a.value.cmp(&b.value));
    Ok(candidates)
}

fn write_report(pid: i32, cache_dir: &Path, new_files: &[CacheFile], candidates: &[Candidate]) -> Result<PathBuf> {
    let timestamp = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
    let path = PathBuf::from(format!("/tmp/vrc-keyscan-{pid}-{timestamp}.txt"));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .with_context(|| format!("Could not create report at {}", path.display()))?;

    writeln!(file, "vrc-keyscan report")?;
    writeln!(file, "pid={pid}")?;
    writeln!(file, "cache_directory={}", cache_dir.display())?;
    writeln!(file, "new_or_changed_data_files={}", new_files.len())?;
    for (index, item) in new_files.iter().enumerate() {
        writeln!(file, "data_file_{}={}", index + 1, item.path.display())?;
    }
    writeln!(file, "candidate_count={}", candidates.len())?;
    writeln!(file, "")?;
    for (index, candidate) in candidates.iter().enumerate() {
        writeln!(file, "candidate_{}={}", index + 1, candidate.value)?;
        writeln!(file, "encoding_{}={}", index + 1, candidate.encoding.label())?;
        writeln!(file, "marker_address_{}=0x{:x}", index + 1, candidate.marker_address)?;
        writeln!(file, "decoded_length_{}={}", index + 1, candidate.decoded_len)?;
        writeln!(file)?;
    }
    file.sync_all()?;
    Ok(path)
}


// A candidate is only accepted after every authenticated GCM envelope in at
// least one newly detected UnityFS cache file decrypts successfully.
fn find_matching_key(candidates: &[Candidate], files: &[CacheFile], args: &Args) -> Result<MatchingKey> {
    let mut attempts = 0usize;
    let mut encrypted_files = 0usize;

    for cache_file in files {
        let data = fs::read(&cache_file.path)
            .with_context(|| format!("Could not read cache file {}", cache_file.path.display()))?;

        if !data.starts_with(b"UnityFS") {
            if args.verbose {
                println!("{} Skipping non-UnityFS file {}", "[verbose]".dimmed(), cache_file.path.display());
            }
            continue;
        }

        let Some(header_end) = find_header_end(&data) else {
            if args.verbose {
                println!("{} Skipping file with invalid UnityFS header: {}", "[verbose]".yellow(), cache_file.path.display());
            }
            continue;
        };
        let flags_offset = header_end - 4;
        let flags = u32::from_be_bytes(data[flags_offset..flags_offset + 4].try_into()?);
        if flags & 0x400 == 0 {
            if args.verbose {
                println!("{} Skipping UnityFS file without GCM flag: {}", "[verbose]".dimmed(), cache_file.path.display());
            }
            continue;
        }
        encrypted_files += 1;
        println!("{} {}", "[INFO] Testing against:".cyan(), cache_file.path.display());
        // A candidate rejected by one changed file may still belong to another
        // changed file, so deduplicate its Base64 variants separately per file.
        let mut seen_keys_for_file = HashSet::<Vec<u8>>::new();

        for (index, candidate) in candidates.iter().enumerate() {
            let Some(key) = decode_candidate_key(&candidate.value) else { continue };
            if !seen_keys_for_file.insert(key.clone()) {
                continue;
            }
            attempts += 1;

            if args.verbose {
                println!("{} Trying candidate {} ({}, marker 0x{:x})", "[verbose]".dimmed(), index + 1, candidate.encoding.label(), candidate.marker_address);
            }

            match decrypt_gcm_bundle(&data, &key) {
                Ok(decrypted) => {
                    return Ok(MatchingKey {
                        candidate: candidate.clone(),
                        key,
                        matched_file: cache_file.path.clone(),
                        decrypted_bytes: decrypted.bytes,
                        envelope_count: decrypted.envelope_count,
                        attempts,
                    });
                }
                Err(error) => {
                    if args.verbose {
                        println!("{} Candidate {} rejected: {}", "[verbose]".yellow(), index + 1, error);
                    }
                }
            }
        }
    }

    if encrypted_files == 0 {
        bail!("None of the new/changed __data files is an encrypted UnityFS bundle with the 0x400 GCM flag. There is no authenticated GCM data against which to validate a key.");
    }

    bail!("No candidate authenticated successfully against the {} encrypted cache file(s) ({} candidate/file checks performed). The file may be incomplete/corrupt, or the required key may not have been captured in this memory scan.", encrypted_files, attempts)
}

// Returns the byte immediately after the fixed UnityFS header fields:
// signature, format version, two NUL-terminated version strings, total size,
// compressed/uncompressed block-info sizes, and flags.
fn find_header_end(data: &[u8]) -> Option<usize> {
    if !data.starts_with(b"UnityFS") || data.len() < 7 + 4 {
        return None;
    }

    // "UnityFS" is 7 bytes, followed by the big-endian format version.
    let mut pos = 7usize.checked_add(4)?;

    // Player version and engine version are both NUL-terminated UTF-8 strings.
    for _ in 0..2 {
        let remaining = data.get(pos..)?;
        let terminator = remaining.iter().position(|byte| *byte == 0)?;
        pos = pos.checked_add(terminator)?.checked_add(1)?;
    }

    // uint64 total size + uint32 compressed block-info size +
    // uint32 uncompressed block-info size + uint32 flags.
    let end = pos.checked_add(20)?;
    if end > data.len() {
        return None;
    }
    Some(end)
}

fn decrypt_file_data(data: &[u8], key: &[u8]) -> Result<DecryptedFile> {
    if key.len() != 32 {
        bail!("AES-256 requires a 32-byte key");
    }

    if data.starts_with(b"UnityFS") {
        let header_end = find_header_end(data).ok_or_else(|| anyhow!("Invalid UnityFS header"))?;
        let flags_offset = header_end - 4;
        let flags = u32::from_be_bytes(data[flags_offset..flags_offset + 4].try_into()?);

        if flags & 0x400 != 0 {
            let decrypted = decrypt_gcm_bundle(data, key)?;
            return Ok(DecryptedFile {
                bytes: decrypted.bytes,
                format: "Unity 6 AES-256-GCM",
                envelope_count: Some(decrypted.envelope_count),
            });
        }

        return Ok(DecryptedFile {
            bytes: data.to_vec(),
            format: "Unencrypted UnityFS",
            envelope_count: None,
        });
    }

    // Older cache format: AES-256-CBC with a 16-byte IV prefix.
    if data.len() < 32 {
        bail!("File too short for AES-256-CBC");
    }
    let (iv, ciphertext) = data.split_at(16);
    if ciphertext.len() % 16 != 0 {
        bail!("Invalid AES-256-CBC ciphertext length");
    }
    let decryptor = cbc::Decryptor::<Aes256>::new_from_slices(key, iv)
        .map_err(|_| anyhow!("Invalid AES-256-CBC key or IV"))?;
    let mut buffer = ciphertext.to_vec();
    let plaintext = decryptor
        .decrypt_padded_mut::<Pkcs7>(&mut buffer)
        .map_err(|_| anyhow!("AES-256-CBC decryption failed (invalid key or damaged data)"))?;

    Ok(DecryptedFile {
        bytes: plaintext.to_vec(),
        format: "AES-256-CBC",
        envelope_count: None,
    })
}

fn decrypt_gcm_bundle(data: &[u8], key: &[u8]) -> Result<GcmDecryption> {
    if key.len() != 32 {
        bail!("AES-256-GCM requires a 32-byte key");
    }
    let header_end = find_header_end(data).ok_or_else(|| anyhow!("Invalid UnityFS header"))?;
    let flags_offset = header_end - 4;
    let flags = u32::from_be_bytes(data[flags_offset..flags_offset + 4].try_into()?);

    if flags & 0x400 == 0 {
        bail!("GCM encryption flag is not set");
    }
    let block_info_size = u32::from_be_bytes(data[flags_offset - 8..flags_offset - 4].try_into()?) as usize;
    let block_info_start = data.len()
        .checked_sub(block_info_size)
        .ok_or_else(|| anyhow!("Invalid block-info size"))?;
    let data_start = (header_end + 15) & !15;
    if data_start > block_info_start {
        bail!("Invalid encrypted data boundaries");
    }

    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|_| anyhow!("Invalid AES-256-GCM key length"))?;
    // Avoid allocating a bundle-sized buffer for false-positive candidates:
    // most incorrect keys fail the first envelope's authentication tag.
    let mut output_data: Option<Vec<u8>> = None;

    let mut pos = data_start;
    let mut envelope_count = 0usize;
    while pos < block_info_start {
        if pos + 16 > block_info_start {
            bail!("Truncated GCM envelope header");
        }
        let nonce_bytes = &data[pos..pos + 12];
        let c_len = u32::from_le_bytes(data[pos + 12..pos + 16].try_into()?) as usize;
        pos += 16;
        if c_len == 0 {
            bail!("Invalid zero-length GCM envelope");
        }
        let end = pos.checked_add(c_len)
            .and_then(|value| value.checked_add(16))
            .ok_or_else(|| anyhow!("GCM envelope size overflow"))?;
        if end > block_info_start {
            bail!("GCM envelope extends beyond block-info");
        }

        let nonce = Nonce::from_slice(nonce_bytes);
        let plaintext = cipher
            .decrypt(nonce, &data[pos..end])
            .map_err(|_| anyhow!("GCM authentication failed: incorrect key or corrupted data"))?;
        if output_data.is_none() {
            // Copy UnityFS header and clear the encryption flag only after the
            // first authentication tag confirms that this candidate is plausible.
            let mut reconstructed = Vec::with_capacity(data.len());
            let mut header = data[..header_end].to_vec();
            let new_flags = flags & !0x400;
            header[flags_offset..flags_offset + 4].copy_from_slice(&new_flags.to_be_bytes());
            reconstructed.extend_from_slice(&header);
            reconstructed.resize(data_start, 0);
            output_data = Some(reconstructed);
        }
        output_data.as_mut().expect("output initialized after authenticated envelope").extend_from_slice(&plaintext);
        pos = end;
        envelope_count += 1;
    }

    if envelope_count == 0 {
        bail!("No GCM envelopes found");
    }
    let mut output_data = output_data.ok_or_else(|| anyhow!("No GCM plaintext was produced"))?;

    // Restore the block-info table, adjusting for per-envelope nonce/length/tag overhead.
    let block_info = &data[block_info_start..];
    let updated_block_info = recalc_block_info(block_info)?;
    output_data.extend_from_slice(&updated_block_info);

    // Update UnityFS total file size.
    let new_size = output_data.len() as u64;
    let size_offset = header_end - 20;
    if size_offset + 8 > output_data.len() {
        bail!("UnityFS size field is out of bounds");
    }
    output_data[size_offset..size_offset + 8].copy_from_slice(&new_size.to_be_bytes());

    Ok(GcmDecryption { bytes: output_data, envelope_count })
}

fn recalc_block_info(raw: &[u8]) -> Result<Vec<u8>> {
    if raw.len() < 20 {
        bail!("Block-info table too short");
    }
    let mut result = raw.to_vec();
    // First 16 bytes are the block-info hash.
    let block_count = u32::from_be_bytes(result[16..20].try_into()?) as usize;
    let mut pos = 20usize;

    for _ in 0..block_count {
        if pos + 10 > result.len() {
            bail!("Truncated block-info entry");
        }
        pos += 4; // Uncompressed size.
        let compressed_size = u32::from_be_bytes(result[pos..pos + 4].try_into()?);
        // Heuristic matching the observed Unity 6 envelope overhead: 12-byte nonce,
        // 4-byte length, and 16-byte authentication tag for each envelope.
        let envelopes = ((compressed_size as u64 + 65536 + 31) / (65536 + 32)).max(1) as u32;
        let new_size = compressed_size.checked_sub(envelopes * 32)
            .ok_or_else(|| anyhow!("Invalid encrypted block size in block-info table"))?;
        result[pos..pos + 4].copy_from_slice(&new_size.to_be_bytes());
        pos += 6; // Compressed size + block flags.
    }
    Ok(result)
}

fn expand_home(input: &str) -> Result<PathBuf> {
    if input == "~" {
        return home_dir();
    }
    if let Some(rest) = input.strip_prefix("~/") {
        return Ok(home_dir()?.join(rest));
    }
    let path = PathBuf::from(input);
    if path.is_absolute() {
        Ok(path)
    } else {
        Ok(std::env::current_dir()?.join(path))
    }
}

fn write_output_new(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("Could not create {}", parent.display()))?;
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .with_context(|| format!("Could not create output file {} (it may already exist; existing files are never overwritten)", path.display()))?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn marker_encodings_have_expected_widths() {
        assert_eq!(TextEncoding::Utf8.marker_bytes().len(), MARKER.len());
        assert_eq!(TextEncoding::Utf16Le.marker_bytes().len(), MARKER.len() * 2);
        assert_eq!(TextEncoding::Utf16Be.marker_bytes().len(), MARKER.len() * 2);
        assert_eq!(TextEncoding::Utf32Le.marker_bytes().len(), MARKER.len() * 4);
        assert_eq!(TextEncoding::Utf32Be.marker_bytes().len(), MARKER.len() * 4);
    }

    #[test]
    fn finds_padded_and_unpadded_aes256_base64() {
        let bytes = [0x5au8; 32];
        let padded = STANDARD.encode(bytes);
        let unpadded = STANDARD_NO_PAD.encode(bytes);
        assert_eq!(padded.len(), 44);
        assert_eq!(unpadded.len(), 43);
        assert!(base64_candidates(&format!("encryptionKey: {padded}")).contains(&padded));
        assert!(base64_candidates(&format!("encryptionKey: {unpadded}")).contains(&unpadded));
    }

    #[test]
    fn rejects_base64_values_that_are_not_32_bytes() {
        let value = STANDARD.encode([0x33u8; 24]);
        assert!(base64_candidates(&format!("encryptionKey: {value}")).is_empty());
    }

    #[test]
    fn extracts_from_utf16le_and_utf16be_contexts() {
        let key = STANDARD.encode([0x71u8; 32]);
        for (encoding, big_endian) in [(TextEncoding::Utf16Le, false), (TextEncoding::Utf16Be, true)] {
            let text = format!("prefix encryptionKey: {key}");
            let marker_offset_chars = "prefix ".encode_utf16().count();
            let units: Vec<u16> = text.encode_utf16().collect();
            let mut raw = Vec::new();
            for unit in units {
                let encoded = if big_endian { unit.to_be_bytes() } else { unit.to_le_bytes() };
                raw.extend_from_slice(&encoded);
            }
            let hit = MarkerHit {
                address: 0x1000 + marker_offset_chars * 2,
                encoding,
                region_start: 0x1000,
                region_end: 0x1000 + raw.len(),
            };
            let candidates = candidates_from_context(&raw, marker_offset_chars * 2, &hit);
            assert!(candidates.iter().any(|candidate| candidate.value == key));
        }
    }
}
