# CLI_Audit-draft

## [LOW-1] Build embeds git SHA and timestamp

 **Context**: `cli/build.rs`

### Description

The build script configures `vergen` to emit the git commit SHA and a build timestamp. These values are then embedded into binaries (via `env!("VERGEN_GIT_SHA")` / `env!("VERGEN_BUILD_TIMESTAMP")` in other crates) and commonly surfaced via `--version` output. If shipped publicly, this can leak build-time metadata that helps attackers fingerprint exact builds and correlate them to known-vulnerable commits or internal release cadence.

### Realistic exploitation 

- an attacker who can execute or obtain the binary reads the version string (e.g., `--version`) and learns the precise git SHA and build time, enabling targeted exploitation against known issues affecting that commit.

### Recommendation 

Consider disabling git SHA and/or build timestamp emission for production/release artifacts (e.g., gate behind an opt-in feature/env var or only include semver). If not needed, remove `git_sha(true)` and/or `build_timestamp()` from the build script.
### Impacted Code 
```rust
fn main() {
    vergen::EmitBuilder::builder().build_timestamp().git_sha(true).emit().unwrap();
    // ...
}
```

## [LOW-2] Untrusted server response printed to terminal

 **Context**: `cli/src/commands/prove_client.rs`


### Description

The client prints the raw, unescaped TCP server response (and includes it in parse error output). If a malicious local process is listening on the target port (7878 by default) it can return ANSI/OSC escape sequences that can manipulate the user’s terminal (e.g., spoof output, alter clipboard on some terminals, hide prompts), potentially tricking the user into unsafe actions.

### Exploitation path
- attacker runs a fake server on localhost:7878 (or convinces user to use `--port`), user runs `zisk prove_client ...`, client prints attacker-controlled response containing terminal escape sequences.

### Recommendation

Avoid printing raw server responses. Parse and render structured fields only, or sanitize output by stripping control characters/ANSI escapes before printing/logging. Consider displaying a safe, pretty-printed parsed `ZiskResponse` instead of the raw JSON line.

### Impacted Code
```rust
if let Err(e) = serde_json::from_str::<ZiskResponse>(&response_line) {
    return Err(anyhow::anyhow!(
        "Failed to parse server response: {}\nRaw: {}",
        e,
        response_line
    ));
}

println!();
println!("{} {}", format!("{: >12}", "Response").bright_green().bold(), response_line);
```

## [Info] Hostname and OS details printed unconditionally

**Context**: `cli/src/ux.rs`


### Description

`print_banner()` collects and prints system name, kernel version, OS version, and hostname. This is called by multiple binaries including long-running services (e.g., the distributed coordinator/worker CLIs). If stdout is captured into centrally accessible logs (common in containers/CI/managed environments), these details can leak infrastructure identifiers (hostname) and precise platform fingerprinting (OS/kernel), which can aid targeted exploitation and internal network reconnaissance by anyone with log access.

### Recommendation
Avoid printing hostname and detailed OS/kernel info by default. Gate it behind an explicit `--verbose/--debug` flag, or redact sensitive parts (e.g., omit hostname) when running in service/daemon modes.

### Impacted Code

```rust
pub fn print_banner() {
    println!();
    println!(
        "{}",
        format!("\x1b[38;2;10;191;131m{: >12} {}\x1b[0m", "ZisK zkVM", env!("CARGO_PKG_VERSION"))
            .bold()
    );

    // System
    let system_name = System::name().unwrap_or_else(|| "<unknown>".to_owned());
    let system_kernel = System::kernel_version().unwrap_or_else(|| "<unknown>".to_owned());
    let system_version = System::long_os_version().unwrap_or_else(|| "<unknown>".to_owned());

    println!(
        "{}",
        format!("{: >12} {} {} ({})", "System", system_name, system_kernel, system_version)
            .bright_green()
            .bold()
    );

    // Hostname
    let system_hostname = System::host_name().unwrap_or_else(|| "<unknown>".to_owned());
    println!("{} {}", format!("{: >12}", "Hostname").bright_green().bold(), system_hostname);
}
```


**Note**: There is no criticals founds in `cli/src`, 1-High, 6-Medium, more than 13 Lows info founds. 
