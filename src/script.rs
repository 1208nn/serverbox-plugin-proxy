//! Shell-script helpers shared by the reverse proxy and firewall writers.

pub const HOST_RUNNING_FN: &str =
    r#"host_running() { for p in $(pgrep -x "$1" 2>/dev/null); do grep -qE 'docker|containerd|libpod|kubepods|/lxc' "/proc/$p/cgroup" 2>/dev/null || return 0; done; return 1; }"#;

pub fn shell_quote_unix(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// Writes [content] to [file] (0644, through a staged file), checks it with
/// [check] and puts the previous file back when that fails, exiting [refused].
pub fn replace_file_script(file: &str, content: &str, check: &str, tag: &str, refused: i32) -> String {
    format!(
        "set -e; f={f}; mkdir -p \"$(dirname \"$f\")\"; [ -f \"$f\" ] && cp -p \"$f\" \"$f.sbm-bak\" || rm -f \"$f.sbm-bak\"; \
         cat > \"$f.new\" <<'{tag}'\n{content}{tag}\n\
         chmod 644 \"$f.new\"; mv \"$f.new\" \"$f\"; \
         if ! {{ {check}; }}; then if [ -f \"$f.sbm-bak\" ]; then mv \"$f.sbm-bak\" \"$f\"; else rm -f \"$f\"; fi; echo 'the new configuration was refused; the previous one is back' >&2; exit {refused}; fi",
        f = shell_quote_unix(file)
    )
}
