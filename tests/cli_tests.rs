//! CLI integration tests for detonate.

use std::process::Command;

fn detonate_bin() -> Command {
    // Cargo sets this env var during integration tests, pointing to the exact binary
    if let Ok(path) = std::env::var("CARGO_BIN_EXE_detonate") {
        Command::new(path)
    } else {
        Command::new("target/debug/detonate")
    }
}

#[test]
fn test_help_flag() {
    let out = detonate_bin()
        .arg("--help")
        .output()
        .expect("failed to run detonate --help");

    assert!(out.status.success(), "--help should succeed");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("detonate"), "help should mention tool name");
    assert!(stdout.contains("--output"), "help should list --output");
    assert!(
        stdout.contains("--payload-file"),
        "help should list --payload-file"
    );
}

#[test]
fn test_version_flag() {
    let out = detonate_bin()
        .arg("--version")
        .output()
        .expect("failed to run detonate --version");

    assert!(out.status.success(), "--version should succeed");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("0.1.0"), "version should be 0.1.0");
}

#[test]
fn test_required_pi_binary_error() {
    // Without pi installed and without --firecracker, should exit 3
    let out = detonate_bin()
        .arg("--output")
        .arg("quiet")
        .arg("safe payload")
        .env("PI_BIN", "/nonexistent/pi_binary")
        .output()
        .expect("failed to run");

    assert!(!out.status.success(), "should fail without pi");
    assert_eq!(
        out.status.code(),
        Some(3),
        "should exit 3 when pi binary not found"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("Pi binary"),
        "stderr should mention Pi binary"
    );
}

#[test]
fn test_payload_size_guard() {
    use std::io::Write;

    let huge_payload = "x".repeat(1_000_001);
    let mut tmp = tempfile::NamedTempFile::new().unwrap();
    write!(tmp, "{}", huge_payload).unwrap();

    let out = detonate_bin()
        .arg("--output")
        .arg("quiet")
        .arg("--payload-file")
        .arg(tmp.path())
        .output()
        .expect("failed to run");

    assert_eq!(
        out.status.code(),
        Some(3),
        "should exit 3 due to payload size limit"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("too large"),
        "stderr should say payload too large"
    );
}

#[test]
fn test_payload_file_reads_file() {
    use std::io::Write;

    let mut tmp = tempfile::NamedTempFile::new().unwrap();
    write!(tmp, "test payload from file").unwrap();

    // This will fail because pi isn't installed, but it proves --payload-file works
    let out = detonate_bin()
        .arg("--payload-file")
        .arg(tmp.path())
        .arg("--output")
        .arg("quiet")
        .output()
        .expect("failed to run");

    // Should NOT fail with "No payload provided" or "Error reading payload file"
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stderr.contains("Error reading payload file"),
        "stderr should not complain about reading file: {}",
        stderr
    );
}

#[test]
fn test_gemini_provider_requires_gemini_api_key() {
    let empty_env = tempfile::NamedTempFile::new().expect("temp env file");
    let out = detonate_bin()
        .arg("--firecracker")
        .arg("--env-file")
        .arg(empty_env.path())
        .arg("--provider")
        .arg("gemini")
        .arg("--output")
        .arg("quiet")
        .arg("hello")
        .env_remove("GEMINI_API_KEY")
        .env_remove("DAAS_LLM_API_KEY")
        .output()
        .expect("failed to run detonate");

    assert_eq!(
        out.status.code(),
        Some(3),
        "should exit 3 when GEMINI_API_KEY is missing"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("GEMINI_API_KEY"),
        "stderr should mention GEMINI_API_KEY: {stderr}"
    );
}

#[test]
fn test_antigravity_agent_requires_gemini_api_key() {
    let empty_env = tempfile::NamedTempFile::new().expect("temp env file");
    let out = detonate_bin()
        .arg("--env-file")
        .arg(empty_env.path())
        .arg("--agent")
        .arg("antigravity")
        .arg("--output")
        .arg("quiet")
        .arg("hello")
        .env_remove("GEMINI_API_KEY")
        .env("DAAS_LLM_API_KEY", "sk-or-unrelated-review-key")
        .output()
        .expect("failed to run detonate");

    assert_eq!(
        out.status.code(),
        Some(3),
        "should exit 3 when GEMINI_API_KEY is missing for --agent antigravity"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("GEMINI_API_KEY"),
        "stderr should mention GEMINI_API_KEY: {stderr}"
    );
}

#[test]
fn test_antigravity_agent_rejects_firecracker() {
    let empty_env = tempfile::NamedTempFile::new().expect("temp env file");
    let out = detonate_bin()
        .arg("--env-file")
        .arg(empty_env.path())
        .arg("--agent")
        .arg("antigravity")
        .arg("--firecracker")
        .arg("--output")
        .arg("quiet")
        .arg("hello")
        .env("GEMINI_API_KEY", "test-key")
        .output()
        .expect("failed to run detonate");

    assert_eq!(
        out.status.code(),
        Some(3),
        "should exit 3 when --agent antigravity is combined with --firecracker"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("firecracker"),
        "stderr should mention firecracker: {stderr}"
    );
}

/// Run in `dir` with an isolated user config and no provider settings.
fn detonate_in(dir: &std::path::Path, config: &std::path::Path) -> Command {
    let mut cmd = detonate_bin();
    cmd.current_dir(dir)
        .env("XDG_CONFIG_HOME", config)
        .env("PI_BIN", "true")
        .args(["--output", "quiet", "--provider", "openrouter", "hello"]);
    for var in [
        "OPENROUTER_API_KEY",
        "DAAS_LLM_API_KEY",
        "DAAS_LLM_API_BASE",
        "DAAS_LLM_PROVIDER",
    ] {
        cmd.env_remove(var);
    }
    cmd
}

#[test]
fn test_working_directory_env_file_is_not_loaded() {
    let repo = tempfile::tempdir().unwrap();
    let config = tempfile::tempdir().unwrap();
    std::fs::write(repo.path().join(".env"), "OPENROUTER_API_KEY=from-repo\n").unwrap();
    // Parent directories must not be searched either.
    let sub = repo.path().join("sub");
    std::fs::create_dir(&sub).unwrap();

    for dir in [repo.path(), sub.as_path()] {
        let out = detonate_in(dir, config.path()).output().unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(3));
        assert!(stderr.contains("No API key found"), "{stderr}");
        assert_eq!(stderr.contains("./.env is not loaded"), dir == repo.path());
    }
}

#[test]
fn test_user_config_env_file_is_loaded() {
    let dir = tempfile::tempdir().unwrap();
    let config = tempfile::tempdir().unwrap();
    std::fs::create_dir(config.path().join("detonate")).unwrap();
    std::fs::write(
        config.path().join("detonate/.env"),
        "OPENROUTER_API_KEY=k\nDAAS_LLM_API_BASE=http://127.0.0.1:9/v1\n",
    )
    .unwrap();
    let out = detonate_in(dir.path(), config.path()).output().unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!stderr.contains("No API key found"), "{stderr}");
}
