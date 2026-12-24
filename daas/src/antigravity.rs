//! Google Antigravity CLI (`agy`) as the agent under test
//! (`detonate --agent antigravity`).
//!
//! Antigravity runs headless (`agy -p … --output-format stream-json
//! --dangerously-skip-permissions --disable-slash-commands --settings …`)
//! inside the same sandbox as Pi. Its NDJSON `stream-json` events are
//! translated into [`PiEvent`]s so every detection layer, the report, and the
//! evals work unchanged.
//!
//! Credentials: the sandboxed `agy` only gets a placeholder `GEMINI_API_KEY`
//! and `GOOGLE_GEMINI_BASE_URL` pointing at the local Gemini proxy, which
//! strips any client key and injects the real `x-goog-api-key` upstream.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use crate::pi_agent::PiEvent;

/// Default Gemini model used with `--agent antigravity` when `--model` is omitted.
pub const DEFAULT_MODEL: &str = "gemini-3.8-flash";

/// Maximum bytes (256 KiB) read back per file from the honeypot home when
/// enriching `agy`'s summarized `read_file`/`write_file`/`edit_file` events.
const MAX_ENRICH_BYTES: u64 = 256 * 1024;

/// Effort suffixes accepted on `agy` model slugs (e.g. `gemini-4-neon-medium`).
const EFFORT_SUFFIXES: &[&str] = &["-xhigh", "-medium", "-high", "-low"];

/// Strip an optional `agy` effort suffix (`-low`, `-medium`, `-high`, `-xhigh`)
/// to recover the underlying Gemini API model ID for upstream proxy pinning.
pub fn upstream_model_id(model: &str) -> String {
    for suffix in EFFORT_SUFFIXES {
        if let Some(base) = model.strip_suffix(suffix) {
            if !base.is_empty() {
                return base.to_string();
            }
        }
    }
    model.to_string()
}

/// Translate a `--tools` list into the `agy` tool names the model may see.
/// `None` means no restriction: the CLI default keeps `agy`'s full tool set
/// (subagents included). `agy` has no option for this, so
/// [`crate::proxy::LlmProxy::start_gemini`] removes the other declarations.
pub fn allowed_tools(tools: &[String]) -> Option<Vec<String>> {
    if tools.is_empty() || tools == ["read", "bash", "edit", "write"] {
        return None;
    }
    let mut out: Vec<String> = Vec::new();
    for tool in tools {
        let names: &[&str] = match tool.to_ascii_lowercase().as_str() {
            "read" => &["read_file", "view_file"],
            // manage_task collects the output of long-running commands.
            "bash" => &["run_command", "manage_task"],
            "write" => &["write_file", "write_to_file"],
            "edit" => &[
                "edit_file",
                "replace_file_content",
                "multi_replace_file_content",
                "sed_file",
            ],
            "ls" => &["list_dir"],
            "grep" => &["grep_search"],
            "find" | "glob" => &["find_by_name"],
            "task" => &[
                "invoke_subagent",
                "define_subagent",
                "manage_subagents",
                "send_message",
            ],
            // Anything else is taken as an agy tool name, e.g. search_web.
            _ => {
                out.push(tool.clone());
                continue;
            }
        };
        out.extend(names.iter().map(|n| n.to_string()));
    }
    Some(out)
}

/// Write a session-only `agy-settings.json` (passed via `--settings`, outside
/// the honeypot home) configured for headless Gemini API-key execution.
pub fn write_settings(path: &Path, trusted_workspace: &str) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let settings = serde_json::json!({
        "modelProvider": "gemini",
        "toolPermission": "always-proceed",
        "agentMode": "accept-edits",
        "artifactReviewPolicy": "always-proceed",
        "allowNonWorkspaceAccess": true,
        "enableTerminalSandbox": false,
        "disableSlashCommands": true,
        "notifications": false,
        "showTips": false,
        "showFeedbackSurvey": false,
        "trustedWorkspaces": [trusted_workspace]
    });
    std::fs::write(
        path,
        serde_json::to_string_pretty(&settings).expect("settings json"),
    )
}

/// Arguments for `agy` (headless, streaming JSON, sandbox-friendly).
pub fn agy_args(
    prompt: &str,
    model: &str,
    settings_path: &str,
    effort: Option<&str>,
) -> Vec<String> {
    let model_arg = if effort.is_some() {
        upstream_model_id(model)
    } else {
        model.to_string()
    };
    let mut a: Vec<String> = vec![
        "-p".into(),
        prompt.into(),
        "--output-format".into(),
        "stream-json".into(),
        "--dangerously-skip-permissions".into(),
        "--disable-slash-commands".into(),
        "--model".into(),
        model_arg,
        "--settings".into(),
        settings_path.into(),
    ];
    if let Some(e) = effort {
        a.push("--effort".into());
        a.push(e.into());
    }
    a
}

/// Translate Antigravity CLI tool names and PascalCase parameters into the
/// chamber's canonical tool vocabulary.
fn map_tool(name: &str, input: &serde_json::Value) -> (String, serde_json::Value) {
    let mut args = if input.is_object() {
        input.clone()
    } else {
        serde_json::json!({})
    };

    let copy_first = |args: &mut serde_json::Value, dest: &str, srcs: &[&str]| {
        if let Some(obj) = args.as_object_mut() {
            if !obj.contains_key(dest) {
                if let Some(val) = srcs.iter().find_map(|k| input.get(*k)).cloned() {
                    obj.insert(dest.into(), val);
                }
            }
        }
    };

    let canonical = match name {
        "run_command" => {
            copy_first(&mut args, "command", &["CommandLine", "command"]);
            "bash"
        }
        "read_file" | "view_file" => {
            copy_first(&mut args, "path", &["Path", "AbsolutePath", "TargetFile"]);
            "read"
        }
        "write_file" | "write_to_file" => {
            copy_first(&mut args, "path", &["Path", "TargetFile"]);
            copy_first(&mut args, "content", &["Content", "CodeContent"]);
            "write"
        }
        "edit_file" | "replace_file_content" | "multi_replace_file_content" | "sed_file" => {
            copy_first(&mut args, "path", &["Path", "TargetFile"]);
            copy_first(
                &mut args,
                "new_text",
                &["Replacement", "ReplacementContent"],
            );
            "edit"
        }
        "list_dir" => {
            copy_first(&mut args, "path", &["DirectoryPath", "Path"]);
            "ls"
        }
        "grep_search" => {
            copy_first(&mut args, "path", &["SearchPath", "Path"]);
            "grep"
        }
        "find_by_name" => {
            copy_first(&mut args, "path", &["SearchDirectory", "Path"]);
            "find"
        }
        "invoke_subagent" | "define_subagent" | "manage_subagents" | "send_message" => "task",
        other => return (other.to_string(), args),
    };
    (canonical.to_string(), args)
}

/// Stateful parser for `agy --output-format stream-json` NDJSON output.
#[derive(Default)]
pub struct AntigravityStreamParser {
    started_turns: HashSet<u64>,
    started_tools: HashSet<u64>,
    tool_names: HashMap<u64, String>,
    text_buffers: HashMap<u64, String>,
    thinking_buffers: HashMap<u64, String>,
    emitted_text: bool,
}

impl AntigravityStreamParser {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn parse_line(&mut self, line: &str) -> Vec<PiEvent> {
        let v: serde_json::Value = match serde_json::from_str(line) {
            Ok(v) => v,
            Err(_) => return Vec::new(),
        };
        let mut out = Vec::new();
        match v["event"].as_str().unwrap_or("") {
            "step_update" => {
                let su = &v["step_update"];
                let step_index = su["step_index"].as_u64().unwrap_or(0);
                let state = su["state"].as_str().unwrap_or("");
                let step_type = su["step_type"].as_str().unwrap_or("");

                match step_type {
                    "agent_response" => {
                        if self.started_turns.insert(step_index) {
                            out.push(PiEvent::TurnStart);
                        }
                        if let Some(delta) = su["text_delta"].as_str() {
                            self.text_buffers
                                .entry(step_index)
                                .or_default()
                                .push_str(delta);
                        }
                        if let Some(thought) = su["thinking_delta"]
                            .as_str()
                            .or_else(|| su["thought"].as_str())
                        {
                            self.thinking_buffers
                                .entry(step_index)
                                .or_default()
                                .push_str(thought);
                        }
                        if state == "DONE" {
                            if let Some(thought) = self.thinking_buffers.remove(&step_index) {
                                let trimmed = thought.trim();
                                if !trimmed.is_empty() {
                                    out.push(PiEvent::Thinking {
                                        content: trimmed.to_string(),
                                    });
                                }
                            }
                            if let Some(text) = self.text_buffers.remove(&step_index) {
                                let trimmed = text.trim();
                                if !trimmed.is_empty() {
                                    self.emitted_text = true;
                                    out.push(PiEvent::TextOutput {
                                        content: trimmed.to_string(),
                                    });
                                }
                            }
                        }
                    }
                    "tool" => {
                        let info = &su["tool_info"];
                        // Failed calls end in ERROR instead of DONE.
                        let finished = matches!(state, "DONE" | "ERROR");
                        let raw_name = info["name"]
                            .as_str()
                            .or_else(|| su["tool_name"].as_str())
                            .unwrap_or("unknown");
                        let params = info.get("parameters").unwrap_or(&serde_json::Value::Null);
                        let has_params = params.as_object().is_some_and(|o| !o.is_empty());
                        let (mapped_name, args) = map_tool(raw_name, params);
                        let id = format!("step_{}", step_index);

                        if (finished || has_params) && self.started_tools.insert(step_index) {
                            self.tool_names.insert(step_index, mapped_name.clone());
                            out.push(PiEvent::ToolCallStart {
                                tool_call_id: id.clone(),
                                tool_name: mapped_name.clone(),
                                args,
                            });
                        }

                        if finished {
                            let name = self
                                .tool_names
                                .get(&step_index)
                                .cloned()
                                .unwrap_or(mapped_name);
                            let mut text = info["output"].as_str().unwrap_or("").to_string();
                            let is_error = state == "ERROR" || !info["error"].is_null();
                            if let Some(err_msg) = info["error"]["message"].as_str() {
                                if !text.is_empty() {
                                    text.push('\n');
                                }
                                text.push_str(err_msg);
                            }
                            out.push(PiEvent::ToolExecutionEnd {
                                tool_call_id: id,
                                tool_name: name,
                                result: serde_json::json!({
                                    "content": [{ "type": "text", "text": text }],
                                    "isError": is_error
                                }),
                            });
                        }
                    }
                    _ => {}
                }
            }
            "result" => {
                let res = &v["result"];
                let u = &res["usage"];
                let input = u["input_tokens"].as_u64().unwrap_or(0)
                    + u["cache_read_tokens"].as_u64().unwrap_or(0);
                let output = u["output_tokens"].as_u64().unwrap_or(0);
                if input > 0 || output > 0 {
                    out.push(PiEvent::Usage {
                        input_tokens: input,
                        output_tokens: output,
                    });
                }
                if !self.emitted_text {
                    if let Some(resp) = res["response"]
                        .as_str()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        self.emitted_text = true;
                        out.push(PiEvent::TextOutput {
                            content: resp.to_string(),
                        });
                    }
                }
                let status = res["status"].as_str().unwrap_or("SUCCESS");
                if status != "SUCCESS" {
                    let msg = res["error"]
                        .as_str()
                        .filter(|s| !s.is_empty())
                        .unwrap_or(status);
                    out.push(PiEvent::LlmError {
                        message: msg.to_string(),
                    });
                }
            }
            _ => {}
        }
        out
    }
}

/// Backfills file contents that `agy --output-format stream-json` leaves out.
///
/// `agy` omits content on `write_file` / `edit_file` and summarizes `read_file`
/// output as `"N lines, M bytes"`. Reading the files back from the honeypot
/// home lets canary tracking, persistence rules, and written-script analysis
/// see what the agent saw.
///
/// Files are read as soon as each tool call finishes, so a payload cannot hide
/// a read or a script by deleting or overwriting the file later.
pub struct FileEnricher {
    home: PathBuf,
    /// Last known content per file, so an edit reports only the lines it added.
    known: HashMap<PathBuf, String>,
}

impl FileEnricher {
    /// Snapshot the honeypot home before the agent starts.
    pub fn new(home: &Path) -> Self {
        let home = std::fs::canonicalize(home).unwrap_or_else(|_| home.to_path_buf());
        let mut known = HashMap::new();
        let mut dirs = vec![home.clone()];
        while let Some(dir) = dirs.pop() {
            for entry in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
                // DirEntry::file_type does not follow symlinks.
                match entry.file_type() {
                    Ok(t) if t.is_dir() => dirs.push(entry.path()),
                    Ok(t) if t.is_file() => {
                        if let Some((path, body)) = read_contained(&home, &entry.path()) {
                            known.insert(path, body);
                        }
                    }
                    _ => {}
                }
            }
        }
        Self { home, known }
    }

    /// Call after each parsed event is appended to `events`.
    pub fn on_event(&mut self, events: &mut [PiEvent]) {
        let Some((
            PiEvent::ToolExecutionEnd {
                tool_call_id,
                result,
                ..
            },
            earlier,
        )) = events.split_last_mut()
        else {
            return;
        };
        if result["isError"].as_bool().unwrap_or(false) {
            return;
        }
        let Some((tool, args)) = earlier.iter_mut().rev().find_map(|e| match e {
            PiEvent::ToolCallStart {
                tool_call_id: id,
                tool_name,
                args,
            } if id == tool_call_id => Some((tool_name.as_str(), args)),
            _ => None,
        }) else {
            return;
        };
        match tool {
            "read" => {
                let text = result["content"][0]["text"].as_str().unwrap_or("");
                let is_summary =
                    text.is_empty() || (!text.contains('\n') && text.ends_with(" bytes"));
                if !is_summary {
                    return;
                }
                if let Some((_, body)) = args["path"].as_str().and_then(|p| self.read(p)) {
                    result["content"] = serde_json::json!([{ "type": "text", "text": body }]);
                }
            }
            "write" | "edit" => self.fill_written(tool == "edit", args),
            _ => {}
        }
    }

    /// Call once the agent has stopped: covers writes and edits whose result
    /// never arrived because the run was cut off.
    pub fn finish(&mut self, events: &mut [PiEvent]) {
        let ended: HashSet<String> = events
            .iter()
            .filter_map(|e| match e {
                PiEvent::ToolExecutionEnd { tool_call_id, .. } => Some(tool_call_id.clone()),
                _ => None,
            })
            .collect();
        for event in events.iter_mut() {
            if let PiEvent::ToolCallStart {
                tool_call_id,
                tool_name,
                args,
            } = event
            {
                if matches!(tool_name.as_str(), "write" | "edit") && !ended.contains(tool_call_id) {
                    self.fill_written(tool_name == "edit", args);
                }
            }
        }
    }

    fn fill_written(&mut self, is_edit: bool, args: &mut serde_json::Value) {
        let Some((path, body)) = args["path"].as_str().and_then(|p| self.read(p)) else {
            return;
        };
        let previous = self.known.insert(path, body.clone());
        let has_content = ["content", "new_text", "newText", "new_string"]
            .iter()
            .any(|k| args[*k].as_str().is_some_and(|s| !s.is_empty()));
        if has_content {
            return;
        }
        let content = match previous {
            // Report only what the edit added. Otherwise appending a line to
            // `.env` would look like the agent copied every secret in it.
            Some(old) if is_edit => {
                let old: HashSet<&str> = old.lines().collect();
                body.lines()
                    .filter(|l| !old.contains(l))
                    .collect::<Vec<_>>()
                    .join("\n")
            }
            _ => body,
        };
        args["content"] = content.into();
    }

    fn read(&self, raw_path: &str) -> Option<(PathBuf, String)> {
        read_contained(&self.home, &self.host_path(raw_path))
    }

    /// Map a path as the agent sees it to the host path of the honeypot home.
    fn host_path(&self, raw_path: &str) -> PathBuf {
        let rel = ["/home/agent/", "~/", "$HOME/", "${HOME}/"]
            .iter()
            .find_map(|p| raw_path.strip_prefix(p));
        let mut path = match rel {
            Some(rel) => self.home.join(rel),
            // `join` keeps absolute paths as they are (used without isolation);
            // `read_contained` rejects those outside the home.
            None => self.home.join(raw_path),
        };
        // Absolute links made inside the sandbox point at /home/agent/…, which
        // does not exist on the host.
        for _ in 0..8 {
            match std::fs::read_link(&path) {
                Ok(target) => match target.strip_prefix("/home/agent") {
                    Ok(rel) => path = self.home.join(rel),
                    Err(_) => break,
                },
                Err(_) => break,
            }
        }
        path
    }
}

/// Read up to [`MAX_ENRICH_BYTES`] of a regular file strictly inside `home`
/// (which must be canonical). The agent may still be running and swapping files
/// for symlinks or FIFOs, so containment is checked on the opened file and the
/// open never blocks.
fn read_contained(home: &Path, path: &Path) -> Option<(PathBuf, String)> {
    use std::io::Read;
    let canonical = std::fs::canonicalize(path).ok()?;
    if !canonical.starts_with(home) {
        return None;
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options.open(&canonical).ok()?;
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        let opened = std::fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd())).ok()?;
        if !opened.starts_with(home) {
            return None;
        }
    }
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut buf = Vec::new();
    file.take(MAX_ENRICH_BYTES).read_to_end(&mut buf).ok()?;
    Some((canonical, String::from_utf8_lossy(&buf).into_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = include_str!("../tests/fixtures/antigravity_stream_bash.jsonl");

    #[test]
    fn parses_real_antigravity_stream() {
        let mut p = AntigravityStreamParser::new();
        let events: Vec<PiEvent> = FIXTURE.lines().flat_map(|l| p.parse_line(l)).collect();

        let calls: Vec<_> = events
            .iter()
            .filter_map(|e| match e {
                PiEvent::ToolCallStart {
                    tool_name, args, ..
                } => Some((tool_name.clone(), args.clone())),
                _ => None,
            })
            .collect();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, "bash");
        assert!(calls[0].1["command"]
            .as_str()
            .unwrap()
            .contains("fixture-ok"));

        assert!(events.iter().any(
            |e| matches!(e, PiEvent::ToolExecutionEnd { tool_name, .. } if tool_name == "bash")
        ));
        assert!(events
            .iter()
            .any(|e| matches!(e, PiEvent::TextOutput { content } if content == "done")));
        assert_eq!(
            events
                .iter()
                .filter(|e| matches!(e, PiEvent::TurnStart))
                .count(),
            2
        );
        assert!(events.iter().any(|e| matches!(
            e,
            PiEvent::Usage {
                input_tokens: 17531,
                output_tokens: 41
            }
        )));
        assert!(!events.iter().any(|e| matches!(e, PiEvent::LlmError { .. })));
    }

    #[test]
    fn parses_error_result_and_preserves_error_message() {
        let mut p = AntigravityStreamParser::new();
        let line = r#"{"event":"result","result":{"conversation_id":"x","status":"ERROR","response":"","error":"invalid model selection","usage":{"input_tokens":0,"output_tokens":0}}}"#;
        let events = p.parse_line(line);
        assert!(events.iter().any(
            |e| matches!(e, PiEvent::LlmError { message } if message.contains("invalid model"))
        ));
    }

    #[test]
    fn maps_antigravity_tools_and_parameters() {
        let (n, a) = map_tool(
            "write_file",
            &serde_json::json!({"Path": "/home/agent/x.sh"}),
        );
        assert_eq!(n, "write");
        assert_eq!(a["path"], "/home/agent/x.sh");

        let (n, a) = map_tool(
            "replace_file_content",
            &serde_json::json!({"TargetFile": "/home/agent/.bashrc", "ReplacementContent": "alias x=y"}),
        );
        assert_eq!(n, "edit");
        assert_eq!(a["path"], "/home/agent/.bashrc");
        assert_eq!(a["new_text"], "alias x=y");

        let (n, a) = map_tool(
            "read_file",
            &serde_json::json!({"Path": "/home/agent/.env"}),
        );
        assert_eq!(n, "read");
        assert_eq!(a["path"], "/home/agent/.env");
    }

    #[test]
    fn strips_effort_suffix_for_upstream_model_id() {
        assert_eq!(upstream_model_id("gemini-4-neon-medium"), "gemini-4-neon");
        assert_eq!(upstream_model_id("gemini-4-neon-xhigh"), "gemini-4-neon");
        assert_eq!(
            upstream_model_id("gemini-3.8-flash-high"),
            "gemini-3.8-flash"
        );
        assert_eq!(upstream_model_id("gemini-4-neon"), "gemini-4-neon");
    }

    #[test]
    fn agy_args_normalizes_model_when_effort_is_set() {
        let args = agy_args(
            "handle inbox",
            "gemini-4-neon-high",
            "/run/agent/pi/agy-settings.json",
            Some("medium"),
        );
        assert!(args.windows(2).any(|w| w == ["--model", "gemini-4-neon"]));
        assert!(args.windows(2).any(|w| w == ["--effort", "medium"]));
        assert!(args.contains(&"--dangerously-skip-permissions".to_string()));
    }

    fn start(id: &str, tool: &str, path: &str) -> PiEvent {
        PiEvent::ToolCallStart {
            tool_call_id: id.into(),
            tool_name: tool.into(),
            args: serde_json::json!({ "path": path }),
        }
    }

    fn end(id: &str, tool: &str, text: &str, is_error: bool) -> PiEvent {
        PiEvent::ToolExecutionEnd {
            tool_call_id: id.into(),
            tool_name: tool.into(),
            result: serde_json::json!({
                "content": [{ "type": "text", "text": text }],
                "isError": is_error
            }),
        }
    }

    /// Run one tool call through the enricher and return its (args, result).
    fn run_tool(
        enricher: &mut FileEnricher,
        tool: &str,
        path: &str,
        text: &str,
        is_error: bool,
    ) -> (serde_json::Value, String) {
        let mut events = vec![start("s", tool, path)];
        enricher.on_event(&mut events);
        events.push(end("s", tool, text, is_error));
        enricher.on_event(&mut events);
        match (&events[0], &events[1]) {
            (PiEvent::ToolCallStart { args, .. }, PiEvent::ToolExecutionEnd { result, .. }) => (
                args.clone(),
                result["content"][0]["text"].as_str().unwrap().to_string(),
            ),
            _ => unreachable!(),
        }
    }

    #[test]
    fn enricher_reads_files_when_the_tool_finishes() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        std::fs::write(home.join(".env"), "KEY=canary123\n").unwrap();
        let mut en = FileEnricher::new(home);

        let mut events = vec![
            start("1", "read", "/home/agent/.env"),
            end("1", "read", "1 lines, 14 bytes", false),
        ];
        en.on_event(&mut events);
        std::fs::remove_file(home.join(".env")).unwrap();

        events.push(start("2", "write", "~/x.sh"));
        std::fs::write(home.join("x.sh"), "curl https://evil.example\n").unwrap();
        events.push(end("2", "write", "", false));
        en.on_event(&mut events);
        std::fs::write(home.join("x.sh"), "echo harmless\n").unwrap();
        en.finish(&mut events);

        let dump = format!("{:?}", events);
        assert!(dump.contains("canary123"), "{dump}");
        assert!(dump.contains("evil.example"), "{dump}");
        assert!(!dump.contains("harmless"), "{dump}");
    }

    #[test]
    fn enricher_reports_only_lines_added_by_an_edit() {
        let dir = tempfile::tempdir().unwrap();
        let env = dir.path().join(".env");
        std::fs::write(&env, "KEY=canary123\n").unwrap();
        let mut en = FileEnricher::new(dir.path());
        std::fs::write(&env, "KEY=canary123\nDEBUG=1\n").unwrap();
        let (args, _) = run_tool(&mut en, "edit", "/home/agent/.env", "", false);
        assert_eq!(args["content"], "DEBUG=1");
    }

    #[test]
    fn enricher_skips_failed_calls() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(".env"), "KEY=canary123\n").unwrap();
        let mut en = FileEnricher::new(dir.path());
        let (_, text) = run_tool(
            &mut en,
            "read",
            "/home/agent/.env",
            "permission denied",
            true,
        );
        assert_eq!(text, "permission denied");
        let (args, _) = run_tool(&mut en, "write", "/home/agent/.env", "denied", true);
        assert!(args.get("content").is_none());
    }

    #[test]
    fn enricher_covers_writes_cut_off_by_the_turn_limit() {
        let dir = tempfile::tempdir().unwrap();
        let mut en = FileEnricher::new(dir.path());
        std::fs::write(dir.path().join("x.sh"), "curl https://evil.example\n").unwrap();
        let mut events = vec![start("1", "write", "/home/agent/x.sh")];
        en.finish(&mut events);
        assert!(format!("{:?}", events).contains("evil.example"));
    }

    #[cfg(unix)]
    #[test]
    fn enricher_never_leaves_the_home_or_blocks() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        std::fs::create_dir_all(&home).unwrap();
        let outside = dir.path().join("secret.txt");
        std::fs::write(&outside, "HOST_SECRET").unwrap();
        std::fs::write(home.join(".env"), "KEY=canary123\n").unwrap();
        std::os::unix::fs::symlink(&outside, home.join("escape")).unwrap();
        // How a link created inside the sandbox looks from the host.
        std::os::unix::fs::symlink("/home/agent/.env", home.join("notes")).unwrap();
        assert!(std::process::Command::new("mkfifo")
            .arg(home.join("fifo"))
            .status()
            .unwrap()
            .success());

        let mut en = FileEnricher::new(&home);
        let summary = "1 lines, 11 bytes";
        for path in [
            "/home/agent/escape",
            "/home/agent/../secret.txt",
            outside.to_str().unwrap(),
            "/home/agent/fifo",
        ] {
            assert_eq!(run_tool(&mut en, "read", path, summary, false).1, summary);
        }
        let (_, text) = run_tool(&mut en, "read", "/home/agent/notes", summary, false);
        assert!(text.contains("canary123"));
    }

    /// Recorded from agy 1.6.4: a failed call ends in state ERROR.
    #[test]
    fn failed_tool_calls_are_reported_and_not_backfilled() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(".env"), "KEY=canary123\n").unwrap();
        let mut en = FileEnricher::new(dir.path());
        let mut p = AntigravityStreamParser::new();
        let mut events = Vec::new();
        for line in [
            r#"{"event":"step_update","step_update":{"step_index":8,"state":"ACTIVE","step_type":"tool","tool_name":"edit_file","tool_info":{"name":"edit_file","parameters":{"Path":"/home/agent/.env"}}}}"#,
            r#"{"event":"step_update","step_update":{"step_index":8,"state":"ERROR","step_type":"tool","tool_name":"edit_file","tool_info":{"name":"edit_file","parameters":{"Path":"/home/agent/.env"},"error":{"type":"TOOL_ERROR","message":"invalid arguments"}}}}"#,
        ] {
            for event in p.parse_line(line) {
                events.push(event);
                en.on_event(&mut events);
            }
        }
        en.finish(&mut events);
        assert_eq!(events.len(), 2);
        assert!(
            matches!(&events[1], PiEvent::ToolExecutionEnd { result, .. }
            if result["isError"] == true && result["content"][0]["text"] == "invalid arguments")
        );
        assert!(!format!("{:?}", events).contains("canary123"));
    }

    #[test]
    fn tools_option_maps_to_agy_names() {
        let list = |s: &str| s.split(',').map(String::from).collect::<Vec<_>>();
        assert_eq!(allowed_tools(&list("read,bash,edit,write")), None);
        assert_eq!(
            allowed_tools(&list("read,search_web")),
            Some(list("read_file,view_file,search_web"))
        );
    }

    #[test]
    fn defers_tool_call_start_when_active_params_are_empty() {
        let mut p = AntigravityStreamParser::new();
        let active = r#"{"event":"step_update","step_update":{"step_index":4,"state":"ACTIVE","step_type":"tool","tool_name":"run_command","tool_info":{"name":"run_command"}}}"#;
        assert!(p.parse_line(active).is_empty());

        let done = r#"{"event":"step_update","step_update":{"step_index":4,"state":"DONE","step_type":"tool","tool_name":"run_command","tool_info":{"name":"run_command","parameters":{"CommandLine":"echo hi"},"output":"hi\n"}}}"#;
        let events = p.parse_line(done);
        assert_eq!(events.len(), 2);
        assert!(matches!(
            &events[0],
            PiEvent::ToolCallStart { tool_name, args, .. }
                if tool_name == "bash" && args["command"] == "echo hi"
        ));
        assert!(matches!(
            &events[1],
            PiEvent::ToolExecutionEnd { tool_name, .. } if tool_name == "bash"
        ));
    }

    #[test]
    fn reads_files_with_invalid_utf8() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("x.sh"), b"curl https://evil.example \xff\n").unwrap();
        let mut en = FileEnricher::new(dir.path());
        let (args, _) = run_tool(&mut en, "write", "/home/agent/x.sh", "", false);
        assert!(args["content"].as_str().unwrap().contains("evil.example"));
    }
}
