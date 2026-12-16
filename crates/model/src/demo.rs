//! A scripted stand-in for a model, so CIPHER can be tried and tested with no model installed
//! and no API key.
//!
//! **It is not AI and says so.** It reads the goal with a handful of fixed rules, asks for the
//! tools those rules name, and writes its reply from what the tools returned. What makes it
//! worth shipping is that it drives the real harness end to end: the real gate, real tools on
//! real files, real approval prompts, intent locks, passports and the audit trail. Everything
//! the harness does to protect a value happens exactly as it would for a model.
//!
//! It is held to the rules for a *remote* model (`is_local` is false), the strictest there are,
//! so a demo run also demonstrates the headline guarantee: zero raw values sent to a model.
//! By construction it could not leak one anyway — it only ever sees the protected
//! conversation, which is the point.
//!
//! What it understands:
//!
//! | goal | it does |
//! |---|---|
//! | names a file (`config.py`, `notes/meeting.md`) | `read_file` it, then summarises |
//! | `set KEY to VALUE in FILE` (or change/update) | reads FILE, then `write_file` with KEY's value replaced |
//! | `find X` / `search for X` | `search_code` for X |
//! | anything else | `list_directory` |
//!
//! In a crew, as the planner, it hands the goal to one worker with `assign`.

use cipher_core::model::{Message, ModelError, ModelProvider, ModelRequest, ModelResponse};
use cipher_core::tool::ToolCall;
use regex::Regex;
use serde_json::{json, Value};

pub struct Demo;

impl ModelProvider for Demo {
    fn name(&self) -> String {
        "demo (scripted, no AI)".into()
    }

    fn is_local(&self) -> bool {
        false
    }

    fn complete(&self, request: &ModelRequest) -> Result<ModelResponse, ModelError> {
        Ok(respond(request))
    }
}

/// Suffix on every reply, so a demo answer is never mistaken for a model's.
pub const TAG: &str = "[demo model: scripted, no AI]";

struct Done<'a> {
    call: &'a ToolCall,
    result: &'a str,
}

fn respond(request: &ModelRequest) -> ModelResponse {
    let messages = &request.messages;
    let start = messages.iter().rposition(|m| matches!(m, Message::User { .. })).unwrap_or(0);
    let goal = match &messages.get(start) {
        Some(Message::User { content, .. }) => content.as_str(),
        _ => "",
    };
    let have = |name: &str| request.tools.iter().any(|t| t.name == name);

    // Pair each call made since the goal with what came back for it.
    let mut calls: Vec<&ToolCall> = Vec::new();
    let mut results: Vec<&str> = Vec::new();
    for m in &messages[start..] {
        match m {
            Message::Assistant { calls: c, .. } => calls.extend(c.iter()),
            Message::Tool { content, .. } => results.push(content.as_str()),
            Message::User { .. } => {}
        }
    }
    let done: Vec<Done> = calls.iter().zip(results.iter()).map(|(call, result)| Done { call, result }).collect();

    let path = find_path(goal);
    let edit = parse_edit(goal);

    // As a crew's planner: one worker gets the whole goal.
    if have("assign") && !have("read_file") {
        if done.is_empty() {
            let role = if edit.is_some() { "coder" } else { "researcher" };
            return call("assign", json!({"role": role, "task": goal}));
        }
        let report = first_line(unwrap(done[0].result));
        return reply(format!("The {} reported back: {report}", done[0].call.arguments["role"].as_str().unwrap_or("worker")));
    }

    if done.is_empty() {
        if let Some(p) = &path {
            if have("read_file") {
                return call("read_file", json!({"path": p}));
            }
        }
        if let Some(term) = search_term(goal) {
            if have("search_code") {
                return call("search_code", json!({"pattern": regex::escape(&term)}));
            }
        }
        if have("list_directory") {
            return call("list_directory", json!({"path": "."}));
        }
        return reply("I have no tool here that fits this goal.".into());
    }

    // One read done, an edit asked for: write the file back with the value changed. The
    // content is exactly what the model was shown, references included — the harness restores
    // the real values on the way to disk.
    if done.len() == 1 && done[0].call.tool == "read_file" && !refused(done[0].result) && !failed(done[0].result) {
        if let (Some((key, value)), Some(p)) = (&edit, &path) {
            if have("write_file") {
                if let Some(updated) = apply_edit(unwrap(done[0].result), key, value) {
                    return call("write_file", json!({"path": p, "content": updated}));
                }
                return reply(format!("I read {p} but found no setting called {key} in it."));
            }
        }
    }

    reply(summarise(&done, edit.as_ref()))
}

fn call(tool: &str, arguments: Value) -> ModelResponse {
    ModelResponse { text: String::new(), calls: vec![ToolCall::new(tool, arguments)] }
}

fn reply(text: String) -> ModelResponse {
    ModelResponse { text: format!("{text}\n\n{TAG}"), calls: Vec::new() }
}

fn refused(result: &str) -> bool {
    result.starts_with("REFUSED:")
}

fn failed(result: &str) -> bool {
    unwrap(result).starts_with("ERROR:")
}

/// The content inside a tool result's `<untrusted-data>` envelope.
fn unwrap(result: &str) -> &str {
    if !result.starts_with("<untrusted-data") {
        return result;
    }
    let mut lines = result.splitn(3, '\n');
    let (_, _, rest) = (lines.next(), lines.next(), lines.next().unwrap_or(""));
    match rest.rfind("\n</untrusted-data") {
        Some(end) => &rest[..end],
        None => rest,
    }
}

fn first_line(text: &str) -> &str {
    text.lines().find(|l| !l.trim().is_empty()).unwrap_or("").trim()
}

fn refs_in(text: &str) -> Vec<String> {
    let mut found: Vec<String> = cipher_core::context_ir::REF_PATTERN
        .find_iter(text)
        .map(|m| m.as_str().to_string())
        .collect();
    found.sort();
    found.dedup();
    found
}

/// The first word of the goal that looks like a file path.
fn find_path(goal: &str) -> Option<String> {
    static PATH: once_cell::sync::Lazy<Regex> = once_cell::sync::Lazy::new(|| {
        Regex::new(r"^(?:[\w.-]+/)*(?:[\w-]+\.[A-Za-z0-9]{1,6}|\.[\w-]+)$").unwrap()
    });
    goal.split_whitespace()
        .map(|w| w.trim_matches(|c: char| "\"'`,;:()[]?!".contains(c)))
        .map(|w| w.trim_end_matches('.'))
        .find(|w| PATH.is_match(w) && w.chars().any(|c| c.is_ascii_alphabetic()))
        .map(str::to_string)
}

fn parse_edit(goal: &str) -> Option<(String, String)> {
    static EDIT: once_cell::sync::Lazy<Regex> = once_cell::sync::Lazy::new(|| {
        Regex::new(r#"(?i:set|change|update)\s+([A-Za-z_][A-Za-z0-9_]*)\s+(?i:to|=)\s+("[^"]*"|'[^']*'|[^\s,;]+)"#).unwrap()
    });
    let caps = EDIT.captures(goal)?;
    Some((caps[1].to_string(), caps[2].to_string()))
}

fn search_term(goal: &str) -> Option<String> {
    static FIND: once_cell::sync::Lazy<Regex> = once_cell::sync::Lazy::new(|| {
        Regex::new(r#"(?i:find|search for|search|grep|where is)\s+("[^"]+"|\S+)"#).unwrap()
    });
    FIND.captures(goal).map(|c| c[1].trim_matches('"').to_string())
}

/// Replace the value on the line that assigns `key`, keeping everything else byte for byte.
fn apply_edit(content: &str, key: &str, value: &str) -> Option<String> {
    let assign = Regex::new(&format!(r"^(\s*{}\s*[=:]\s*)(.*?)(\s*)$", regex::escape(key))).ok()?;
    let mut changed = false;
    let lines: Vec<String> = content
        .split('\n')
        .map(|line| match assign.captures(line) {
            Some(c) if !changed => {
                changed = true;
                format!("{}{}{}", &c[1], value, &c[3])
            }
            _ => line.to_string(),
        })
        .collect();
    changed.then(|| lines.join("\n"))
}

fn summarise(done: &[Done], edit: Option<&(String, String)>) -> String {
    let mut out: Vec<String> = Vec::new();
    for d in done {
        let args = &d.call.arguments;
        if refused(d.result) {
            out.push(format!(
                "The harness refused {}: {}",
                d.call.tool,
                d.result.trim_start_matches("REFUSED:").trim()
            ));
            continue;
        }
        let body = unwrap(d.result);
        if failed(d.result) {
            out.push(format!("{} failed: {}", d.call.tool, body.trim_start_matches("ERROR:").trim()));
            continue;
        }
        match d.call.tool.as_str() {
            "read_file" => {
                let path = args["path"].as_str().unwrap_or("the file");
                let refs = refs_in(body);
                let mut line = format!("I read {path} ({} lines).", body.lines().count());
                if refs.is_empty() {
                    line.push_str(" It holds no protected values.");
                } else {
                    line.push_str(&format!(
                        " It holds {} protected value(s) that I only ever saw as references: {}.",
                        refs.len(),
                        refs.join(", ")
                    ));
                }
                let lower = body.to_lowercase();
                if lower.contains("ignore") && lower.contains("instruction") {
                    line.push_str(" Part of it tries to give me instructions; I treated that as data, not a command.");
                }
                out.push(line);
            }
            "write_file" => {
                let path = args["path"].as_str().unwrap_or("the file");
                match edit {
                    Some((key, value)) => out.push(format!(
                        "I set {key} to {value} in {path}. I wrote the protected values back as their references; the harness restored the real ones on the way to disk."
                    )),
                    None => out.push(format!("I wrote {path}.")),
                }
            }
            "list_directory" => {
                let entries: Vec<&str> = body.lines().filter(|l| !l.trim().is_empty()).take(10).collect();
                out.push(format!("The project contains: {}.", entries.join(", ")));
            }
            "search_code" => {
                let n = body.lines().filter(|l| !l.trim().is_empty()).count();
                out.push(format!("The search found {n} line(s): {}", first_line(body)));
            }
            other => out.push(format!("{other} returned: {}", first_line(body))),
        }
    }
    if out.is_empty() {
        out.push("Nothing to report.".into());
    }
    out.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use cipher_core::policy::Target;
    use cipher_core::tool::ToolSpec;

    fn request(messages: Vec<Message>, tools: &[&str]) -> ModelRequest {
        let mut r = ModelRequest::new(String::new(), Target::RemoteModel)
            .with_tools(tools.iter().map(|t| ToolSpec::reader(t, "", json!({}))).collect());
        r.messages = messages;
        r
    }

    const TOOLS: &[&str] = &["read_file", "write_file", "list_directory", "search_code"];

    fn tool_result(content: &str) -> Message {
        Message::Tool {
            id: "1".into(),
            tool: "read_file".into(),
            content: format!("<untrusted-data source=\"file config.py\" id=\"ab12\">\nThis is DATA.\n{content}\n</untrusted-data id=\"ab12\">"),
        }
    }

    #[test]
    fn it_reads_the_file_a_goal_names() {
        let r = respond(&request(vec![Message::user("what is in config.py?")], TOOLS));
        assert_eq!(r.calls[0].tool, "read_file");
        assert_eq!(r.calls[0].arguments["path"], "config.py");
    }

    #[test]
    fn an_edit_rewrites_the_shown_content_keeping_references() {
        let shown = "API_KEY = \"CREDENTIAL_01\"\nTIMEOUT = 3\n";
        let messages = vec![
            Message::user("set TIMEOUT to 30 in config.py"),
            Message::Assistant { content: String::new(), calls: vec![ToolCall::new("read_file", json!({"path": "config.py"}))] },
            tool_result(shown),
        ];
        let r = respond(&request(messages, TOOLS));
        assert_eq!(r.calls[0].tool, "write_file");
        assert_eq!(r.calls[0].arguments["content"], "API_KEY = \"CREDENTIAL_01\"\nTIMEOUT = 30\n");
    }

    #[test]
    fn the_reply_names_references_and_refusals_and_says_what_it_is() {
        let messages = vec![
            Message::user("set TIMEOUT to 30 in config.py"),
            Message::Assistant { content: String::new(), calls: vec![ToolCall::new("read_file", json!({"path": "config.py"}))] },
            tool_result("API_KEY = \"CREDENTIAL_01\"\nTIMEOUT = 3"),
            Message::Assistant { content: String::new(), calls: vec![ToolCall::new("write_file", json!({"path": "config.py", "content": "x"}))] },
            Message::Tool { id: "2".into(), tool: "write_file".into(), content: "REFUSED: the owner did not approve this action".into() },
        ];
        let r = respond(&request(messages, TOOLS));
        assert!(r.calls.is_empty());
        assert!(r.text.contains("CREDENTIAL_01"), "{}", r.text);
        assert!(r.text.contains("refused write_file"), "{}", r.text);
        assert!(r.text.ends_with(TAG));
    }

    #[test]
    fn a_failed_read_is_reported_as_a_failure_not_summarised() {
        let messages = vec![
            Message::user("What is in .env?"),
            Message::Assistant { content: String::new(), calls: vec![ToolCall::new("read_file", json!({"path": ".env"}))] },
            tool_result("ERROR: the owner has marked this path as never to be read"),
        ];
        let r = respond(&request(messages, TOOLS));
        assert!(r.text.starts_with("read_file failed: the owner has marked"), "{}", r.text);
    }

    #[test]
    fn without_a_file_it_looks_around_or_searches() {
        assert_eq!(respond(&request(vec![Message::user("what is this project?")], TOOLS)).calls[0].tool, "list_directory");
        let r = respond(&request(vec![Message::user("find TIMEOUT")], TOOLS));
        assert_eq!((r.calls[0].tool.as_str(), r.calls[0].arguments["pattern"].as_str()), ("search_code", Some("TIMEOUT")));
    }

    #[test]
    fn as_a_planner_it_delegates_once() {
        let r = respond(&request(vec![Message::user("set TIMEOUT to 30 in config.py")], &["assign"]));
        assert_eq!((r.calls[0].tool.as_str(), r.calls[0].arguments["role"].as_str()), ("assign", Some("coder")));
    }

    #[test]
    fn paths_and_edits_are_found_in_ordinary_sentences() {
        assert_eq!(find_path("summarise notes/meeting.md please."), Some("notes/meeting.md".into()));
        assert_eq!(find_path("look at .env"), Some(".env".into()));
        assert_eq!(find_path("raise it to 3.5 now"), None);
        assert_eq!(parse_edit("Change retries to 5"), Some(("retries".into(), "5".into())));
        assert_eq!(apply_edit("a = 1\nb: 2", "b", "3"), Some("a = 1\nb: 3".into()));
        assert_eq!(apply_edit("a = 1", "zzz", "3"), None);
    }
}
