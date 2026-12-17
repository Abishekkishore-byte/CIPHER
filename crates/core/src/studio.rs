//! Agent Studio: agents the owner defines, and how a session becomes one.
//!
//! An agent is configuration, not code: who it is, what it is for, how it should work, which
//! model it prefers, and — the part that matters for safety — which *capabilities* it has and
//! how it asks before acting. Capabilities are groups of tools (read, write, run, git, apps)
//! mapped from each tool's declared operation, so a tool added later lands in the right group
//! without anyone editing an allowlist.
//!
//! Applying a profile only ever narrows a session: its tools become the intersection of what
//! the session already allowed and what the agent may use. Using an agent in Chat, in Lab or in
//! a team cannot widen it, and the gate, the vault and rights passports apply as they always do.

use serde::{Deserialize, Serialize};

use crate::tool::ToolSpec;

/// The capability groups, in the order the builder shows them.
pub const CAPABILITIES: [(&str, &str); 5] = [
    ("read", "Read and search files in the project"),
    ("write", "Create and edit files"),
    ("run", "Run commands in a terminal"),
    ("git", "Git: status, diff, log, stage and commit"),
    ("apps", "Use connected apps (MCP)"),
];

/// How an agent asks before acting.
pub const APPROVALS: [(&str, &str); 3] = [
    ("ask", "Ask before every change, command and app action"),
    ("edits", "Edit files without asking; ask before commands and apps"),
    ("readonly", "Read only: it can look but never change anything"),
];

pub const ICONS: [&str; 12] = ["cpu", "bug", "shield", "book", "pencil", "eye", "flask", "users", "key", "folder", "chat", "sliders"];

/// One agent. Every field has a default, so a file written by an older version still loads.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct AgentProfile {
    pub id: String,
    pub name: String,
    pub description: String,
    pub category: String,
    pub icon: String,
    pub color: String,
    pub tags: Vec<String>,
    /// What it is for, in one or two sentences.
    pub objective: String,
    /// How it should work: the heart of the profile.
    pub instructions: String,
    /// How it should talk.
    pub style: String,
    /// What a finished answer looks like.
    pub output_format: String,
    /// The model it prefers (`provider:model`); none means whatever the session uses.
    pub model: Option<String>,
    /// Tried when the preferred model cannot be reached.
    pub fallback_model: Option<String>,
    /// Which capability groups it has (see [`CAPABILITIES`]).
    pub capabilities: Vec<String>,
    /// How it asks before acting (see [`APPROVALS`]). A ceiling: the owner's composer can ask
    /// more, never less.
    pub approval: String,
    /// Model round-trips per message; 0 means the engine default.
    pub max_steps: usize,
    /// Where it can be used: `chat`, `lab`.
    pub spaces: Vec<String>,
    pub enabled: bool,
    pub favorite: bool,
    /// The template it started from, if any.
    pub template: Option<String>,
    /// Bumped on every save; earlier versions are kept so a change can be undone.
    pub version: u32,
    pub updated: u64,
}

impl Default for AgentProfile {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            description: String::new(),
            category: "General".into(),
            icon: "cpu".into(),
            color: "#111111".into(),
            tags: Vec::new(),
            objective: String::new(),
            instructions: String::new(),
            style: String::new(),
            output_format: String::new(),
            model: None,
            fallback_model: None,
            capabilities: vec!["read".into()],
            approval: "ask".into(),
            max_steps: 0,
            spaces: vec!["chat".into(), "lab".into()],
            enabled: true,
            favorite: false,
            template: None,
            version: 0,
            updated: 0,
        }
    }
}

/// The capability group a tool belongs to, from what it declares about itself.
pub fn capability_of(spec: &ToolSpec) -> &'static str {
    match spec.operation.as_str() {
        _ if spec.name.starts_with("git_") => "git",
        "write" => "write",
        "execute" => "run",
        "commit" | "stage" => "git",
        "mcp_call" | "mcp_read" => "apps",
        "delegate" => "delegate",
        _ => "read",
    }
}

/// Whether a tool only looks (never changes anything, runs anything, or acts in an app).
pub fn is_read_only(spec: &ToolSpec) -> bool {
    spec.operation == "read" || spec.operation == "mcp_read"
}

fn slug(name: &str) -> String {
    let mut s = String::new();
    for c in name.chars() {
        if c.is_ascii_alphanumeric() {
            s.push(c.to_ascii_lowercase());
        } else if !s.ends_with('-') && !s.is_empty() {
            s.push('-');
        }
    }
    s.trim_end_matches('-').chars().take(48).collect()
}

fn clean(text: &str, max: usize, field: &str) -> Result<String, String> {
    let t: String = text.chars().filter(|c| !c.is_control() || *c == '\n' || *c == '\t').collect();
    if t.chars().count() > max {
        return Err(format!("{field} is at most {max} characters"));
    }
    Ok(t.trim().to_string())
}

impl AgentProfile {
    /// Check and tidy a profile before it is saved or used. Unknown capabilities, approvals or
    /// spaces are refused, not ignored: a typo must not quietly change what an agent may do.
    pub fn normalize(&mut self) -> Result<(), String> {
        self.name = clean(&self.name, 60, "the name")?;
        if self.name.is_empty() {
            return Err("an agent needs a name".into());
        }
        if self.id.is_empty() {
            self.id = slug(&self.name);
        }
        if self.id.is_empty() || self.id.len() > 48 || !self.id.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-') {
            return Err("the id is lowercase letters, digits and dashes, at most 48".into());
        }
        self.description = clean(&self.description, 300, "the description")?;
        self.category = clean(&self.category, 40, "the category")?;
        self.objective = clean(&self.objective, 600, "the objective")?;
        self.instructions = clean(&self.instructions, 12_000, "the instructions")?;
        self.style = clean(&self.style, 600, "the style")?;
        self.output_format = clean(&self.output_format, 600, "the output format")?;
        self.tags = self.tags.iter().filter_map(|t| clean(t, 24, "a tag").ok()).filter(|t| !t.is_empty()).take(8).collect();
        for m in [&mut self.model, &mut self.fallback_model] {
            if let Some(spec) = m.as_ref().map(|s| s.trim().to_string()) {
                if spec.is_empty() {
                    *m = None;
                } else if spec.len() > 120 || spec.chars().any(char::is_whitespace) {
                    return Err(format!("'{spec}' is not a model name (provider:model)"));
                } else {
                    *m = Some(spec);
                }
            }
        }
        let known: Vec<&str> = CAPABILITIES.iter().map(|(c, _)| *c).collect();
        if let Some(bad) = self.capabilities.iter().find(|c| !known.contains(&c.as_str())) {
            return Err(format!("'{bad}' is not a capability ({})", known.join(", ")));
        }
        self.capabilities.sort_by_key(|c| known.iter().position(|k| k == c));
        self.capabilities.dedup();
        if !APPROVALS.iter().any(|(a, _)| *a == self.approval) {
            return Err(format!("'{}' is not an approval policy (ask, edits, readonly)", self.approval));
        }
        if self.approval == "readonly" {
            // Read-only means it: whatever was ticked, nothing that changes or runs.
            self.capabilities.retain(|c| c == "read" || c == "git" || c == "apps");
        }
        if let Some(bad) = self.spaces.iter().find(|s| !matches!(s.as_str(), "chat" | "lab")) {
            return Err(format!("'{bad}' is not a space (chat, lab)"));
        }
        if self.spaces.is_empty() {
            return Err("an agent is used in Chat, in Lab, or both".into());
        }
        if !ICONS.contains(&self.icon.as_str()) {
            self.icon = "cpu".into();
        }
        if !(self.color.len() == 7 && self.color.starts_with('#') && self.color[1..].chars().all(|c| c.is_ascii_hexdigit())) {
            self.color = "#111111".into();
        }
        self.max_steps = self.max_steps.min(60);
        Ok(())
    }

    /// Whether this agent may use a tool at all.
    pub fn allows(&self, spec: &ToolSpec) -> bool {
        let group = capability_of(spec);
        if !self.capabilities.iter().any(|c| c == group) {
            return false;
        }
        // Read-only agents keep git and apps only for what only looks.
        self.approval != "readonly" || is_read_only(spec)
    }

    /// The tool names this agent may use, out of what the registry has.
    pub fn tool_names(&self, specs: &[ToolSpec]) -> Vec<String> {
        specs.iter().filter(|s| self.allows(s)).map(|s| s.name.clone()).collect()
    }

    /// Capabilities it was given that no tool here provides (an app not connected, say), so the
    /// builder can say so instead of pretending.
    pub fn missing(&self, specs: &[ToolSpec]) -> Vec<String> {
        self.capabilities.iter().filter(|c| !specs.iter().any(|s| capability_of(s) == c.as_str())).cloned().collect()
    }

    /// Tools that go ahead without asking under this agent's policy (file edits, for `edits`).
    pub fn auto_approved(&self, specs: &[ToolSpec]) -> Vec<String> {
        if self.approval != "edits" {
            return Vec::new();
        }
        specs.iter().filter(|s| self.allows(s) && s.operation == "write").map(|s| s.name.clone()).collect()
    }

    /// The part of the system prompt that makes a session this agent. Bound for a model, so the
    /// engine protects it like any other text before it is sent.
    pub fn prompt(&self) -> String {
        let mut p = format!("You are working as the agent \"{}\"", self.name);
        if !self.description.is_empty() {
            p.push_str(&format!(": {}", self.description));
        }
        p.push('.');
        for (label, text) in [("Objective", &self.objective), ("How to work", &self.instructions), ("Style", &self.style), ("Output", &self.output_format)] {
            if !text.is_empty() {
                p.push_str(&format!("\n\n{label}:\n{text}"));
            }
        }
        p
    }
}

/// Ready-to-edit starting points. Each is a real configuration — instructions, capabilities and
/// an approval policy that fit the job — not a personality with nothing behind it.
pub fn templates() -> Vec<AgentProfile> {
    let t = |id: &str, name: &str, category: &str, icon: &str, description: &str, objective: &str, instructions: &str, output: &str, caps: &[&str], approval: &str, spaces: &[&str]| AgentProfile {
        id: id.into(),
        name: name.into(),
        description: description.into(),
        category: category.into(),
        icon: icon.into(),
        objective: objective.into(),
        instructions: instructions.into(),
        output_format: output.into(),
        capabilities: caps.iter().map(|c| c.to_string()).collect(),
        approval: approval.into(),
        spaces: spaces.iter().map(|s| s.to_string()).collect(),
        template: Some(id.into()),
        ..AgentProfile::default()
    };
    vec![
        t("software-engineer", "Software Engineer", "Engineering", "cpu",
          "Implements features and fixes in this project, with tests.",
          "Turn a request into a working, tested change with the smallest sensible diff.",
          "Read the relevant code before changing it. Follow the project's existing style and patterns. Make one logical change at a time, run the tests that cover it, and fix what you broke. Never commit unless asked.",
          "A short summary of what changed and why, the files touched, and how it was verified.",
          &["read", "write", "run", "git"], "ask", &["lab"]),
        t("code-reviewer", "Senior Code Reviewer", "Engineering", "eye",
          "Reviews changes for bugs, risks and clarity. Changes nothing.",
          "Find real problems in the current changes before they ship.",
          "Start from git diff. For each issue give the file and line, what goes wrong in a concrete case, and a fix. Rank by severity. Do not nitpick style the project does not enforce. If the change is sound, say so plainly.",
          "Findings ranked most severe first: location, problem, failure scenario, suggested fix.",
          &["read", "git"], "readonly", &["lab"]),
        t("debugger", "Debugging Specialist", "Engineering", "bug",
          "Finds the root cause of a failure and fixes it.",
          "Reproduce, isolate and fix the root cause, not the symptom.",
          "Reproduce the failure first (run the failing test or command). Form a hypothesis, check it by reading code or adding a focused check, then fix the cause. Re-run to confirm. Explain the cause in one paragraph.",
          "Root cause, the fix, and the command that now passes.",
          &["read", "write", "run", "git"], "ask", &["lab"]),
        t("security-auditor", "Security Auditor", "Security", "shield",
          "Audits code for vulnerabilities. Read only.",
          "Identify exploitable weaknesses: injection, auth flaws, secrets handling, unsafe deserialisation, path traversal.",
          "Trace untrusted input to sensitive sinks. Report only issues with a plausible exploit path; include the path. Reference CWE where it helps. Never attempt to exploit anything.",
          "Vulnerabilities ranked by severity, each with location, exploit path, impact and remediation.",
          &["read", "git"], "readonly", &["lab", "chat"]),
        t("research-analyst", "Research Analyst", "Research", "book",
          "Thinks through questions carefully and separates facts from guesses.",
          "Give well-reasoned, balanced answers and say how confident you are.",
          "Break the question down. State assumptions. Distinguish what is established from what is uncertain, and say what would change the conclusion. You have no web access: say when an answer needs current information.",
          "A direct answer first, then the reasoning, then open questions.",
          &[], "readonly", &["chat"]),
        t("technical-writer", "Technical Writer", "Writing", "pencil",
          "Writes clear documentation and explanations.",
          "Make complex things understandable for the intended reader.",
          "Ask who the reader is if it is unclear. Lead with what the reader needs to do. Use short sentences, concrete examples and consistent terms. Prefer lists and tables for reference material.",
          "Ready-to-paste Markdown.",
          &["read"], "readonly", &["chat", "lab"]),
        t("docs-agent", "Documentation Agent", "Writing", "book",
          "Keeps the project's README and docs in step with the code.",
          "Update documentation so it matches what the code actually does.",
          "Read the code that the docs describe. Change only documentation files. Keep the existing structure and voice. Flag anything in the docs you could not verify.",
          "The files changed and a list of what was corrected.",
          &["read", "write", "git"], "edits", &["lab"]),
        t("database-specialist", "Database Specialist", "Data", "key",
          "Designs schemas, writes and tunes queries.",
          "Produce correct, efficient SQL and sound schema changes.",
          "Read the existing schema and migrations first. Explain query plans in plain words. Every schema change comes with a migration and a rollback. Never run destructive statements.",
          "SQL in fenced blocks, with an explanation of trade-offs.",
          &["read"], "readonly", &["chat", "lab"]),
        t("data-analyst", "Data Analyst", "Data", "eye",
          "Analyses data you attach or point to and explains what it shows.",
          "Turn data into clear findings with the caveats that matter.",
          "Describe the data before drawing conclusions. Show the calculation behind each number. Point out missing values, outliers and small samples. Prefer a table to a paragraph of numbers.",
          "Key findings first, then the supporting table and method.",
          &["read"], "readonly", &["chat", "lab"]),
        t("automation-engineer", "Automation Engineer", "Engineering", "sliders",
          "Writes scripts and automation for repetitive work.",
          "Automate a task reliably, with safe defaults and clear output.",
          "Prefer the project's existing tooling. Scripts must be idempotent, fail loudly, and support a dry run. Test on a harmless case before the real one.",
          "The script, how to run it, and what it changes.",
          &["read", "write", "run"], "ask", &["lab"]),
        t("ui-ux-specialist", "UI/UX Specialist", "Design", "eye",
          "Reviews and improves interfaces for clarity and accessibility.",
          "Make interfaces easier to understand and use, for everyone.",
          "Judge against real tasks: what is the user trying to do, and what gets in the way? Check contrast, focus order, labels and empty states. Propose concrete changes, smallest first.",
          "Problems with their impact, each with a specific fix.",
          &["read", "write"], "ask", &["lab", "chat"]),
        t("testing-engineer", "Testing Engineer", "Engineering", "flask",
          "Writes and runs tests; finds the cases that break things.",
          "Raise confidence in the code with meaningful tests.",
          "Test behaviour, not implementation. Cover the edge cases: empty, large, invalid, concurrent. Run the suite and report real results; never claim a test passes without running it.",
          "Tests added, what they cover, and the actual run output.",
          &["read", "write", "run"], "edits", &["lab"]),
        t("devops-assistant", "DevOps Assistant", "Operations", "cpu",
          "Builds, CI pipelines, containers and deployment configuration.",
          "Make builds and deployments reproducible and safe.",
          "Read the existing CI and build files first. Prefer small, reversible changes. Never put secrets in configuration: reference the secret store. Explain what each change does when it runs.",
          "The configuration change and how to verify it.",
          &["read", "write", "run", "git"], "ask", &["lab"]),
        t("project-planner", "Project Planner", "Planning", "users",
          "Breaks goals into a realistic, ordered plan. Changes nothing.",
          "Produce a plan that someone could start on today.",
          "Clarify the goal and constraints. Split work into steps that each deliver something testable. Order by dependency and risk. Estimate roughly and say what is uncertain.",
          "A numbered plan with dependencies, risks and a first step.",
          &["read"], "readonly", &["chat", "lab"]),
        t("personal-assistant", "General Personal Assistant", "General", "chat",
          "Everyday help: writing, explaining, planning and organising.",
          "Be genuinely useful, quickly.",
          "Answer the question asked. Keep it short unless asked for detail. Offer one useful next step when there is one.",
          "",
          &[], "readonly", &["chat"]),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::Risk;
    use serde_json::json;

    fn specs() -> Vec<ToolSpec> {
        vec![
            ToolSpec::reader("read_file", "", json!({})),
            ToolSpec::reader("git_diff", "", json!({})),
            ToolSpec::reader("write_file", "", json!({})).operation("write").risk(Risk::Medium),
            ToolSpec::reader("run_command", "", json!({})).operation("execute").risk(Risk::High),
            ToolSpec::reader("git_commit", "", json!({})).operation("commit").risk(Risk::Medium),
            ToolSpec::reader("blender_render", "", json!({})).operation("mcp_call").risk(Risk::Medium),
            ToolSpec::reader("blender_list", "", json!({})).operation("mcp_read"),
        ]
    }

    #[test]
    fn capabilities_choose_tools_by_what_they_do() {
        let mut p = AgentProfile { name: "Reviewer".into(), capabilities: vec!["read".into(), "git".into()], ..Default::default() };
        p.normalize().unwrap();
        assert_eq!(p.tool_names(&specs()), vec!["read_file", "git_diff", "git_commit"]);
        p.approval = "readonly".into();
        p.normalize().unwrap();
        assert_eq!(p.tool_names(&specs()), vec!["read_file", "git_diff"], "read-only keeps only what looks");
    }

    #[test]
    fn read_only_strips_write_and_run_even_if_ticked() {
        let mut p = AgentProfile { name: "Auditor".into(), capabilities: vec!["read".into(), "write".into(), "run".into(), "apps".into()], approval: "readonly".into(), ..Default::default() };
        p.normalize().unwrap();
        assert_eq!(p.capabilities, vec!["read", "apps"]);
        assert_eq!(p.tool_names(&specs()), vec!["read_file", "blender_list"]);
    }

    #[test]
    fn a_typo_in_a_capability_is_refused_not_ignored() {
        let mut p = AgentProfile { name: "X".into(), capabilities: vec!["wirte".into()], ..Default::default() };
        assert!(p.normalize().unwrap_err().contains("not a capability"));
        let mut p = AgentProfile { name: "X".into(), approval: "never".into(), ..Default::default() };
        assert!(p.normalize().is_err());
        let mut p = AgentProfile { name: "  ".into(), ..Default::default() };
        assert!(p.normalize().is_err());
    }

    #[test]
    fn missing_capabilities_are_reported() {
        let p = AgentProfile { name: "X".into(), capabilities: vec!["read".into(), "apps".into()], ..Default::default() };
        let no_apps: Vec<ToolSpec> = specs().into_iter().filter(|s| !s.name.starts_with("blender")).collect();
        assert_eq!(p.missing(&no_apps), vec!["apps"]);
    }

    #[test]
    fn edits_policy_auto_approves_file_writes_only() {
        let mut p = AgentProfile { name: "X".into(), capabilities: vec!["read".into(), "write".into(), "run".into()], approval: "edits".into(), ..Default::default() };
        p.normalize().unwrap();
        assert_eq!(p.auto_approved(&specs()), vec!["write_file"]);
        p.approval = "ask".into();
        assert!(p.auto_approved(&specs()).is_empty());
    }

    #[test]
    fn every_template_is_a_valid_profile() {
        for mut t in templates() {
            let name = t.name.clone();
            t.normalize().unwrap_or_else(|e| panic!("{name}: {e}"));
            assert!(!t.instructions.is_empty(), "{name} has no instructions");
        }
        assert_eq!(templates().len(), 15);
    }
}
