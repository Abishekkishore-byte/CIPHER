//! Several agents, each told only what its job needs.
//!
//! ```text
//!             owner's goal
//!                  │
//!              PLANNER  ── no tools of its own; it plans and assigns
//!           ┌──────┼───────────┐
//!           ▼      ▼           ▼
//!     researcher  coder      tester        each: its task only, its tools only,
//!      (read)   (read+write) (read+shell)        its own grants, the shared vault
//!           └──────┴───────────┘
//!                  │  reports come back protected, like any tool result
//! ```
//!
//! What scoping means here, concretely:
//!
//! * **Context.** A sub-agent starts a fresh conversation containing only the task the planner
//!   wrote. It does not see the owner's goal, the planner's reasoning, or a sibling's
//!   transcript. The planner sees each sub-agent's *report*, not its transcript.
//! * **Tools.** A role's tools are an allowlist on its session: anything else is neither shown
//!   to its model nor callable. The planner has none — it cannot read a file, so it cannot be
//!   the agent that leaks one.
//! * **Authority.** Every sub-agent gets its own capability store. A researcher reading a key
//!   mints grants only for the researcher's tools, which cannot write; the coder must read the
//!   file itself before it can write the key back. Authority is never handed across.
//! * **Meaning.** The vault is shared, so `CREDENTIAL_01` is the same key to every agent and a
//!   report that mentions it means something to the planner and to the next agent.
//! * **Depth.** Sub-agents cannot delegate. One planner, one level of workers, each budgeted.

use std::cell::Cell;
use std::path::Path;

use serde_json::{json, Value};

use crate::agent::{self, Approver, Budget, Delegator, Outcome, Session};
use crate::audit::{Event, StopReason};
use crate::model::ModelProvider;
use crate::tool::{Registry, ToolCall, ToolResult, ToolSpec};
use crate::trust::Provenance;

/// One kind of worker.
#[derive(Clone, Debug)]
pub struct Role {
    pub name: &'static str,
    pub brief: &'static str,
    pub tools: &'static [&'static str],
}

const READ: &[&str] =
    &["read_file", "list_directory", "search_code", "search_files", "git_status", "git_diff", "git_log"];

/// The built-in roles. Tools not present in the registry (switched off, paranoid mode) are
/// simply absent from a role; a role never gains a tool the registry does not have.
pub fn default_roles() -> Vec<Role> {
    vec![
        Role {
            name: "researcher",
            brief: "Role: researcher. Investigate and report. You can read, search and inspect \
                    git history; you cannot change anything.",
            tools: READ,
        },
        Role {
            name: "coder",
            brief: "Role: coder. Make the change you were asked for, in small steps, reading \
                    before you edit.",
            tools: &[
                "read_file", "list_directory", "search_code", "search_files", "git_status",
                "git_diff", "git_log", "write_file", "edit_file",
            ],
        },
        Role {
            name: "tester",
            brief: "Role: tester. Run the project's checks and report exactly what passed and \
                    what failed. You cannot edit files.",
            tools: &[
                "read_file", "list_directory", "search_code", "search_files", "git_status",
                "git_diff", "git_log", "run_command",
            ],
        },
        Role {
            name: "reviewer",
            brief: "Role: reviewer. Review for correctness and security and report findings. \
                    You cannot change anything.",
            tools: READ,
        },
    ]
}

/// The planner's delegation hook.
pub struct Crew<'a> {
    provider: &'a dyn ModelProvider,
    registry: &'a Registry,
    approver: &'a dyn Approver,
    roles: Vec<Role>,
    /// Budget for each sub-agent's run.
    worker_budget: Budget,
    max_tasks: usize,
    assigned: Cell<usize>,
}

impl<'a> Crew<'a> {
    pub fn new(
        provider: &'a dyn ModelProvider,
        registry: &'a Registry,
        approver: &'a dyn Approver,
    ) -> Self {
        Self {
            provider,
            registry,
            approver,
            roles: default_roles(),
            worker_budget: Budget { steps: 16, tool_calls: 40, ..Budget::default() },
            max_tasks: 8,
            assigned: Cell::new(0),
        }
    }

    pub fn max_tasks(mut self, n: usize) -> Self {
        self.max_tasks = n;
        self
    }

    /// The role's tools that actually exist in this registry.
    fn tools_for(&self, role: &Role) -> Vec<String> {
        role.tools
            .iter()
            .filter(|t| self.registry.get(t).is_some())
            .map(|t| t.to_string())
            .collect()
    }

    fn brief(&self) -> String {
        let roles: Vec<String> = self
            .roles
            .iter()
            .map(|r| format!("- {}: can use {}", r.name, self.tools_for(r).join(", ")))
            .collect();
        format!(
            "Role: planner. You do not use tools yourself. Break the owner's goal into tasks and \
             give each to one of these agents with `assign`:\n{}\n\
             Each agent sees ONLY the task text you write — not this conversation, not other \
             agents' work. Put everything it needs in the task, including what earlier agents \
             reported. Pass references such as CREDENTIAL_01 through exactly as written. An \
             agent that must write a protected value back has to read the file itself first. \
             When the goal is done, reply with a short summary and make no further calls.",
            roles.join("\n")
        )
    }
}

impl Delegator for Crew<'_> {
    fn specs(&self) -> Vec<ToolSpec> {
        let names: Vec<&str> = self.roles.iter().map(|r| r.name).collect();
        vec![ToolSpec::reader(
            "assign",
            "Give one task to one agent and receive its report.",
            json!({
                "type": "object",
                "properties": {
                    "role": {"type": "string", "enum": names},
                    "task": {"type": "string", "description": "Everything the agent needs to know."}
                },
                "required": ["role", "task"]
            }),
        )
        .operation("delegate")]
    }

    fn handles(&self, tool: &str) -> bool {
        tool == "assign"
    }

    fn delegate(&self, call: &ToolCall, session: &mut Session, workspace: &Path) -> ToolResult {
        let arg = |k: &str| call.arguments.get(k).and_then(Value::as_str).unwrap_or("").trim().to_string();
        let (role_name, task) = (arg("role"), arg("task"));
        let Some(role) = self.roles.iter().find(|r| r.name == role_name) else {
            let names: Vec<&str> = self.roles.iter().map(|r| r.name).collect();
            return ToolResult::err("assign", format!("no role '{role_name}'; use one of {names:?}"));
        };
        if task.is_empty() {
            return ToolResult::err("assign", "the task is empty");
        }
        let index = self.assigned.get();
        if index >= self.max_tasks {
            return ToolResult::err(
                "assign",
                format!("the crew budget of {} tasks is spent; finish with what you have", self.max_tasks),
            );
        }
        self.assigned.set(index + 1);
        session.audit.record(Event::Delegated { role: role.name.into(), task: index });

        // A fresh session that shares only the vault and the audit trail with the planner:
        // same meaning for every ref, one continuous record, nothing else carried across.
        let mut worker = Session::new();
        std::mem::swap(&mut worker.vault, &mut session.vault);
        std::mem::swap(&mut worker.audit, &mut session.audit);
        worker.patterns = session.patterns.clone();
        worker.tools = Some(self.tools_for(role));
        worker.brief = Some(role.brief.to_string());

        let outcome: Outcome = agent::run(
            &task,
            self.provider,
            self.registry,
            self.approver,
            &mut worker,
            workspace,
            self.worker_budget,
        );

        std::mem::swap(&mut worker.vault, &mut session.vault);
        std::mem::swap(&mut worker.audit, &mut session.audit);
        session.audit.record(Event::Returned {
            role: role.name.into(),
            steps: outcome.steps.len(),
            reason: outcome.stopped,
        });

        let used: Vec<String> = outcome
            .steps
            .iter()
            .map(|s| if s.permitted { s.tool.clone() } else { format!("{} (refused)", s.tool) })
            .collect();
        let status = if outcome.stopped == StopReason::Done {
            "finished".to_string()
        } else {
            format!("stopped: {}", outcome.stopped)
        };
        ToolResult {
            ok: outcome.stopped == StopReason::Done,
            // The report is the sub-agent's own protected reply — references, never values.
            content: format!(
                "{} {status}. Tools used: {}.\nReport: {}",
                role.name,
                if used.is_empty() { "none".into() } else { used.join(", ") },
                outcome.reply_protected
            ),
            provenance: Provenance::ToolOutput { tool: format!("agent:{}", role.name) },
        }
    }
}

/// Run a goal with a planner and workers. The planner session has no tools of its own.
pub fn run(
    goal: &str,
    provider: &dyn ModelProvider,
    registry: &Registry,
    approver: &dyn Approver,
    session: &mut Session,
    workspace: &Path,
    budget: Budget,
) -> Outcome {
    let crew = Crew::new(provider, registry, approver);
    session.tools = Some(Vec::new());
    session.brief = Some(crew.brief());
    agent::run_with(goal, provider, registry, approver, session, workspace, budget, Some(&crew))
}
