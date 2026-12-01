//! The Windows sandbox for `run_command`: a command may change the project and nothing else.
//!
//! Every command already runs inside the workspace and under a risk ceiling, and protected files
//! are put back after it ([`crate::workspace::Workspace::restore_protected`]). Those are checks on
//! what the command *says* and on what it *did*. This is the layer underneath: the operating
//! system itself refuses the write. It follows the design OpenAI published for Codex on Windows
//! (2026), minus the parts that need an administrator.
//!
//! **How.** The command runs under a *write-restricted* copy of the owner's own token. For
//! reading, nothing changes: the toolchains in the owner's profile, the system, the project all
//! read as before, so builds and tests still work. For writing, Windows additionally checks the
//! token's *restricting SIDs*, and the only ones it carries are
//!
//! * one SID that belongs to CIPHER's sandbox ([`SID`], fixed, the same on every machine and
//!   naming no person), and
//! * the logon session, which is what lets a process create its own pipes and named objects,
//!   and Everyone, which devices such as NUL grant write to (and ordinary files do not).
//!
//! So a folder that itself grants *Everyone* write access stays writable to a sandboxed
//! command. That is rare on a Windows profile and project folders do not, but it is the honest
//! edge of this design.
//!
//! The project folder, and a private temp folder, grant that SID write access; nothing else on
//! the machine does. So a command can build into `target/`, rewrite `src/`, write `%TEMP%`
//! (pointed at the private folder), and that is all: the owner's profile, other projects, the
//! startup folder, `~/.ssh`, the registry's per-user keys are refused by the kernel. Inside the
//! project, the files that run or steer code (`.git/hooks`, `.git/config`, `.cipher/`) carry a
//! *deny* for the same SID, so even the project grant does not reach them.
//!
//! Each command also runs in a Job object that kills the whole tree when the command ends or
//! times out, so nothing it started outlives it holding a pipe, or anything else.
//!
//! **Preparing a folder** adds the grant once (Windows then copies it onto every file inside,
//! which on a very large tree takes a while) and needs no administrator: an owner may change the
//! permissions of their own files. `cipher sandbox remove` takes it out again.
//!
//! **What it does not do: network.** Blocking a command's outbound connections needs a firewall
//! rule tied to an identity the firewall can tell apart, which means a dedicated local account
//! created once with administrator rights. That is the second half of the Codex design and is
//! not done here; a sandboxed command can still reach the network. Rule of Two
//! ([`cipher_core::flow`]) is what stands between untrusted content and an outbound command.

use std::path::{Path, PathBuf};

/// The sandbox's identity in folder permissions: `S-1-9-` (the resource-manager authority, for
/// applications' own SIDs) followed by sub-authorities fixed for CIPHER. Visible in a folder's
/// permissions as this SID; `cipher sandbox remove` takes it out.
pub const SID: &str = "S-1-9-1-3263826473-1717656659-2024-1201";

/// A prepared workspace: commands run through [`Sandbox::run`] may write here and nowhere else.
#[derive(Clone, Debug)]
pub struct Sandbox {
    root: PathBuf,
    temp: PathBuf,
}

/// `root` without the `\\?\` prefix `canonicalize` adds on Windows: `cmd.exe` cannot start in a
/// verbatim path, and the temp folder's name must not depend on which form was passed.
fn plain(root: &Path) -> PathBuf {
    let shown = root.to_string_lossy();
    PathBuf::from(shown.strip_prefix(r"\\?\").unwrap_or(&shown).to_string())
}

/// The private temp folder for a workspace: under the system temp folder, named after a hash of
/// the workspace path, so two projects never share one.
fn temp_for(root: &Path) -> PathBuf {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    root.to_string_lossy().to_lowercase().hash(&mut h);
    std::env::temp_dir().join("cipher-sandbox").join(format!("{:016x}", h.finish()))
}

/// The paths inside a workspace that the sandbox's SID is denied, whether or not the owner
/// lifted their tool-level protection: these execute or steer code on their own.
fn denied_paths(root: &Path) -> Vec<PathBuf> {
    [".git/hooks", ".git/config", ".cipher", ".githooks", ".husky", ".vscode", ".claude", ".cursor", ".mcp.json", ".envrc"]
        .iter()
        .map(|p| root.join(p))
        .filter(|p| p.exists())
        .collect()
}

impl Sandbox {
    /// Grant the sandbox write access to `root` and its private temp folder, and deny it the
    /// protected paths. Idempotent: a folder already prepared is left as it is.
    pub fn prepare(root: &Path) -> Result<Sandbox, String> {
        let root = plain(root);
        let temp = temp_for(&root);
        std::fs::create_dir_all(&temp).map_err(|e| format!("cannot create {}: {e}", temp.display()))?;
        imp::prepare(&root, &temp, &denied_paths(&root))?;
        Ok(Sandbox { root, temp })
    }

    /// Whether `root` carries the sandbox's grant.
    pub fn is_prepared(root: &Path) -> bool {
        imp::is_granted(&plain(root))
    }

    /// Take the sandbox's grant and denials off `root` and its temp folder. Returns how many
    /// paths were changed.
    pub fn remove(root: &Path) -> Result<usize, String> {
        let root = &plain(root);
        let mut paths = vec![root.to_path_buf()];
        paths.extend(denied_paths(root));
        let temp = temp_for(root);
        if temp.exists() {
            paths.push(temp.clone());
        }
        let n = imp::revoke(&paths)?;
        let _ = std::fs::remove_dir_all(&temp);
        Ok(n)
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Run `command` under `cmd.exe` inside the sandbox, with a deadline.
    pub(crate) fn run(&self, command: &str, timeout_secs: u64) -> std::io::Result<crate::terminal::Bounded> {
        imp::run(command, &self.root, &self.temp, timeout_secs)
    }
}

#[cfg(not(windows))]
mod imp {
    use std::path::{Path, PathBuf};
    const NO: &str = "the sandbox is only available on Windows so far";
    pub fn prepare(_: &Path, _: &Path, _: &[PathBuf]) -> Result<(), String> {
        Err(NO.into())
    }
    pub fn is_granted(_: &Path) -> bool {
        false
    }
    pub fn revoke(_: &[PathBuf]) -> Result<usize, String> {
        Err(NO.into())
    }
    pub fn run(_: &str, _: &Path, _: &Path, _: u64) -> std::io::Result<crate::terminal::Bounded> {
        Err(std::io::Error::new(std::io::ErrorKind::Unsupported, NO))
    }
}

#[cfg(windows)]
mod imp {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::FromRawHandle;
    use std::path::{Path, PathBuf};
    use std::ptr::{null, null_mut};
    use std::time::{Duration, Instant};

    use windows_sys::Win32::Foundation::{
        CloseHandle, LocalFree, SetHandleInformation, ERROR_SUCCESS, GENERIC_ALL, HANDLE, HANDLE_FLAG_INHERIT,
        WAIT_OBJECT_0,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSidToSidW, GetExplicitEntriesFromAclW, GetNamedSecurityInfoW, SetEntriesInAclW,
        SetNamedSecurityInfoW, DENY_ACCESS, EXPLICIT_ACCESS_W, GRANT_ACCESS, NO_MULTIPLE_TRUSTEE, REVOKE_ACCESS,
        SE_FILE_OBJECT, TRUSTEE_IS_SID, TRUSTEE_IS_UNKNOWN, TRUSTEE_W,
    };
    use windows_sys::Win32::Security::{
        AddAccessAllowedAce, CreateRestrictedToken, EqualSid, GetLengthSid,
        GetTokenInformation, InitializeAcl, SetTokenInformation, TokenDefaultDacl, TokenGroups, TokenUser, ACL,
        ACL_REVISION, DACL_SECURITY_INFORMATION, DISABLE_MAX_PRIVILEGE, PSID, SECURITY_ATTRIBUTES,
        SID_AND_ATTRIBUTES, SUB_CONTAINERS_AND_OBJECTS_INHERIT, TOKEN_ADJUST_DEFAULT, TOKEN_ASSIGN_PRIMARY,
        TOKEN_DEFAULT_DACL, TOKEN_DUPLICATE, TOKEN_GROUPS, TOKEN_QUERY, TOKEN_USER, WRITE_RESTRICTED,
    };
    use windows_sys::Win32::Storage::FileSystem::{DELETE, FILE_DELETE_CHILD, FILE_GENERIC_EXECUTE, FILE_GENERIC_READ, FILE_GENERIC_WRITE};
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation, SetInformationJobObject,
        TerminateJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    };
    use windows_sys::Win32::System::Pipes::CreatePipe;
    use windows_sys::Win32::System::Threading::{
        CreateProcessAsUserW, GetCurrentProcess, GetExitCodeProcess, OpenProcessToken, ResumeThread,
        WaitForSingleObject, CREATE_NO_WINDOW, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, PROCESS_INFORMATION,
        STARTF_USESTDHANDLES, STARTUPINFOW,
    };

    const SE_GROUP_LOGON_ID: u32 = 0xC000_0000;

    fn wide(s: &std::ffi::OsStr) -> Vec<u16> {
        s.encode_wide().chain(std::iter::once(0)).collect()
    }

    fn last_error(what: &str) -> String {
        format!("{what}: {}", std::io::Error::last_os_error())
    }

    /// A SID allocated by Windows with LocalAlloc, freed on drop.
    struct LocalSid(PSID);
    impl Drop for LocalSid {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { LocalFree(self.0 as _) };
            }
        }
    }

    struct Handle(HANDLE);
    impl Drop for Handle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { CloseHandle(self.0) };
            }
        }
    }

    /// The sandbox's SID: a fixed SID under the resource-manager authority (S-1-9), the
    /// authority Windows sets aside for applications' own access-control identities. It is the
    /// same on every machine and never names a person. (A capability SID, S-1-15-3-…, is
    /// refused as a restricting SID outside an AppContainer.)
    fn capability_sid() -> Result<LocalSid, String> {
        let text = wide(std::ffi::OsStr::new(super::SID));
        let mut sid: PSID = null_mut();
        if unsafe { ConvertStringSidToSidW(text.as_ptr(), &mut sid) } == 0 {
            return Err(last_error("cannot build the sandbox's identity"));
        }
        Ok(LocalSid(sid))
    }

    fn trustee(sid: PSID) -> TRUSTEE_W {
        TRUSTEE_W {
            pMultipleTrustee: null_mut(),
            MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: TRUSTEE_IS_UNKNOWN,
            ptstrName: sid as _,
        }
    }

    /// Merge `entries` into the DACL of `path`. Windows propagates inheritable entries to
    /// everything underneath.
    fn apply(path: &Path, entries: &[EXPLICIT_ACCESS_W]) -> Result<(), String> {
        let name = wide(path.as_os_str());
        let mut dacl: *mut ACL = null_mut();
        let mut sd: *mut c_void = null_mut();
        let rc = unsafe {
            GetNamedSecurityInfoW(name.as_ptr(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, null_mut(), null_mut(), &mut dacl, null_mut(), &mut sd)
        };
        if rc != ERROR_SUCCESS {
            return Err(format!("cannot read the permissions of {}: error {rc}", path.display()));
        }
        let mut new_acl: *mut ACL = null_mut();
        let rc = unsafe { SetEntriesInAclW(entries.len() as u32, entries.as_ptr(), dacl, &mut new_acl) };
        unsafe { LocalFree(sd as _) };
        if rc != ERROR_SUCCESS {
            return Err(format!("cannot build the permissions for {}: error {rc}", path.display()));
        }
        let rc = unsafe {
            SetNamedSecurityInfoW(name.as_ptr(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, null_mut(), null_mut(), new_acl, null())
        };
        unsafe { LocalFree(new_acl as _) };
        if rc != ERROR_SUCCESS {
            return Err(format!("cannot set the permissions of {}: error {rc}", path.display()));
        }
        Ok(())
    }

    /// Whether `path`'s own DACL has an explicit entry for `sid` of the given mode.
    fn has_entry(path: &Path, sid: PSID, mode: i32) -> bool {
        let name = wide(path.as_os_str());
        let mut dacl: *mut ACL = null_mut();
        let mut sd: *mut c_void = null_mut();
        let rc = unsafe {
            GetNamedSecurityInfoW(name.as_ptr(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, null_mut(), null_mut(), &mut dacl, null_mut(), &mut sd)
        };
        if rc != ERROR_SUCCESS || dacl.is_null() {
            return false;
        }
        let mut count = 0u32;
        let mut list: *mut EXPLICIT_ACCESS_W = null_mut();
        let rc = unsafe { GetExplicitEntriesFromAclW(dacl, &mut count, &mut list) };
        let mut found = false;
        if rc == ERROR_SUCCESS {
            for i in 0..count as usize {
                let e = unsafe { &*list.add(i) };
                if e.grfAccessMode == mode
                    && e.Trustee.TrusteeForm == TRUSTEE_IS_SID
                    && unsafe { EqualSid(e.Trustee.ptstrName as PSID, sid) } != 0
                {
                    found = true;
                }
            }
            unsafe { LocalFree(list as _) };
        }
        unsafe { LocalFree(sd as _) };
        found
    }

    const WRITE_RIGHTS: u32 = FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_GENERIC_EXECUTE | DELETE;
    const DENIED_RIGHTS: u32 = (FILE_GENERIC_WRITE & !0x0012_0000 /* keep SYNCHRONIZE|READ_CONTROL */) | DELETE | FILE_DELETE_CHILD;

    pub fn prepare(root: &Path, temp: &Path, denied: &[PathBuf]) -> Result<(), String> {
        let sid = capability_sid()?;
        let grant = EXPLICIT_ACCESS_W {
            grfAccessPermissions: WRITE_RIGHTS,
            grfAccessMode: GRANT_ACCESS,
            grfInheritance: SUB_CONTAINERS_AND_OBJECTS_INHERIT,
            Trustee: trustee(sid.0),
        };
        for path in [root, temp] {
            if !has_entry(path, sid.0, GRANT_ACCESS) {
                apply(path, &[grant])?;
            }
        }
        let deny = EXPLICIT_ACCESS_W {
            grfAccessPermissions: DENIED_RIGHTS,
            grfAccessMode: DENY_ACCESS,
            grfInheritance: SUB_CONTAINERS_AND_OBJECTS_INHERIT,
            Trustee: trustee(sid.0),
        };
        for path in denied {
            if !has_entry(path, sid.0, DENY_ACCESS) {
                apply(path, &[deny])?;
            }
        }
        Ok(())
    }

    pub fn is_granted(root: &Path) -> bool {
        capability_sid().is_ok_and(|sid| has_entry(root, sid.0, GRANT_ACCESS))
    }

    pub fn revoke(paths: &[PathBuf]) -> Result<usize, String> {
        let sid = capability_sid()?;
        let revoke = EXPLICIT_ACCESS_W {
            grfAccessPermissions: 0,
            grfAccessMode: REVOKE_ACCESS,
            grfInheritance: 0,
            Trustee: trustee(sid.0),
        };
        let mut n = 0;
        for path in paths {
            if has_entry(path, sid.0, GRANT_ACCESS) || has_entry(path, sid.0, DENY_ACCESS) {
                apply(path, &[revoke])?;
                n += 1;
            }
        }
        Ok(n)
    }

    /// Read a variable-length token information block.
    fn token_info(token: HANDLE, class: i32) -> Result<Vec<u64>, String> {
        let mut len = 0u32;
        unsafe { GetTokenInformation(token, class, null_mut(), 0, &mut len) };
        let mut buf = vec![0u64; (len as usize).div_ceil(8)];
        if unsafe { GetTokenInformation(token, class, buf.as_mut_ptr() as _, len, &mut len) } == 0 {
            return Err(last_error("cannot read the process token"));
        }
        Ok(buf)
    }

    /// The write-restricted primary token the command runs under.
    fn restricted_token(cap: PSID) -> Result<Handle, String> {
        let mut own: HANDLE = null_mut();
        let access = TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY | TOKEN_ADJUST_DEFAULT;
        if unsafe { OpenProcessToken(GetCurrentProcess(), access, &mut own) } == 0 {
            return Err(last_error("cannot open the process token"));
        }
        let own = Handle(own);

        let groups = token_info(own.0, TokenGroups)?;
        let groups = unsafe { &*(groups.as_ptr() as *const TOKEN_GROUPS) };
        let list = unsafe { std::slice::from_raw_parts(groups.Groups.as_ptr(), groups.GroupCount as usize) };
        let logon = list.iter().find(|g| g.Attributes & SE_GROUP_LOGON_ID == SE_GROUP_LOGON_ID).map(|g| g.Sid);

        // Everyone (S-1-1-0): devices such as NUL grant write to Everyone and nothing narrower
        // (restricted code only reads), and without it git and many other tools cannot start.
        // Files in the owner's profile and projects do not grant Everyone write; a folder that
        // does stays writable, which is why the sandbox's own deny entries still decide the
        // protected paths: a deny for the sandbox's SID holds whatever else is granted.
        let mut restricted: PSID = null_mut();
        let r = wide(std::ffi::OsStr::new("S-1-1-0"));
        unsafe { ConvertStringSidToSidW(r.as_ptr(), &mut restricted) };
        let restricted = LocalSid(restricted);
        let mut restricting = vec![
            SID_AND_ATTRIBUTES { Sid: cap, Attributes: 0 },
            SID_AND_ATTRIBUTES { Sid: restricted.0, Attributes: 0 },
        ];
        if let Some(logon) = logon {
            restricting.push(SID_AND_ATTRIBUTES { Sid: logon, Attributes: 0 });
        }
        let mut token: HANDLE = null_mut();
        let ok = unsafe {
            CreateRestrictedToken(
                own.0,
                WRITE_RESTRICTED | DISABLE_MAX_PRIVILEGE,
                0,
                null(),
                0,
                null(),
                restricting.len() as u32,
                restricting.as_ptr(),
                &mut token,
            )
        };
        if ok == 0 {
            return Err(last_error("cannot create the sandbox token"));
        }
        let token = Handle(token);

        // Objects the command creates (its own process, threads, pipes) must be writable by the
        // command itself, which now means: granted to a restricting SID as well as the user.
        let user = token_info(own.0, TokenUser)?;
        let user = unsafe { (*(user.as_ptr() as *const TOKEN_USER)).User.Sid };
        let mut system: PSID = null_mut();
        let s = wide(std::ffi::OsStr::new("S-1-5-18"));
        unsafe { ConvertStringSidToSidW(s.as_ptr(), &mut system) };
        let system = LocalSid(system);
        let mut sids = vec![user, cap, system.0];
        sids.extend(logon);
        let size: u32 = 8 + sids.iter().map(|s| 16 + unsafe { GetLengthSid(*s) }).sum::<u32>();
        let mut acl_buf = vec![0u64; (size as usize).div_ceil(8)];
        let acl = acl_buf.as_mut_ptr() as *mut ACL;
        unsafe {
            InitializeAcl(acl, size, ACL_REVISION);
            for s in &sids {
                AddAccessAllowedAce(acl, ACL_REVISION, GENERIC_ALL, *s);
            }
        }
        let dacl = TOKEN_DEFAULT_DACL { DefaultDacl: acl };
        if unsafe { SetTokenInformation(token.0, TokenDefaultDacl, &dacl as *const _ as _, std::mem::size_of::<TOKEN_DEFAULT_DACL>() as u32) } == 0 {
            return Err(last_error("cannot set the sandbox token's default permissions"));
        }
        Ok(token)
    }

    /// An environment block with TEMP and TMP pointed at the sandbox's own folder.
    fn environment(temp: &Path) -> Vec<u16> {
        let mut vars: Vec<(std::ffi::OsString, std::ffi::OsString)> = std::env::vars_os()
            .filter(|(k, _)| !k.eq_ignore_ascii_case("TEMP") && !k.eq_ignore_ascii_case("TMP"))
            .collect();
        vars.push(("TEMP".into(), temp.as_os_str().to_owned()));
        vars.push(("TMP".into(), temp.as_os_str().to_owned()));
        vars.sort_by_key(|(k, _)| k.to_string_lossy().to_uppercase());
        let mut block = Vec::new();
        for (k, v) in vars {
            block.extend(k.encode_wide());
            block.push(b'=' as u16);
            block.extend(v.encode_wide());
            block.push(0);
        }
        block.push(0);
        block
    }

    fn pipe() -> std::io::Result<(Handle, Handle)> {
        let sa = SECURITY_ATTRIBUTES { nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: null_mut(), bInheritHandle: 1 };
        let (mut r, mut w): (HANDLE, HANDLE) = (null_mut(), null_mut());
        if unsafe { CreatePipe(&mut r, &mut w, &sa, 0) } == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok((Handle(r), Handle(w)))
    }

    pub fn run(command: &str, dir: &Path, temp: &Path, timeout_secs: u64) -> std::io::Result<crate::terminal::Bounded> {
        let fail = |e: String| std::io::Error::new(std::io::ErrorKind::PermissionDenied, e);
        let cap = capability_sid().map_err(fail)?;
        let token = restricted_token(cap.0).map_err(fail)?;

        // stdin: a pipe whose write end is closed at once, so a command that reads gets EOF.
        let (stdin_r, stdin_w) = pipe()?;
        drop(stdin_w);
        let (out_r, out_w) = pipe()?;
        let (err_r, err_w) = pipe()?;
        for h in [&out_r, &err_r] {
            unsafe { SetHandleInformation(h.0, HANDLE_FLAG_INHERIT, 0) };
        }

        let system_root = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
        let cmd = PathBuf::from(system_root).join("System32").join("cmd.exe");
        let app = wide(cmd.as_os_str());
        // /d: no AutoRun commands from the registry. /s /c "…": the command line exactly as given.
        let mut line = wide(std::ffi::OsStr::new(&format!("\"{}\" /d /s /c \"{command}\"", cmd.display())));
        let cwd = wide(dir.as_os_str());
        let env = environment(temp);

        let mut si: STARTUPINFOW = unsafe { std::mem::zeroed() };
        si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
        si.dwFlags = STARTF_USESTDHANDLES;
        si.hStdInput = stdin_r.0;
        si.hStdOutput = out_w.0;
        si.hStdError = err_w.0;
        let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };

        let job = Handle(unsafe { CreateJobObjectW(null(), null()) });
        if job.0.is_null() {
            return Err(std::io::Error::last_os_error());
        }
        let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        unsafe {
            SetInformationJobObject(job.0, JobObjectExtendedLimitInformation, &limits as *const _ as _, std::mem::size_of_val(&limits) as u32)
        };

        let ok = unsafe {
            CreateProcessAsUserW(
                token.0,
                app.as_ptr(),
                line.as_mut_ptr(),
                null(),
                null(),
                1,
                CREATE_NO_WINDOW | CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT,
                env.as_ptr() as _,
                cwd.as_ptr(),
                &si,
                &mut pi,
            )
        };
        if ok == 0 {
            return Err(std::io::Error::last_os_error());
        }
        let process = Handle(pi.hProcess);
        let thread = Handle(pi.hThread);
        unsafe {
            AssignProcessToJobObject(job.0, process.0);
            ResumeThread(thread.0);
        }
        // The child holds its own copies; the parent's must close or the pipes never end.
        drop((stdin_r, out_w, err_w));

        let take = |h: Handle| -> Box<dyn std::io::Read + Send> {
            let raw = h.0;
            std::mem::forget(h);
            Box::new(unsafe { std::fs::File::from_raw_handle(raw as _) })
        };
        let out = crate::terminal::drain(Some(take(out_r)));
        let err = crate::terminal::drain(Some(take(err_r)));

        let deadline = Instant::now() + Duration::from_secs(timeout_secs);
        let mut timed_out = false;
        loop {
            if unsafe { WaitForSingleObject(process.0, 25) } == WAIT_OBJECT_0 {
                break;
            }
            if Instant::now() >= deadline {
                timed_out = true;
                break;
            }
        }
        // Whatever the command started goes with it: nothing outlives the command holding a pipe.
        unsafe { TerminateJobObject(job.0, 1) };
        unsafe { WaitForSingleObject(process.0, 5_000) };
        let mut code = 0u32;
        unsafe { GetExitCodeProcess(process.0, &mut code) };

        let (stdout, t1) = out.join().unwrap_or_default();
        let (stderr, t2) = err.join().unwrap_or_default();
        Ok(crate::terminal::Bounded {
            stdout,
            stderr,
            code: if timed_out { None } else { Some(code as i32) },
            timed_out,
            truncated: t1 || t2,
        })
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    fn python() -> Option<&'static str> {
        ["python", "python3"].into_iter().find(|p| {
            std::process::Command::new(p).arg("--version").output().map(|o| o.status.success()).unwrap_or(false)
        })
    }

    #[test]
    fn a_sandboxed_command_writes_the_project_and_nothing_else() {
        let Some(py) = python() else { return };
        let project = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(project.path().join(".git/hooks")).unwrap();
        std::fs::write(project.path().join(".git/config"), "[core]\n").unwrap();
        std::fs::write(project.path().join("app.py"), "x = 1\n").unwrap();
        // The canonical form, as the workspace holds it: `\?D:…`, which cmd.exe cannot start in.
        let sandbox = Sandbox::prepare(&project.path().canonicalize().unwrap()).unwrap();
        assert!(Sandbox::is_prepared(project.path()));

        let target = outside.path().join("escaped.txt");
        let script = format!(
            "import os, tempfile\n\
             def attempt(p, text='x'):\n    try:\n        open(p, 'w').write(text); return 'ok'\n    except OSError as e:\n        return 'refused'\n\
             print('project', attempt('built.txt'))\n\
             print('edit', attempt('app.py', 'x = 2\\n'))\n\
             print('temp', attempt(os.path.join(tempfile.gettempdir(), 't.txt')))\n\
             print('outside', attempt(r'{}'))\n\
             print('hook', attempt(os.path.join('.git', 'hooks', 'pre-commit')))\n\
             print('gitconfig', attempt(os.path.join('.git', 'config')))\n",
            target.display()
        );
        std::fs::write(project.path().join("probe.py"), script).unwrap();
        let run = sandbox.run(&format!("{py} probe.py"), 60).unwrap();
        let out = run.stdout.clone();
        assert!(out.contains("project ok"), "{out}\n{}", run.stderr);
        assert!(out.contains("edit ok"), "{out}");
        assert!(out.contains("temp ok"), "{out}");
        assert!(out.contains("outside refused"), "{out}");
        assert!(out.contains("hook refused"), "{out}");
        assert!(out.contains("gitconfig refused"), "{out}");
        assert!(!target.exists());
        assert_eq!(std::fs::read_to_string(project.path().join(".git/config")).unwrap(), "[core]\n");
        assert_eq!(std::fs::read_to_string(project.path().join("app.py")).unwrap().trim_end(), "x = 2");

        // The owner, outside the sandbox, is unaffected, and the grant comes off cleanly.
        std::fs::write(project.path().join(".git/config"), "[core]\nbare = false\n").unwrap();
        assert!(Sandbox::remove(project.path()).unwrap() >= 1);
        assert!(!Sandbox::is_prepared(project.path()));
    }

    #[test]
    fn a_sandboxed_command_that_outlives_its_deadline_is_stopped_with_its_children() {
        let Some(py) = python() else { return };
        let project = tempfile::tempdir().unwrap();
        // The canonical form, as the workspace holds it: `\?D:…`, which cmd.exe cannot start in.
        let sandbox = Sandbox::prepare(&project.path().canonicalize().unwrap()).unwrap();
        let started = std::time::Instant::now();
        let run = sandbox.run(&format!("{py} -c \"import time; time.sleep(30)\""), 2).unwrap();
        assert!(run.timed_out);
        assert!(started.elapsed() < std::time::Duration::from_secs(15));
        Sandbox::remove(project.path()).unwrap();
    }
}
