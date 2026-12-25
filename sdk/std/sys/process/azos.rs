// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `std::process` over `SYS_SPAWN_EX`: a child is a Domain this process holds a handle on. It starts with what its topology row grants and the streams lent here, and nothing else.
//! What the native contract has no form for is an error of `spawn`, never dropped in silence: an environment, a file inherited by both, an output that is null beside one on the console.

use azos_stdrt::HandleWord;
use azos_stdrt::native::lend::{self, Shared};
use azos_stdrt::native::pipe::End;
use azos_stdrt::native::process::{self as native, Child, ExitNote, Move, Role};

use super::env::{CommandEnv, CommandEnvs};
pub use crate::ffi::OsString as EnvKey;
use crate::ffi::{OsStr, OsString};
use crate::num::NonZero;
use crate::path::Path;
use crate::process::StdioPipes;
use crate::sys::fs::File;
use crate::sys::pipe::{Pipe, pipe};
use crate::sys::map_status;
use crate::{fmt, io};

pub struct Command {
    program: OsString,
    args: Vec<OsString>,
    env: CommandEnv,
    cwd: Option<OsString>,
    stdin: Option<Stdio>,
    stdout: Option<Stdio>,
    stderr: Option<Stdio>,
}

#[derive(Debug)]
pub enum Stdio {
    Inherit,
    Null,
    MakePipe,
    ParentStdout,
    ParentStderr,
    Pipe(Pipe),
    File(File),
    /// A file an earlier `spawn` of this command moved to its child.
    Given,
}

/// What one stream of the child is, before the kernel is asked.
enum Stream {
    Nothing,
    Console,
    /// The handle to lend, where the child begins in it, and this process's side of a pipe made for it.
    Handle(HandleWord, u64, Option<Made>),
}

struct Made {
    ours: Pipe,
    /// Held until the child has its own hold on that end.
    _childs: Pipe,
}

impl Stdio {
    fn stream(&self, role: Role) -> io::Result<Stream> {
        Ok(match self {
            Stdio::Null => Stream::Nothing,
            Stdio::Inherit => inherited(role, role)?,
            Stdio::ParentStdout => inherited(Role::Out, role)?,
            Stdio::ParentStderr => inherited(Role::Log, role)?,
            Stdio::MakePipe => {
                let (read, write) = pipe()?;
                let (ours, childs) = if role.reads() { (write, read) } else { (read, write) };
                Stream::Handle(childs.region(role.reads())?, 0, Some(Made { ours, _childs: childs }))
            }
            Stdio::Pipe(p) => Stream::Handle(p.region(role.reads())?, 0, None),
            Stdio::File(f) => {
                let (handle, at) = f.lend()?;
                Stream::Handle(handle, at, None)
            }
            Stdio::Given => return Err(io::const_error!(io::ErrorKind::InvalidInput, "an earlier child of this command took the file")),
        })
    }
}

/// This process's stream `from`, as the child's `to`.
fn inherited(from: Role, to: Role) -> io::Result<Stream> {
    match lend::stream(from) {
        Ok(Shared::Nothing) => Ok(Stream::Nothing),
        Ok(Shared::Console) if to.reads() => Ok(Stream::Nothing),
        Ok(Shared::Console) => Ok(Stream::Console),
        Ok(Shared::Pipe(region, end)) if matches!(end, End::Read) == to.reads() => Ok(Stream::Handle(region, 0, None)),
        Ok(Shared::Pipe(..)) => Err(io::const_error!(io::ErrorKind::InvalidInput, "the wrong end of a pipe for this stream")),
        Err(s) => Err(map_status(s)),
    }
}

/// A directory minted for the child, closed unless a child took it.
struct Directory(HandleWord);

impl Drop for Directory {
    fn drop(&mut self) {
        let _ = azos_stdrt::native::caps::close(self.0);
    }
}

impl Command {
    pub fn new(program: &OsStr) -> Command {
        Command {
            program: program.to_owned(),
            args: vec![program.to_owned()],
            env: Default::default(),
            cwd: None,
            stdin: None,
            stdout: None,
            stderr: None,
        }
    }

    pub fn arg(&mut self, arg: &OsStr) {
        self.args.push(arg.to_owned());
    }

    pub fn env_mut(&mut self) -> &mut CommandEnv {
        &mut self.env
    }

    pub fn cwd(&mut self, dir: &OsStr) {
        self.cwd = Some(dir.to_owned());
    }

    pub fn stdin(&mut self, stdin: Stdio) {
        self.stdin = Some(stdin);
    }

    pub fn stdout(&mut self, stdout: Stdio) {
        self.stdout = Some(stdout);
    }

    pub fn stderr(&mut self, stderr: Stdio) {
        self.stderr = Some(stderr);
    }

    pub fn get_program(&self) -> &OsStr {
        &self.program
    }

    pub fn get_args(&self) -> CommandArgs<'_> {
        let mut iter = self.args.iter();
        iter.next();
        CommandArgs { iter }
    }

    pub fn get_envs(&self) -> CommandEnvs<'_> {
        self.env.iter()
    }

    pub fn get_env_clear(&self) -> bool {
        self.env.does_clear()
    }

    pub fn get_current_dir(&self) -> Option<&Path> {
        self.cwd.as_ref().map(Path::new)
    }

    pub fn spawn(&mut self, default: Stdio, needs_stdin: bool) -> io::Result<(Process, StdioPipes)> {
        if !self.env.is_unchanged() {
            return Err(io::const_error!(io::ErrorKind::Unsupported, "a native child has no environment"));
        }
        let argv = self.argv()?;
        let path = azos_stdrt::fs::absolute(self.program.as_encoded_bytes(), |abs| abs.to_vec()).map_err(map_status)?;

        let closed = Stdio::Null;
        let stdin = self.stdin.as_ref().unwrap_or(if needs_stdin { &default } else { &closed }).stream(Role::In)?;
        let stdout = self.stdout.as_ref().unwrap_or(&default).stream(Role::Out)?;
        let stderr = self.stderr.as_ref().unwrap_or(&default).stream(Role::Log)?;
        let on_console = |s: &Stream| matches!(s, Stream::Console);
        let silent = |s: &Stream| matches!(s, Stream::Nothing);
        if (on_console(&stdout) && silent(&stderr)) || (on_console(&stderr) && silent(&stdout)) {
            // The console is lent to a child whole: an output with no handle of its own goes there.
            return Err(io::const_error!(io::ErrorKind::Unsupported, "one output null and the other on the console"));
        }

        let mut moves = Vec::with_capacity(5);
        if on_console(&stdout) || on_console(&stderr) {
            moves.push(Move::console());
        }
        for (role, stream) in [(Role::In, &stdin), (Role::Out, &stdout), (Role::Log, &stderr)] {
            if let Stream::Handle(h, at, _) = stream {
                moves.push(Move::handle(role, *h as u64).starting_at(*at));
            }
        }
        let mut directory = None;
        if let Some(dir) = &self.cwd {
            if let Some((h, rights)) = lend::directory(dir.as_encoded_bytes()).map_err(map_status)? {
                moves.push(Move::handle(Role::Dir, h as u64).with_dir_rights(rights));
                directory = Some(Directory(h));
            }
        }

        let mut request = vec![0u8; native::request_len(moves.len(), argv.len())];
        let child = native::start(&path, &argv, &moves, &mut request).map_err(map_status)?;
        // The directory was lent, and this process closes its own handle. The files are the child's now: it closes none of them.
        drop(directory);
        for given in [&mut self.stdin, &mut self.stdout, &mut self.stderr] {
            if matches!(given, Some(Stdio::File(_))) {
                crate::mem::forget(given.replace(Stdio::Given));
            }
        }
        let ours = |s: Stream| match s {
            Stream::Handle(_, _, Some(made)) => Some(made.ours),
            _ => None,
        };
        Ok((Process(child), StdioPipes { stdin: ours(stdin), stdout: ours(stdout), stderr: ours(stderr) }))
    }

    /// The arguments as the request carries them, each with a NUL after it.
    fn argv(&self) -> io::Result<Vec<u8>> {
        let mut blob = Vec::new();
        for a in &self.args {
            let a = a.as_encoded_bytes();
            if a.contains(&0) {
                return Err(io::const_error!(io::ErrorKind::InvalidInput, "nul byte found in an argument"));
            }
            blob.extend_from_slice(a);
            blob.push(0);
        }
        Ok(blob)
    }
}

impl From<ChildPipe> for Stdio {
    fn from(pipe: ChildPipe) -> Stdio {
        Stdio::Pipe(pipe)
    }
}

impl From<io::Stdout> for Stdio {
    fn from(_: io::Stdout) -> Stdio {
        Stdio::ParentStdout
    }
}

impl From<io::Stderr> for Stdio {
    fn from(_: io::Stderr) -> Stdio {
        Stdio::ParentStderr
    }
}

impl From<File> for Stdio {
    fn from(file: File) -> Stdio {
        Stdio::File(file)
    }
}

impl fmt::Debug for Command {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if f.alternate() {
            let mut d = f.debug_struct("Command");
            d.field("program", &self.program).field("args", &self.args);
            if !self.env.is_unchanged() {
                d.field("env", &self.env);
            }
            for (name, set) in [("stdin", &self.stdin), ("stdout", &self.stdout), ("stderr", &self.stderr)] {
                if let Some(stdio) = set {
                    d.field(name, stdio);
                }
            }
            if let Some(cwd) = &self.cwd {
                d.field("cwd", cwd);
            }
            return d.finish();
        }
        if let Some(cwd) = &self.cwd {
            write!(f, "cd {cwd:?} && ")?;
        }
        write!(f, "{:?}", self.program)?;
        for arg in self.get_args() {
            write!(f, " {arg:?}")?;
        }
        Ok(())
    }
}

/// How the child's Domain ended.
#[derive(PartialEq, Eq, Clone, Copy, Debug)]
pub struct ExitStatus(ExitNote);

impl Default for ExitStatus {
    fn default() -> ExitStatus {
        ExitStatus(ExitNote::Exited(0))
    }
}

impl ExitStatus {
    pub fn exit_ok(&self) -> Result<(), ExitStatusError> {
        if self.0 == ExitNote::Exited(0) { Ok(()) } else { Err(ExitStatusError(*self)) }
    }

    /// The code it exited with. `None` when it was stopped, or ended by a fault, a breach or a limit.
    pub fn code(&self) -> Option<i32> {
        match self.0 {
            ExitNote::Exited(code) => Some(i32::from(code)),
            _ => None,
        }
    }
}

impl fmt::Display for ExitStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            ExitNote::Exited(code) => write!(f, "exit code: {code}"),
            ExitNote::Stopped { forced: true, .. } => f.write_str("stopped by force"),
            ExitNote::Stopped { .. } => f.write_str("stopped on request"),
            ExitNote::Faulted(kind) => write!(f, "fault: {kind:?}"),
            ExitNote::Breach { kind, what } => write!(f, "refused by its profile: {kind:?} {what}"),
            ExitNote::Limit(kind) => write!(f, "limit reached: {kind:?}"),
            note => write!(f, "ended: {note:?}"),
        }
    }
}

#[derive(PartialEq, Eq, Clone, Copy, Debug)]
pub struct ExitStatusError(ExitStatus);

impl Into<ExitStatus> for ExitStatusError {
    fn into(self) -> ExitStatus {
        self.0
    }
}

impl ExitStatusError {
    pub fn code(self) -> Option<NonZero<i32>> {
        self.0.code().and_then(NonZero::new)
    }
}

#[derive(PartialEq, Eq, Clone, Copy, Debug)]
pub struct ExitCode(u8);

impl ExitCode {
    pub const SUCCESS: ExitCode = ExitCode(0);
    pub const FAILURE: ExitCode = ExitCode(1);

    pub fn as_i32(&self) -> i32 {
        self.0 as i32
    }
}

impl From<u8> for ExitCode {
    fn from(code: u8) -> Self {
        Self(code)
    }
}

pub struct Process(Child);

impl Process {
    pub fn id(&self) -> u32 {
        self.0.id()
    }

    pub fn kill(&mut self) -> io::Result<()> {
        self.0.stop().map_err(map_status)
    }

    pub fn wait(&mut self) -> io::Result<ExitStatus> {
        self.0.wait().map(ExitStatus).map_err(map_status)
    }

    pub fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        self.0.try_wait().map(|n| n.map(ExitStatus)).map_err(map_status)
    }
}

pub struct CommandArgs<'a> {
    iter: crate::slice::Iter<'a, OsString>,
}

impl<'a> Iterator for CommandArgs<'a> {
    type Item = &'a OsStr;
    fn next(&mut self) -> Option<&'a OsStr> {
        self.iter.next().map(|os| &**os)
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        self.iter.size_hint()
    }
}

impl<'a> ExactSizeIterator for CommandArgs<'a> {
    fn len(&self) -> usize {
        self.iter.len()
    }
    fn is_empty(&self) -> bool {
        self.iter.is_empty()
    }
}

impl<'a> fmt::Debug for CommandArgs<'a> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.iter.clone()).finish()
    }
}

pub type ChildPipe = Pipe;

/// Both outputs to their ends. A second thread reads one of them: a child that fills the pipe nobody reads would wait for ever.
pub fn read_output(out: ChildPipe, stdout: &mut Vec<u8>, err: ChildPipe, stderr: &mut Vec<u8>) -> io::Result<()> {
    crate::thread::scope(|s| {
        let other = crate::thread::Builder::new().spawn_scoped(s, move || err.read_to_end(stderr).map(|_| ()))?;
        let read = out.read_to_end(stdout).map(|_| ());
        // `panic = abort`: a thread that ended returned.
        other.join().unwrap_or(Ok(()))?;
        read
    })
}
