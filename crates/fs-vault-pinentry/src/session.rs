//! One pinentry process, started by us, with a deadline after which it is ended.
//!
//! Pattern: Adapter – the small client side of the Assuan protocol of `GnuPG` pinentry (OK / ERR / D lines, percent escapes).
//! Why not the `pinentry` crate: it gives no handle to the child, so a pinentry that ignores `SETTIMEOUT` could stay on the
//! screen beside the next prompt. Here the child is ours: a watchdog ends it at the deadline (card (a), advisors 1 + 2).
//! Only the few commands a passphrase prompt needs are spoken; every other server line is ignored, `INQUIRE` is refused.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use secrecy::SecretString;
use zeroize::Zeroize;

/// The longest line of the protocol (the line break included): a longer one is refused, never cut.
const MAX_LINE: usize = 1000;
/// The most data one answer may carry in all its data lines (a passphrase is far shorter): a runaway program cannot fill the memory.
const MAX_DATA: usize = 4096;
/// The longest request line of the protocol.
const MAX_REQUEST: usize = 1000;

/// A refused request or a broken pipe.
#[derive(Debug)]
pub(crate) enum SessionError {
    /// The program answered `ERR` (a cancel, a timeout of its own, a mismatch ...).
    Refused,
    /// The pipe broke, the program was ended at the deadline, or it spoke something this client does not speak.
    Broken,
}

impl From<io::Error> for SessionError {
    fn from(_: io::Error) -> Self {
        Self::Broken
    }
}

fn locked(child: &Mutex<Child>) -> MutexGuard<'_, Child> {
    child.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A running pinentry. Dropping it says `BYE`, waits a moment, then ends the program: nothing is left running.
pub(crate) struct Session {
    child: Arc<Mutex<Child>>,
    /// Set under the child's lock once the leader is reaped: from then on its pid may be anyone's, so nothing is signalled.
    reaped: Arc<AtomicBool>,
    /// How long a program gets to put its terminal right after the polite signal, before the group is killed.
    courtesy: Duration,
    output: ChildStdin,
    input: BufReader<ChildStdout>,
    /// Dropped with the session: the watchdog sees the channel close and leaves without ending anything.
    release: Option<Sender<()>>,
}

impl Session {
    /// Starts the program at `program`. With a `deadline` the program is ended when it is over, whatever it is doing.
    pub(crate) fn open(
        program: &Path,
        deadline: Option<Duration>,
        courtesy: Duration,
    ) -> Result<Self, SessionError> {
        let mut command = Command::new(program);
        command.stdin(Stdio::piped()).stdout(Stdio::piped());
        // Its own process group, so the end reaches what the program started too (K1).
        #[cfg(unix)]
        std::os::unix::process::CommandExt::process_group(&mut command, 0);
        let mut child = command.spawn()?;
        let output = child.stdin.take().ok_or(SessionError::Broken)?;
        let input = BufReader::new(child.stdout.take().ok_or(SessionError::Broken)?);
        let child = Arc::new(Mutex::new(child));
        let reaped = Arc::new(AtomicBool::new(false));
        let release = deadline.map(|deadline| watchdog(&child, &reaped, deadline, courtesy));
        let mut session = Self {
            child,
            reaped,
            courtesy,
            output,
            input,
            release,
        };
        // The greeting: always one OK first.
        session.read_answer()?;
        Ok(session)
    }

    /// Sends one command; the data lines of the answer (a typed passphrase) come back as one secret.
    pub(crate) fn request(
        &mut self,
        command: &str,
        parameter: Option<&str>,
    ) -> Result<Option<SecretString>, SessionError> {
        let mut line = encode(command, parameter);
        if line.len() > MAX_REQUEST {
            line.zeroize();
            return Err(SessionError::Broken);
        }
        let sent = self.output.write_all(line.as_bytes());
        line.zeroize();
        sent?;
        self.read_answer()
    }

    fn read_answer(&mut self) -> Result<Option<SecretString>, SessionError> {
        // Room for the most that is accepted, so growing never leaves a copy of a secret behind.
        let mut data: Option<String> = None;
        let mut line = String::with_capacity(MAX_LINE);
        loop {
            line.zeroize();
            let read = (&mut self.input)
                .take(u64::try_from(MAX_LINE).unwrap_or(u64::MAX))
                .read_line(&mut line);
            let outcome = match read {
                Ok(0) | Err(_) => Err(SessionError::Broken),
                // No line break within the limit: the line is longer than the protocol allows (or the server never ends it).
                Ok(_) if !line.ends_with('\n') => Err(SessionError::Broken),
                Ok(_) => Self::take_line(line.trim_end_matches(['\r', '\n']), &mut data),
            };
            match outcome {
                Ok(true) => {
                    line.zeroize();
                    return Ok(data.map(SecretString::from));
                }
                Ok(false) => {}
                Err(e) => {
                    line.zeroize();
                    if let Some(mut d) = data {
                        d.zeroize();
                    }
                    return Err(e);
                }
            }
        }
    }

    /// `Ok(true)` = the answer is complete.
    fn take_line(line: &str, data: &mut Option<String>) -> Result<bool, SessionError> {
        if line == "OK" || line.starts_with("OK ") {
            Ok(true)
        } else if line.starts_with("ERR ") {
            Err(SessionError::Refused)
        } else if line.starts_with("INQUIRE ") {
            Err(SessionError::Broken)
        } else if let Some(rest) = line.strip_prefix("D ") {
            let mut piece = decode(rest).ok_or(SessionError::Broken)?;
            let all = data.get_or_insert_with(|| String::with_capacity(MAX_DATA));
            let fits = all.len() + piece.len() <= MAX_DATA;
            if fits {
                all.push_str(&piece);
            }
            piece.zeroize();
            if fits {
                Ok(false)
            } else {
                Err(SessionError::Broken)
            }
        } else {
            Ok(false)
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        // The watchdog goes first: its sender is dropped before anything is ended, and it ends nothing once the leader is reaped.
        self.release = None;
        let _ = self.output.write_all(b"BYE\n");
        let mut child = locked(&self.child);
        // Group and leader are ended BEFORE the leader is reaped (the pid stays ours until then): a program that left by itself on
        // `BYE` while a helper of it stays is ended too. The answer is already in; nothing is gained by waiting for a polite exit.
        end(&mut child, self.courtesy);
        let _ = child.wait();
        self.reaped.store(true, Ordering::SeqCst);
    }
}

/// Ends the child and everything in its process group (a pinentry that started a helper of its own): first the polite signal, so a
/// terminal prompt can put the person's terminal right again, then, after `courtesy` or when the leader has gone (it is not reaped
/// here: its pid stays ours), the kill of the whole group.
fn end(child: &mut Child, courtesy: Duration) {
    // No process groups off unix: the leader alone is ended, at once.
    #[cfg(not(unix))]
    let _ = courtesy;
    #[cfg(unix)]
    if let Some(group) = i32::try_from(child.id())
        .ok()
        .and_then(rustix::process::Pid::from_raw)
    {
        let _ = rustix::process::kill_process_group(group, rustix::process::Signal::TERM);
        let until = std::time::Instant::now() + courtesy;
        while std::time::Instant::now() < until && !has_left(group) {
            std::thread::sleep(Duration::from_millis(5));
        }
        let _ = rustix::process::kill_process_group(group, rustix::process::Signal::KILL);
    }
    let _ = child.kill();
}

/// The leader has exited (and is still waitable: nothing is reaped here).
#[cfg(unix)]
fn has_left(leader: rustix::process::Pid) -> bool {
    use rustix::process::{WaitId, WaitIdOptions, waitid};
    waitid(
        WaitId::Pid(leader),
        WaitIdOptions::EXITED | WaitIdOptions::NOWAIT | WaitIdOptions::NOHANG,
    )
    .is_ok_and(|status| status.is_some())
}

/// Ends the child when `deadline` passes before the returned sender is dropped.
fn watchdog(
    child: &Arc<Mutex<Child>>,
    reaped: &Arc<AtomicBool>,
    deadline: Duration,
    courtesy: Duration,
) -> Sender<()> {
    let (release, wait) = mpsc::channel::<()>();
    let child = Arc::clone(child);
    let reaped = Arc::clone(reaped);
    std::thread::spawn(move || {
        if let Err(RecvTimeoutError::Timeout) = wait.recv_timeout(deadline) {
            let mut child = locked(&child);
            if !reaped.load(Ordering::SeqCst) {
                end(&mut child, courtesy);
            }
        }
    });
    release
}

/// A request line: the escapes of the protocol (`%` and line breaks), a trailing backslash escaped too.
fn encode(command: &str, parameter: Option<&str>) -> String {
    let mut line = String::from(command);
    if let Some(parameter) = parameter {
        line.push(' ');
        for c in parameter.chars() {
            match c {
                '\n' => line.push_str("%0A"),
                '\r' => line.push_str("%0D"),
                '%' => line.push_str("%25"),
                _ => line.push(c),
            }
        }
    }
    if line.ends_with('\\') {
        line.pop();
        line.push_str("%5C");
    }
    line.push('\n');
    line
}

/// The text of a data line with its percent escapes undone; `None` when it is not valid text. Whatever was decoded is wiped on
/// every path that does not hand it out.
fn decode(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        if bytes[at] == b'%' {
            let byte = text
                .get(at + 1..at + 3)
                .and_then(|hex| u8::from_str_radix(hex, 16).ok());
            let Some(byte) = byte else {
                out.zeroize();
                return None;
            };
            out.push(byte);
            at += 3;
        } else {
            out.push(bytes[at]);
            at += 1;
        }
    }
    match String::from_utf8(out) {
        Ok(decoded) => Some(decoded),
        Err(e) => {
            e.into_bytes().zeroize();
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_escape_what_the_protocol_escapes() {
        assert_eq!(encode("GETPIN", None), "GETPIN\n");
        assert_eq!(encode("SETDESC", Some("a\nb%c")), "SETDESC a%0Ab%25c\n");
        assert_eq!(encode("SETDESC", Some("x\\")), "SETDESC x%5C\n");
    }

    #[test]
    fn data_lines_are_decoded() {
        assert_eq!(decode("a%0Ab%25").as_deref(), Some("a\nb%"));
        assert!(decode("%zz").is_none());
        assert!(decode("%4").is_none());
    }
}
