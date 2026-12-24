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
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use secrecy::SecretString;

use crate::clean_env;
use crate::ending::{end, watchdog};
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

pub(crate) fn locked(child: &Mutex<Child>) -> MutexGuard<'_, Child> {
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
        terminal: Option<&crate::tty::OwnTerminal>,
    ) -> Result<Self, SessionError> {
        let mut command = Command::new(program);
        command.stdin(Stdio::piped()).stdout(Stdio::piped());
        // Not the inherited environment: a same-user program can set PINENTRY_BINARY, PATH, LD_PRELOAD (review M4.1).
        clean_env::apply(&mut command, std::env::vars_os());
        // Its own process group, so the end reaches what the program started too (K1). Not when it draws on the terminal of the service: a
        // process group that is not the foreground group of that terminal is stopped by it (job control) and the prompt would hang; the end
        // then reaches the program itself (a curses prompt starts no helper).
        #[cfg(unix)]
        if terminal.is_none() {
            std::os::unix::process::CommandExt::process_group(&mut command, 0);
        }
        // The only TERM the program gets is the checked type of the terminal it draws on.
        if let Some(t) = terminal {
            command.env("TERM", t.kind());
        }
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
