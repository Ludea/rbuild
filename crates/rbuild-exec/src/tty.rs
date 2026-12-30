//! Relay between this process's terminal and the pseudoterminal of a container.

use std::{
    fs::File,
    io::{self, IsTerminal, Read, Write},
    os::fd::{AsRawFd, OwnedFd},
    sync::mpsc,
    thread,
    time::Duration,
};

use anyhow::{bail, Result};
use nix::libc;

/// How long to wait for the last output once the process has exited.
const DRAIN_TIMEOUT: Duration = Duration::from_secs(1);

/// The terminal in raw mode, restored when dropped.
struct RawMode(libc::termios);

impl RawMode {
    fn enable() -> Result<Self> {
        // SAFETY: termios is plain data, filled by tcgetattr.
        let mut saved: libc::termios = unsafe { std::mem::zeroed() };
        // SAFETY: `saved` is a valid termios to write to.
        if unsafe { libc::tcgetattr(libc::STDIN_FILENO, &mut saved) } != 0 {
            bail!("cannot read the terminal settings");
        }
        let mut raw = saved;
        // SAFETY: `raw` is an initialized termios.
        unsafe { libc::cfmakeraw(&mut raw) };
        // SAFETY: same.
        if unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &raw) } != 0 {
            bail!("cannot set the terminal to raw mode");
        }
        Ok(Self(saved))
    }
}

/// Print `prompt` and read a line from the terminal without showing it.
pub fn read_secret(prompt: &str) -> Result<String> {
    eprint!("{prompt}");
    // SAFETY: termios is plain data, filled by tcgetattr.
    let mut saved: libc::termios = unsafe { std::mem::zeroed() };
    // SAFETY: `saved` is a valid termios to write to.
    if unsafe { libc::tcgetattr(libc::STDIN_FILENO, &mut saved) } != 0 {
        bail!("cannot read the terminal settings");
    }
    let mut silent = saved;
    silent.c_lflag &= !libc::ECHO;
    // SAFETY: `silent` is an initialized termios.
    if unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &silent) } != 0 {
        bail!("cannot hide the input");
    }
    let restore = RawMode(saved);
    let mut line = String::new();
    let read = io::stdin().read_line(&mut line);
    drop(restore);
    eprintln!();
    read?;
    Ok(line.trim_end_matches(['\r', '\n']).to_owned())
}

impl Drop for RawMode {
    fn drop(&mut self) {
        // SAFETY: the settings come from tcgetattr.
        unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSADRAIN, &self.0) };
    }
}

fn window_size() -> Option<libc::winsize> {
    [libc::STDIN_FILENO, libc::STDOUT_FILENO]
        .into_iter()
        .find_map(|fd| {
            // SAFETY: winsize is plain data, filled by the ioctl.
            let mut size: libc::winsize = unsafe { std::mem::zeroed() };
            // SAFETY: TIOCGWINSZ writes one winsize.
            let result = unsafe { libc::ioctl(fd, libc::TIOCGWINSZ, &mut size) };
            (result == 0).then_some(size)
        })
}

fn set_window_size(master: &File, size: &libc::winsize) {
    // SAFETY: TIOCSWINSZ reads one winsize.
    unsafe { libc::ioctl(master.as_raw_fd(), libc::TIOCSWINSZ, size) };
}

/// Copy until either side closes. A pty reports EIO once its last user is gone.
fn relay(mut from: impl Read, mut to: impl Write) {
    let mut buffer = [0; 4096];
    loop {
        match from.read(&mut buffer) {
            Ok(0) => return,
            Ok(length) => {
                if to.write_all(&buffer[..length]).is_err() || to.flush().is_err() {
                    return;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return,
        }
    }
}

/// An attached terminal: see [`attach`].
pub struct Session {
    output_done: mpsc::Receiver<()>,
    _raw: Option<RawMode>,
}

impl Session {
    /// Wait for the remaining output, then restore the terminal.
    pub fn finish(self) {
        let _ = self.output_done.recv_timeout(DRAIN_TIMEOUT);
    }
}

/// Show the output of the pty `master` and, when `interactive`, send it stdin.
/// Call it after libcontainer has forked: it starts threads.
pub fn attach(master: OwnedFd, interactive: bool) -> Result<Session> {
    let master = File::from(master);
    let output = master.try_clone()?;
    let raw = if interactive && io::stdin().is_terminal() {
        Some(RawMode::enable()?)
    } else {
        None
    };

    if let Some(size) = window_size() {
        set_window_size(&master, &size);
        let resized = master.try_clone()?;
        thread::spawn(move || {
            let mut last = (size.ws_row, size.ws_col);
            loop {
                thread::sleep(Duration::from_millis(250));
                if let Some(size) = window_size() {
                    if (size.ws_row, size.ws_col) != last {
                        set_window_size(&resized, &size);
                        last = (size.ws_row, size.ws_col);
                    }
                }
            }
        });
    }
    if interactive {
        let input = master.try_clone()?;
        thread::spawn(move || relay(io::stdin(), input));
    }

    let (sender, output_done) = mpsc::channel();
    thread::spawn(move || {
        relay(output, io::stdout());
        let _ = sender.send(());
    });
    Ok(Session {
        output_done,
        _raw: raw,
    })
}
