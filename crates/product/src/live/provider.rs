//! The optional capture provider owns the interface. Only its packet stream
//! crosses the process boundary. EOF alone cannot establish provider success.
use std::{
    io::{self, Read},
    process::{Child, ChildStdout, Command, Stdio},
    sync::mpsc::{self, Receiver, RecvTimeoutError, Sender},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use super::Options;
use pcap_evidence_core::{Error, ErrorCode, Result};

pub(super) fn start(options: &Options, packets: u64) -> Result<Source> {
    let mut command = Command::new("dumpcap");
    command
        .args(["-i", &options.interface, "-p", "-F", "pcapng", "-Q"])
        .arg("-c")
        .arg(packets.to_string())
        .arg("-a")
        .arg(format!("duration:{}", options.seconds))
        .arg("-s")
        .arg(options.snaplen.to_string())
        .arg("-B")
        .arg(options.buffer_mib.to_string())
        .args(["-w", "-"]);
    if let Some(filter) = &options.filter {
        command.arg("-f").arg(filter);
    }
    Source::spawn(command, Duration::from_secs(options.seconds + 10)).map_err(|e| {
        Error::new(
            ErrorCode::Io,
            0,
            "dumpcap",
            format!("cannot start local dumpcap: {e}"),
        )
    })
}

struct Provider(Child);

impl Drop for Provider {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

enum Signal {
    Eof,
    Cancel,
}

impl Provider {
    fn supervise(mut self, lifetime: Duration, reader: Receiver<Signal>) -> io::Result<()> {
        let deadline = Instant::now() + lifetime;
        match reader.recv_timeout(lifetime) {
            Ok(Signal::Eof) | Err(RecvTimeoutError::Timeout) => (),
            Ok(Signal::Cancel) | Err(RecvTimeoutError::Disconnected) => {
                return Err(io::Error::other("capture stopped by consumer"))
            }
        }
        loop {
            if let Some(status) = self.0.try_wait()? {
                return if status.success() {
                    Ok(())
                } else {
                    Err(io::Error::other(format!(
                        "dumpcap exited with {status}; check local capture permission, interface and filter"
                    )))
                };
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "dumpcap deadline exceeded",
                ));
            }
            thread::sleep(left.min(Duration::from_millis(25)));
        }
    }
}

pub(super) struct Source {
    pipe: ChildStdout,
    signal: Sender<Signal>,
    worker: Option<JoinHandle<io::Result<()>>>,
}

impl Source {
    fn spawn(mut command: Command, lifetime: Duration) -> io::Result<Self> {
        let mut provider = Provider(
            command
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()?,
        );
        let pipe = provider.0.stdout.take().expect("piped stdout");
        let (signal, rx) = mpsc::channel();
        let worker = thread::Builder::new()
            .name("capture-provider".into())
            .spawn(move || provider.supervise(lifetime, rx))?;
        Ok(Self {
            pipe,
            signal,
            worker: Some(worker),
        })
    }

    fn finish(&mut self, signal: Signal) -> io::Result<()> {
        if let Some(worker) = self.worker.take() {
            let _ = self.signal.send(signal);
            worker
                .join()
                .map_err(|_| io::Error::other("capture supervisor stopped"))??;
        }
        Ok(())
    }
}

impl Read for Source {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        let n = self.pipe.read(bytes)?;
        if n == 0 && !bytes.is_empty() {
            self.finish(Signal::Eof)?;
        }
        Ok(n)
    }
}

impl Drop for Source {
    fn drop(&mut self) {
        let _ = self.finish(Signal::Cancel);
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn quiet_provider_at_deadline_returns_an_error_instead_of_clean_eof() {
        let mut command = Command::new("sleep");
        command.arg("20");
        let start = Instant::now();
        let mut source = Source::spawn(command, Duration::from_millis(150)).unwrap();
        assert_eq!(
            source.read(&mut [0]).unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        assert!(start.elapsed() < Duration::from_secs(10));
    }
}
