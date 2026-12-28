//! PCAPs contain only frames from the lab. Never open a system interface.
use std::{
    fs::File,
    io::BufWriter,
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{Result, ensure};
use pcap_file::pcap::{PcapPacket, PcapWriter};
use tempfile::TempPath;

use crate::topology::Edge;

const MAX_BYTES: usize = 64 * 1024 * 1024;

enum Sink {
    File {
        writer: PcapWriter<BufWriter<File>>,
        temp: TempPath,
        path: PathBuf,
    },
    Buffer {
        frames: Vec<PcapPacket<'static>>,
        skipped: u64,
    },
}

pub struct Capture {
    sink: Sink,
    pub tap: Option<Edge>,
    bytes: usize,
    packets: u64,
}

impl Capture {
    pub fn new(path: &Path, tap: Option<Edge>) -> Result<Self> {
        ensure!(
            path.extension().is_some_and(|s| s == "pcap"),
            "use a .pcap file"
        );
        ensure!(
            !path.try_exists()?,
            "capture already exists, choose a new file"
        );
        let dir = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let (file, temp) = tempfile::Builder::new()
            .prefix(".netlab-")
            .tempfile_in(dir)?
            .into_parts();
        let writer = PcapWriter::new(BufWriter::new(file))?;
        Ok(Self {
            sink: Sink::File {
                writer,
                temp,
                path: path.into(),
            },
            tap,
            bytes: 24,
            packets: 0,
        })
    }

    pub fn buffered(tap: Option<Edge>) -> Self {
        Self {
            sink: Sink::Buffer {
                frames: Vec::new(),
                skipped: 0,
            },
            tap,
            bytes: 24,
            packets: 0,
        }
    }

    pub fn stats(&self) -> serde_json::Value {
        let skipped = match &self.sink {
            Sink::File { .. } => 0,
            Sink::Buffer { skipped, .. } => *skipped,
        };
        serde_json::json!({"frames":self.packets, "bytes":self.bytes, "skipped":skipped,
            "tap":self.tap.map(|(a,b)|format!("{a}-{b}"))})
    }

    pub fn snapshot(&self) -> Result<Vec<u8>> {
        let Sink::Buffer { frames, .. } = &self.sink else {
            anyhow::bail!("buffered capture required")
        };
        if frames.is_empty() {
            return Ok(Vec::new());
        }
        let mut writer = PcapWriter::new(Vec::with_capacity(self.bytes))?;
        for frame in frames {
            writer.write_packet(frame)?;
        }
        writer.flush()?;
        let bytes = writer.into_inner();
        ensure!(bytes.len() == self.bytes, "capture size mismatch");
        Ok(bytes)
    }

    pub fn record(&mut self, ms: i64, frame: &[u8]) -> Result<()> {
        // Classic PCAP has a 24-byte header and 16 bytes of metadata per record.
        let next = self.bytes + 16 + frame.len();
        ensure!(next <= MAX_BYTES, "64 MiB capture budget exceeded");
        let packet = PcapPacket::new(
            Duration::from_millis(ms.try_into()?),
            frame.len().try_into()?,
            frame,
        )?;
        match &mut self.sink {
            Sink::File { writer, .. } => {
                writer.write_packet(&packet)?;
            }
            Sink::Buffer { frames, skipped } => {
                // Keep an exact prefix and report all later omissions. Capture
                // exhaustion must not decide the outcome of a live exchange.
                if *skipped > 0
                    || next > crate::inspect::LIMIT
                    || frames.len() >= crate::inspect::MAX_FRAMES
                {
                    *skipped += 1;
                    return Ok(());
                }
                frames.push(packet.into_owned());
            }
        }
        self.bytes = next;
        self.packets += 1;
        Ok(())
    }

    pub fn is_empty(&self) -> bool {
        self.packets == 0
    }

    pub fn finish(self) -> Result<()> {
        ensure!(
            !self.is_empty(),
            "no traffic at capture point, no file saved"
        );
        let Sink::File {
            mut writer,
            temp,
            path,
        } = self.sink
        else {
            anyhow::bail!("expected file capture")
        };
        writer.flush()?;
        drop(writer);
        temp.persist_noclobber(&path)?;
        println!(
            "PCAP {} frames, {} bytes, {}",
            self.packets,
            self.bytes,
            path.display()
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn buffer_preserves_an_exact_prefix_and_counts_every_omission() {
        let mut c = Capture::buffered(None);
        assert!(c.snapshot().unwrap().is_empty());
        for ms in 0..crate::inspect::MAX_FRAMES {
            c.record(ms as i64, &[1; 64]).unwrap();
        }
        let first = c.snapshot().unwrap();
        c.record(5000, &[2; 64]).unwrap();
        c.record(5001, &[3; 32]).unwrap();
        assert_eq!(c.stats()["skipped"], 2);
        assert_eq!(first, c.snapshot().unwrap());
        let mut c = Capture::buffered(None);
        for ms in 0..1500 {
            c.record(ms, &[0; 1500]).unwrap();
        }
        assert!(c.stats()["skipped"].as_u64().unwrap() > 0);
        assert!(c.snapshot().unwrap().len() <= crate::inspect::LIMIT);
    }

    #[test]
    fn capture_limit_and_competing_writers_fail_closed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("lab.pcap");
        let mut capture = Capture::new(&path, None).unwrap();
        capture.bytes = MAX_BYTES - 16;
        assert!(capture.record(0, &[0; 42]).is_err());
        drop(capture);
        assert!(!path.exists());
        let mut capture = Capture::new(&path, None).unwrap();
        capture.record(0, &[0; 42]).unwrap();
        std::fs::write(&path, b"existing").unwrap();
        assert!(capture.finish().is_err());
        assert_eq!(std::fs::metadata(path).unwrap().len(), 8);
        assert_eq!(dir.path().read_dir().unwrap().count(), 1);
    }
}
