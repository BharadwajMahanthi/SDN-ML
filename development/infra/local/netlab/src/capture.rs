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

pub struct Capture {
    writer: PcapWriter<BufWriter<File>>,
    temp: TempPath,
    path: PathBuf,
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
            writer,
            temp,
            path: path.into(),
            tap,
            bytes: 24,
            packets: 0,
        })
    }

    pub fn record(&mut self, ms: i64, frame: &[u8]) -> Result<()> {
        // Classic PCAP has a 24-byte header and 16 bytes of metadata per record.
        self.bytes += 16 + frame.len();
        ensure!(self.bytes <= MAX_BYTES, "64 MiB capture budget exceeded");
        let packet = PcapPacket::new(
            Duration::from_millis(ms.try_into()?),
            frame.len().try_into()?,
            frame,
        )?;
        self.writer.write_packet(&packet)?;
        self.packets += 1;
        Ok(())
    }

    pub fn is_empty(&self) -> bool {
        self.packets == 0
    }

    pub fn finish(mut self) -> Result<()> {
        ensure!(
            !self.is_empty(),
            "no traffic at capture point, no file saved"
        );
        self.writer.flush()?;
        drop(self.writer);
        self.temp.persist_noclobber(&self.path)?;
        println!(
            "PCAP {} frames, {} bytes, {}",
            self.packets,
            self.bytes,
            self.path.display()
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
