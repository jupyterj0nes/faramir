//! Event log chunks written by hand, record by record (no template: every
//! element and value is in the record itself), for the tests that read them.
#![allow(dead_code)]

use blockcarve::evtx::{chunk_checksums_ok, crc32_ieee, CHUNK_MAGIC, CHUNK_SIZE};

// ─── a chunk, written by hand ────────────────────────────────────────────────

/// Binary XML of one event, for a record that starts at `base` of its chunk.
pub struct BinXml {
    out: Vec<u8>,
    base: usize,
}

impl BinXml {
    fn new(base: usize) -> Self {
        // fragment header
        BinXml { out: vec![0x0f, 0x01, 0x01, 0x00], base }
    }

    fn utf16(s: &str) -> Vec<u8> {
        s.encode_utf16().flat_map(|u| u.to_le_bytes()).collect()
    }

    /// A name, written where it is used: its offset is the one of the next byte.
    fn name(&mut self, name: &str) {
        let here = (self.base + self.out.len() + 4) as u32;
        self.out.extend_from_slice(&here.to_le_bytes());
        self.out.extend_from_slice(&0u32.to_le_bytes()); // next name
        self.out.extend_from_slice(&0u16.to_le_bytes()); // hash
        self.out.extend_from_slice(&(name.encode_utf16().count() as u16).to_le_bytes());
        self.out.extend_from_slice(&Self::utf16(name));
        self.out.extend_from_slice(&0u16.to_le_bytes());
    }

    fn text(&mut self, text: &str) {
        self.out.extend_from_slice(&[0x05, 0x01]);
        self.out.extend_from_slice(&(text.encode_utf16().count() as u16).to_le_bytes());
        self.out.extend_from_slice(&Self::utf16(text));
    }

    /// `<name attr="value"…>`, left open.
    fn open(&mut self, name: &str, attrs: &[(&str, &str)]) {
        self.out.push(if attrs.is_empty() { 0x01 } else { 0x41 });
        self.out.extend_from_slice(&0u32.to_le_bytes()); // size of the element: not read
        self.name(name);
        if !attrs.is_empty() {
            self.out.extend_from_slice(&0u32.to_le_bytes()); // size of the attributes: not read
        }
        for (i, (k, v)) in attrs.iter().enumerate() {
            self.out.push(if i + 1 < attrs.len() { 0x46 } else { 0x06 });
            self.name(k);
            self.text(v);
        }
        self.out.push(0x02);
    }

    fn close(&mut self) {
        self.out.push(0x04);
    }

    /// `<name attr="value">text</name>`.
    fn leaf(&mut self, name: &str, attrs: &[(&str, &str)], text: &str) {
        self.open(name, attrs);
        if !text.is_empty() {
            self.text(text);
        }
        self.close();
    }
}

/// One event to write.
pub struct Ev<'a> {
    pub provider: &'a str,
    pub channel: &'a str,
    pub id: u32,
    pub record: u64,
    pub time: &'a str,
    pub data: &'a [(&'a str, &'a str)],
}

pub const FILETIME_2026: u64 = 134_073_000_000_000_000;

/// A chunk that verifies and holds these events.
pub fn chunk(events: &[Ev]) -> Vec<u8> {
    let mut c = vec![0u8; CHUNK_SIZE];
    c[..8].copy_from_slice(CHUNK_MAGIC);
    let mut pos = 512usize;
    let mut last = 512usize;
    for e in events {
        let mut x = BinXml::new(pos + 24);
        x.open("Event", &[("xmlns", "http://schemas.microsoft.com/win/2004/08/events/event")]);
        x.open("System", &[]);
        x.leaf("Provider", &[("Name", e.provider)], "");
        x.leaf("EventID", &[], &e.id.to_string());
        x.leaf("TimeCreated", &[("SystemTime", e.time)], "");
        x.leaf("EventRecordID", &[], &e.record.to_string());
        x.leaf("Channel", &[], e.channel);
        x.leaf("Computer", &[], "SRV");
        x.close();
        x.open("EventData", &[]);
        for (k, v) in e.data {
            x.leaf("Data", &[("Name", k)], v);
        }
        x.close();
        x.close();
        x.out.push(0x00);
        while x.out.len() % 8 != 4 {
            x.out.push(0);
        }
        let size = (24 + x.out.len() + 4) as u32;
        let mut r = Vec::with_capacity(size as usize);
        r.extend_from_slice(&[0x2a, 0x2a, 0, 0]);
        r.extend_from_slice(&size.to_le_bytes());
        r.extend_from_slice(&e.record.to_le_bytes());
        r.extend_from_slice(&(FILETIME_2026 + e.record).to_le_bytes());
        r.extend_from_slice(&x.out);
        r.extend_from_slice(&size.to_le_bytes());
        c[pos..pos + r.len()].copy_from_slice(&r);
        last = pos;
        pos += r.len();
    }
    let first = events.first().map(|e| e.record).unwrap_or(1);
    let final_ = events.last().map(|e| e.record).unwrap_or(1);
    for (at, v) in [(8, first), (16, final_), (24, first), (32, final_)] {
        c[at..at + 8].copy_from_slice(&v.to_le_bytes());
    }
    c[40..44].copy_from_slice(&128u32.to_le_bytes());
    c[44..48].copy_from_slice(&(last as u32).to_le_bytes());
    c[48..52].copy_from_slice(&(pos as u32).to_le_bytes());
    let records = crc32_ieee(&c[512..pos]);
    c[52..56].copy_from_slice(&records.to_le_bytes());
    let mut covered = c[..120].to_vec();
    covered.extend_from_slice(&c[128..512]);
    c[124..128].copy_from_slice(&crc32_ieee(&covered).to_le_bytes());
    assert!(chunk_checksums_ok(&c), "the chunk written by the test does not verify");
    c
}

pub fn service(record: u64, time: &'static str, name: &'static str, image: &'static str) -> Vec<u8> {
    chunk(&[Ev {
        provider: "Service Control Manager",
        channel: "System",
        id: 7045,
        record,
        time,
        data: &[("ServiceName", name), ("ImagePath", image), ("ServiceType", "user mode service"), ("StartType", "auto start"), ("AccountName", "LocalSystem")],
    }])
}
