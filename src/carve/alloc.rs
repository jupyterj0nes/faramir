//! Which bytes of a disk image belong to a file, and which do not.
//!
//! A file system keeps a bitmap with one bit for each of its clusters (NTFS,
//! in `$Bitmap`) or blocks (ext2/3/4, one bitmap for each block group): set
//! when a file or the file system itself uses it. What the bit says is free
//! is where what was deleted can still be; what it says is in use is a file
//! the file system can give by its name.
//!
//! [`FreeMap::of_image`] reads those bitmaps for every NTFS and ext volume of
//! an image. Bytes outside every volume (before the first partition, between
//! two, after the last) are free: nothing claims them. Bytes of a volume
//! whose bitmap is not read (another file system, an encrypted volume, LVM)
//! are not known to be free or in use.
//!
//! Two things use the map. `--carve-unallocated` reads only what is free
//! ([`FreeOnly`]), which is quicker and leaves out every copy the file system
//! still has, at the price of what lies inside files (a hive in the pagefile,
//! an old block kept by a shadow copy). And the text of Linux persistence
//! files (`carve::text`) is only looked for where the map says free: a text
//! file that is in use is read by its name.

use std::path::Path;

use blockcarve::source::{BlockError, BlockSource};

/// One volume: where it is in the image, the size of what one bit stands for, and its bits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VolumeMap {
    pub start: u64,
    pub end: u64,
    /// Bytes one bit stands for (a cluster, a block).
    pub unit: u64,
    /// Offset in the volume of what the first bit stands for.
    pub first: u64,
    /// One bit for each unit, set when it is in use; `None` when the bitmap was not read.
    pub bits: Option<Vec<u8>>,
    pub kind: String,
}

impl VolumeMap {
    /// Is the unit that holds this byte of the image free? `None` when not known.
    fn is_free(&self, offset: u64) -> Option<bool> {
        let bits = self.bits.as_ref()?;
        let inside = offset - self.start;
        if inside < self.first {
            // (before the first unit: the boot block of an ext volume with 1 KiB blocks)
            return Some(false);
        }
        let unit = ((inside - self.first) / self.unit) as usize;
        // a unit the bitmap does not reach is not said to be in use
        Some(bits.get(unit / 8).is_none_or(|byte| byte & (1 << (unit % 8)) == 0))
    }
}

/// The volumes of an image whose bitmaps were looked for.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct FreeMap {
    /// Sorted by where they start.
    pub volumes: Vec<VolumeMap>,
}

impl FreeMap {
    /// The map of the image at `path`; empty when it is not an image with volumes.
    pub fn of_image(path: &Path) -> FreeMap {
        let mut map = FreeMap::default();
        if crate::ingest::image::sniff_image_kind(path).is_none() && !crate::ingest::image::is_image_file(path) {
            return map;
        }
        evidencefs::diag::set_quiet(true);
        let options = evidencefs::OpenOptions { snapshots: false, lvm: false, nested_archives: 0, ..Default::default() };
        if let Ok(ev) = evidencefs::Evidence::open(path, &options) {
            let reader = ev.carve_reader().map(|(r, _)| r);
            for mount in &ev.mounts {
                let evidencefs::MountSource::Volume(v) = &mount.source else { continue };
                let bits = match (&reader, v.kind) {
                    (Some(r), evidencefs::VolumeKind::Ntfs) => ntfs_bits(r, v.offset, mount.fs.as_ref()),
                    (Some(r), evidencefs::VolumeKind::Ext) => ext_bits(r, v.offset, v.size),
                    _ => None,
                };
                let (unit, first, bits) = match bits {
                    Some((unit, first, bits)) => (unit, first, Some(bits)),
                    None => (1, 0, None),
                };
                map.volumes.push(VolumeMap { start: v.offset, end: v.offset.saturating_add(v.size), unit, first, bits, kind: v.kind.label().to_string() });
            }
        }
        let _ = evidencefs::diag::drain();
        map.volumes.sort_by_key(|v| v.start);
        map
    }

    /// No volume was found: nothing is known, and everything is read.
    pub fn is_empty(&self) -> bool {
        self.volumes.is_empty()
    }

    /// Is this byte of the image free? `Some(true)` also outside every volume;
    /// `None` inside a volume whose bitmap was not read.
    pub fn is_free(&self, offset: u64) -> Option<bool> {
        match self.volumes.iter().find(|v| (v.start..v.end).contains(&offset)) {
            Some(v) => v.is_free(offset),
            None => Some(true),
        }
    }

    /// How far from `offset` the answer of [`FreeMap::is_free`] stays the same, at most `len`:
    /// to the end of the unit, of the volume, or to the start of the next volume.
    fn same_until(&self, offset: u64, len: u64) -> u64 {
        let end = offset + len;
        match self.volumes.iter().find(|v| (v.start..v.end).contains(&offset)) {
            Some(v) if v.bits.is_some() && offset - v.start >= v.first => {
                let into = (offset - v.start - v.first) % v.unit;
                end.min(offset + (v.unit - into)).min(v.end)
            }
            Some(v) if v.bits.is_some() => end.min(v.start + v.first),
            Some(v) => end.min(v.end),
            None => end.min(self.volumes.iter().map(|v| v.start).filter(|s| *s > offset).min().unwrap_or(end)),
        }
    }

    /// Bytes in use, bytes free and bytes not known, over the whole image of `size` bytes.
    pub fn totals(&self, size: u64) -> (u64, u64, u64) {
        let (mut used, mut unknown) = (0u64, 0u64);
        for v in &self.volumes {
            match &v.bits {
                Some(bits) => {
                    let units = (v.end - v.start).saturating_sub(v.first) / v.unit;
                    let set: u64 = bits.iter().take((units as usize).div_ceil(8)).map(|b| b.count_ones() as u64).sum();
                    used += set.min(units) * v.unit + v.first;
                }
                None => unknown += v.end - v.start,
            }
        }
        (used, size.saturating_sub(used + unknown), unknown)
    }

    /// One line for the console.
    pub fn summary_line(&self, size: u64) -> String {
        let (used, free, unknown) = self.totals(size);
        let mb = |n: u64| n >> 20;
        let mut line = format!("{} volume(s): {} MB in use, {} MB free", self.volumes.len(), mb(used), mb(free));
        if unknown > 0 {
            let kinds: Vec<&str> = self.volumes.iter().filter(|v| v.bits.is_none()).map(|v| v.kind.as_str()).collect();
            line.push_str(&format!(", {} MB of volume(s) with no map that is read ({})", mb(unknown), kinds.join(", ")));
        }
        line
    }
}

/// The `$Bitmap` of an NTFS volume and the size of its clusters.
fn ntfs_bits(reader: &evidencefs::SharedReader, offset: u64, fs: &dyn evidencefs::FileSystem) -> Option<(u64, u64, Vec<u8>)> {
    let mut boot = [0u8; 512];
    reader.read_at(offset, &mut boot).ok()?;
    if &boot[3..7] != b"NTFS" {
        return None;
    }
    let sector = u16::from_le_bytes([boot[0x0b], boot[0x0c]]) as u64;
    // above 0x80 the byte is a power of two, negated
    let per_cluster = match boot[0x0d] {
        0 => return None,
        n if n <= 0x80 => n as u64,
        n => 1u64 << (256 - n as u32).min(31),
    };
    let unit = sector.checked_mul(per_cluster).filter(|u| (512..=(2 << 20)).contains(u))?;
    let bits = fs.read("/$Bitmap", None, 1 << 30).ok()?;
    (!bits.is_empty()).then_some((unit, 0, bits))
}

/// The block bitmaps of an ext volume, one after the other, and the size of its blocks.
fn ext_bits(reader: &evidencefs::SharedReader, offset: u64, size: u64) -> Option<(u64, u64, Vec<u8>)> {
    let volume = evidencefs::fs::extjournal::Volume::open(reader.view(offset, size)).ok()?;
    let (block, per_group) = (volume.geo.block_size, volume.geo.blocks_per_group as u64);
    if block == 0 || per_group == 0 || !per_group.is_multiple_of(8) {
        return None;
    }
    let bytes = (per_group / 8) as usize;
    let mut bits = vec![0u8; bytes * volume.groups.len()];
    for (i, group) in volume.groups.iter().enumerate() {
        let part = &mut bits[i * bytes..(i + 1) * bytes];
        // (a bitmap that cannot be read leaves its group as free: it is looked at, not passed over)
        let _ = reader.read_at(offset + group.block_bitmap * block, &mut part[..bytes.min(block as usize)]);
    }
    Some((block, volume.geo.first_data_block as u64 * block, bits))
}

/// A source of which only what the map says is free is given: the rest reads as zeroes,
/// and a block that is all in use is not read at all. What is not known is given.
pub struct FreeOnly<'a> {
    inner: &'a mut dyn BlockSource,
    map: &'a FreeMap,
    /// Bytes not read because the map says they are in use.
    pub passed_over: u64,
}

impl<'a> FreeOnly<'a> {
    pub fn new(inner: &'a mut dyn BlockSource, map: &'a FreeMap) -> Self {
        FreeOnly { inner, map, passed_over: 0 }
    }
}

impl BlockSource for FreeOnly<'_> {
    fn size(&self) -> u64 {
        self.inner.size()
    }

    fn label(&self) -> &str {
        self.inner.label()
    }

    fn read_block(&mut self, offset: u64, len: usize) -> Result<Vec<u8>, BlockError> {
        let len = (len as u64).min(self.inner.size().saturating_sub(offset)) as usize;
        // the pieces of the block that are in use
        let mut used: Vec<(usize, usize)> = Vec::new();
        let mut at = offset;
        let end = offset + len as u64;
        while at < end {
            let next = self.map.same_until(at, end - at).max(at + 1);
            if self.map.is_free(at) == Some(false) {
                used.push(((at - offset) as usize, (next - offset) as usize));
            }
            at = next;
        }
        let in_use: usize = used.iter().map(|(a, b)| b - a).sum();
        self.passed_over += in_use as u64;
        if in_use == len {
            return Ok(vec![0u8; len]);
        }
        let mut block = self.inner.read_block(offset, len)?;
        for (a, b) in used {
            if let Some(part) = block.get_mut(a..b.min(len)) {
                part.fill(0);
            }
        }
        Ok(block)
    }

    fn stalls(&self) -> usize {
        self.inner.stalls()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Bytes(Vec<u8>, usize);

    impl BlockSource for Bytes {
        fn size(&self) -> u64 {
            self.0.len() as u64
        }
        fn label(&self) -> &str {
            "bytes"
        }
        fn read_block(&mut self, offset: u64, len: usize) -> Result<Vec<u8>, BlockError> {
            self.1 += 1;
            let start = (offset as usize).min(self.0.len());
            Ok(self.0[start..(start + len).min(self.0.len())].to_vec())
        }
    }

    /// A volume from 4096 to 4096 + 16 units of 1024 bytes, units 0, 1 and 9 in use.
    fn map() -> FreeMap {
        FreeMap { volumes: vec![VolumeMap { start: 4096, end: 4096 + 16 * 1024, unit: 1024, first: 0, bits: Some(vec![0b0000_0011, 0b0000_0010]), kind: "NTFS".into() }] }
    }

    #[test]
    fn a_byte_is_free_when_its_unit_is_or_when_it_is_in_no_volume() {
        let m = map();
        assert_eq!(m.is_free(0), Some(true), "before the volume");
        assert_eq!(m.is_free(4096), Some(false));
        assert_eq!(m.is_free(4096 + 2047), Some(false));
        assert_eq!(m.is_free(4096 + 2048), Some(true));
        assert_eq!(m.is_free(4096 + 9 * 1024 + 5), Some(false));
        assert_eq!(m.is_free(4096 + 15 * 1024), Some(true));
        assert_eq!(m.is_free(4096 + 16 * 1024), Some(true), "after the volume");
        // a volume whose bitmap was not read: not known
        let unknown = FreeMap { volumes: vec![VolumeMap { start: 0, end: 8192, unit: 1, first: 0, bits: None, kind: "LVM".into() }] };
        assert_eq!((unknown.is_free(100), unknown.is_free(9000)), (None, Some(true)));
        // an ext volume with blocks of 1 KiB: its first block is not in the bitmap
        let ext = FreeMap { volumes: vec![VolumeMap { start: 0, end: 8192, unit: 1024, first: 1024, bits: Some(vec![0b0000_0001]), kind: "ext".into() }] };
        assert_eq!((ext.is_free(10), ext.is_free(1024), ext.is_free(2048)), (Some(false), Some(false), Some(true)));
    }

    #[test]
    fn the_totals_say_how_much_is_in_use() {
        let m = map();
        assert_eq!(m.totals(4096 + 16 * 1024 + 4096), (3 * 1024, 4096 + 13 * 1024 + 4096, 0));
        assert!(m.summary_line(1 << 30).starts_with("1 volume(s): 0 MB in use, 1023 MB free"), "{}", m.summary_line(1 << 30));
    }

    #[test]
    fn only_what_is_free_is_given_and_a_block_all_in_use_is_not_read() {
        let m = map();
        let mut inner = Bytes(vec![0xAAu8; 4096 + 16 * 1024 + 100], 0);
        let mut free = FreeOnly::new(&mut inner, &m);
        // the two units in use at the start of the volume, alone: not read
        assert_eq!(free.read_block(4096, 2048).unwrap(), vec![0u8; 2048]);
        // a block across the start of the volume: what is before it and after unit 1 is given
        let block = free.read_block(0, 4096 + 4096).unwrap();
        assert!(block[..4096].iter().all(|b| *b == 0xAA) && block[4096..4096 + 2048].iter().all(|b| *b == 0) && block[4096 + 2048..].iter().all(|b| *b == 0xAA));
        // the end of the source is the end of the block
        assert_eq!(free.read_block(4096 + 16 * 1024, 4096).unwrap().len(), 100);
        assert_eq!(free.passed_over, 4096);
        assert_eq!(inner.1, 2, "one read was saved");
    }
}
