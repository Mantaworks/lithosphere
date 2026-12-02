//! Validate MSF indirections and allocation-bearing type counts before handing
//! bytes to the pinned PDB reader. A bounded file alone does not bound a forged
//! LF_ARGLIST count or TypeFinder index range.
use crate::{Error, Result};
use std::io;
pub(super) const MAX_FILE: usize = 64 * 1024 * 1024;
const MAX_STREAM: usize = 32 * 1024 * 1024;
const MAX_DIRECTORY: usize = 8 * 1024 * 1024;
const MAX_STREAMS: usize = 32768;
const MAX_VIEWS: usize = 256 * 1024 * 1024;
const MAGIC: &[u8; 32] = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0";
fn bad(message: &str) -> Error {
    Error::new("pdb_bounds", message)
}
fn slice(data: &[u8], at: usize, count: usize) -> Result<&[u8]> {
    let end = at
        .checked_add(count)
        .ok_or_else(|| bad("PDB range overflows"))?;
    data.get(at..end)
        .ok_or_else(|| bad("PDB range exceeds its source"))
}
fn word(data: &[u8], at: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(slice(data, at, 4)?.try_into().unwrap()))
}
#[derive(Debug)]
struct Stream {
    size: usize,
    pages: Vec<u32>,
}
#[derive(Debug)]
pub(super) struct Msf<'a> {
    bytes: &'a [u8],
    page_size: usize,
    streams: Vec<Option<Stream>>,
}
impl<'a> Msf<'a> {
    pub fn parse(bytes: &'a [u8], cancel: &dyn Fn() -> bool) -> Result<Self> {
        if bytes.len() > MAX_FILE || bytes.len() < 56 {
            return Err(bad("PDB source length exceeds the supported bound"));
        }
        if slice(bytes, 0, 32)? != MAGIC {
            return Err(Error::new(
                "unsupported_pdb",
                "native MSF7 PDB required; other containers remain explicit",
            ));
        }
        let page_size = word(bytes, 32)? as usize;
        let pages = word(bytes, 40)? as usize;
        let directory_size = word(bytes, 44)? as usize;
        if !page_size.is_power_of_two()
            || !(256..=8 * 1024 * 1024).contains(&page_size)
            || pages == 0
            || pages.checked_mul(page_size).is_none_or(|n| n > bytes.len())
            || !(4..=MAX_DIRECTORY).contains(&directory_size)
        {
            return Err(bad("invalid MSF page count, size or directory extent"));
        }
        let page = |n: u32| -> Result<&[u8]> {
            if n == 0 || n as usize >= pages {
                return Err(bad("MSF page is outside the declared source"));
            }
            slice(bytes, n as usize * page_size, page_size)
        };
        let directory_pages = directory_size.div_ceil(page_size);
        let map_pages = (directory_pages * 4).div_ceil(page_size);
        slice(bytes, 52, map_pages * 4)?;
        let mut page_numbers = Vec::with_capacity(directory_pages);
        for i in 0..map_pages {
            if cancel() {
                return Err(Error::new("cancelled", "PDB directory import cancelled"));
            }
            let list = page(word(bytes, 52 + i * 4)?)?;
            let n = (directory_pages - page_numbers.len()).min(page_size / 4);
            for j in 0..n {
                let number = word(list, j * 4)?;
                page(number)?;
                page_numbers.push(number);
            }
        }
        let mut directory = Vec::with_capacity(directory_size);
        for number in page_numbers {
            let n = (directory_size - directory.len()).min(page_size);
            directory.extend_from_slice(&page(number)?[..n]);
        }
        let count = word(&directory, 0)? as usize;
        if count > MAX_STREAMS {
            return Err(bad("MSF stream count exceeds32768"));
        }
        slice(&directory, 4, count * 4)?;
        let mut at = 4 + count * 4;
        let mut streams = Vec::with_capacity(count);
        for index in 0..count {
            if cancel() {
                return Err(Error::new("cancelled", "PDB stream import cancelled"));
            }
            let size = word(&directory, 4 + index * 4)?;
            if size == u32::MAX {
                streams.push(None);
                continue;
            }
            let size = size as usize;
            if size > MAX_STREAM {
                return Err(bad("PDB stream exceeds32MiB"));
            }
            let n = size.div_ceil(page_size);
            let raw = slice(&directory, at, n * 4)?;
            at += n * 4;
            let mut numbers = Vec::with_capacity(n);
            for j in 0..n {
                let number = word(raw, j * 4)?;
                page(number)?;
                numbers.push(number);
            }
            streams.push(Some(Stream {
                size,
                pages: numbers,
            }));
        }
        let msf = Self {
            bytes,
            page_size,
            streams,
        };
        for stream in [2, 4] {
            if let Some(data) = msf.stream(stream)? {
                validate_types(&data, cancel)?;
            }
        }
        Ok(msf)
    }
    pub fn stream_size(&self, index: usize) -> Option<usize> {
        self.streams.get(index)?.as_ref().map(|s| s.size)
    }
    pub fn stream(&self, index: usize) -> Result<Option<Vec<u8>>> {
        let Some(Some(stream)) = self.streams.get(index) else {
            return Ok(None);
        };
        let mut out = Vec::with_capacity(stream.size);
        for &number in &stream.pages {
            let n = (stream.size - out.len()).min(self.page_size);
            out.extend_from_slice(slice(self.bytes, number as usize * self.page_size, n)?);
        }
        Ok(Some(out))
    }
}
fn validate_types(data: &[u8], cancel: &dyn Fn() -> bool) -> Result<()> {
    if data.is_empty() {
        return Ok(());
    }
    let header = word(data, 4)? as usize;
    let begin = word(data, 8)?;
    let end = word(data, 12)?;
    let length = word(data, 16)? as usize;
    if header < 20
        || begin < 0x1000
        || end < begin
        || (end - begin) as usize > super::super::MAX_TYPES
    {
        return Err(bad("PDB type-index range exceeds its catalog bound"));
    }
    let records = slice(data, header, length)?;
    let mut at = 0;
    let mut count = 0;
    while at < records.len() {
        if cancel() {
            return Err(Error::new("cancelled", "PDB type validation cancelled"));
        }
        let length = u16::from_le_bytes(slice(records, at, 2)?.try_into().unwrap()) as usize;
        at += 2;
        let record = slice(records, at, length)?;
        at += length;
        let kind = u16::from_le_bytes(slice(record, 0, 2)?.try_into().unwrap());
        // Both TPI LF_ARGLIST and IPI LF_SUBSTR_LIST allocate from a u32 count.
        if matches!(kind, 0x1201 | 0x1604) {
            let n = word(record, 2)? as usize;
            if n > super::super::MAX_TYPES || n > (record.len() - 6) / 4 {
                return Err(bad("PDB type list count exceeds its record"));
            }
        }
        count += 1;
        if count > super::super::MAX_TYPES {
            return Err(bad("PDB type records exceed catalog bound"));
        }
    }
    if count != (end - begin) as usize {
        return Err(bad("PDB type-index count differs from its record stream"));
    }
    Ok(())
}

pub(super) struct Bounded<'a> {
    bytes: &'a [u8],
    requested: usize,
    cancel: &'a dyn Fn() -> bool,
}
impl std::fmt::Debug for Bounded<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BoundedPdbSource")
            .field("bytes", &self.bytes.len())
            .field("requested", &self.requested)
            .finish_non_exhaustive()
    }
}
impl<'a> Bounded<'a> {
    pub fn new(bytes: &'a [u8], cancel: &'a dyn Fn() -> bool) -> Self {
        Self {
            bytes,
            requested: 0,
            cancel,
        }
    }
}
#[derive(Debug)]
struct View {
    bytes: Vec<u8>,
}
impl pdb::SourceView<'_> for View {
    fn as_slice(&self) -> &[u8] {
        &self.bytes
    }
}
impl<'a> pdb::Source<'a> for Bounded<'a> {
    fn view(&mut self, slices: &[pdb::SourceSlice]) -> io::Result<Box<dyn pdb::SourceView<'a>>> {
        let invalid = || {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "PDB source view exceeds bounded input",
            )
        };
        if (self.cancel)() {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "PDB import cancelled",
            ));
        }
        if slices.len() > MAX_STREAMS {
            return Err(invalid());
        }
        let mut length = 0usize;
        for piece in slices {
            let at = usize::try_from(piece.offset).map_err(|_| invalid())?;
            if at
                .checked_add(piece.size)
                .is_none_or(|end| end > self.bytes.len())
            {
                return Err(invalid());
            }
            length = length
                .checked_add(piece.size)
                .filter(|n| *n <= MAX_STREAM)
                .ok_or_else(invalid)?;
        }
        self.requested = self
            .requested
            .checked_add(length)
            .filter(|n| *n <= MAX_VIEWS)
            .ok_or_else(invalid)?;
        let mut output = Vec::with_capacity(length);
        for piece in slices {
            let at = piece.offset as usize;
            output.extend_from_slice(&self.bytes[at..at + piece.size]);
        }
        Ok(Box::new(View { bytes: output }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn msf_with_type(record: &[u8]) -> Vec<u8> {
        let mut bytes = vec![0u8; 6 * 4096];
        bytes[..32].copy_from_slice(MAGIC);
        for (at, value) in [
            (32, 4096u32),
            (36, 1),
            (40, 6),
            (44, 20),
            (52, 3),
            (3 * 4096, 4),
            (4 * 4096, 3),
            (4 * 4096 + 4, u32::MAX),
            (4 * 4096 + 8, u32::MAX),
            (4 * 4096 + 12, (58 + record.len()) as u32),
            (4 * 4096 + 16, 5),
        ] {
            bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
        }
        let at = 5 * 4096;
        for (offset, value) in [
            (0, 20040203u32),
            (4, 56),
            (8, 0x1000),
            (12, 0x1001),
            (16, (2 + record.len()) as u32),
            (24, 4),
        ] {
            bytes[at + offset..at + offset + 4].copy_from_slice(&value.to_le_bytes());
        }
        bytes[at + 20..at + 24].fill(255);
        bytes[at + 56..at + 58].copy_from_slice(&(record.len() as u16).to_le_bytes());
        bytes[at + 58..at + 58 + record.len()].copy_from_slice(record);
        bytes
    }
    #[test]
    fn nested_argument_counts_are_rejected_by_the_hardened_reader() {
        use ::pdb::FallibleIterator;
        let bytes = msf_with_type(&[3, 0x12, 1, 0x12, 255, 255, 255, 255]);
        Msf::parse(&bytes, &|| false).unwrap();
        let mut reader = ::pdb::PDB::open(Bounded::new(&bytes, &|| false)).unwrap();
        let info = reader.type_information().unwrap();
        let mut iter = info.iter();
        assert!(iter.next().unwrap().unwrap().parse().is_err());
    }
    #[test]
    fn unknown_numeric_prefix_returns_error_in_debug_builds() {
        use ::pdb::FallibleIterator;
        let bytes = msf_with_type(&[2, 0x15, 0, 0, 255, 0x8f]);
        Msf::parse(&bytes, &|| false).unwrap();
        let mut reader = ::pdb::PDB::open(Bounded::new(&bytes, &|| false)).unwrap();
        let info = reader.type_information().unwrap();
        let mut iter = info.iter();
        assert!(iter.next().unwrap().unwrap().parse().is_err());
    }
    #[test]
    fn signed_char_numeric_leaf_preserves_negative_enumerators() {
        use ::pdb::FallibleIterator;
        let bytes = msf_with_type(&[2, 0x15, 0, 0, 0, 0x80, 255, b'n', 0]);
        Msf::parse(&bytes, &|| false).unwrap();
        let mut reader = ::pdb::PDB::open(Bounded::new(&bytes, &|| false)).unwrap();
        let info = reader.type_information().unwrap();
        let mut iter = info.iter();
        match iter.next().unwrap().unwrap().parse().unwrap() {
            ::pdb::TypeData::Enumerate(value) => assert_eq!(value.value.to_string(), "-1"),
            other => panic!("unexpected record {other:?}"),
        }
    }
    #[test]
    fn malicious_type_list_and_index_headers_fail_before_library_allocation() {
        let mut bytes = vec![0u8; 28];
        bytes[4..8].copy_from_slice(&20u32.to_le_bytes());
        bytes[8..12].copy_from_slice(&0x1000u32.to_le_bytes());
        bytes[12..16].copy_from_slice(&0x1001u32.to_le_bytes());
        bytes[16..20].copy_from_slice(&8u32.to_le_bytes());
        bytes[20..22].copy_from_slice(&6u16.to_le_bytes());
        bytes[22..24].copy_from_slice(&0x1201u16.to_le_bytes());
        bytes[24..28].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(
            validate_types(&bytes, &|| false).unwrap_err().code,
            "pdb_bounds"
        );
        bytes[24..28].copy_from_slice(&0u32.to_le_bytes());
        validate_types(&bytes, &|| false).unwrap();
        bytes[12..16].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(
            validate_types(&bytes, &|| false).unwrap_err().code,
            "pdb_bounds"
        );
    }
    #[test]
    fn source_views_check_all_ranges_and_cumulative_budget_before_allocating() {
        use pdb::Source;
        let bytes = [0u8; 16];
        let mut source = Bounded::new(&bytes, &|| false);
        assert!(source
            .view(&[pdb::SourceSlice {
                offset: 15,
                size: 2
            }])
            .is_err());
        assert!(source
            .view(&[pdb::SourceSlice {
                offset: u64::MAX,
                size: 1
            }])
            .is_err());
        source.requested = MAX_VIEWS;
        assert!(source
            .view(&[pdb::SourceSlice { offset: 0, size: 1 }])
            .is_err());
    }
}
