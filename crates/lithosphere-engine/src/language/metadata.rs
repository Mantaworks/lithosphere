//! Bounded mapped/file evidence for metadata readers, including applied fixups.
use super::*;
use crate::Address;
pub(super) struct Reader<'a> {
    pub image: &'a Image,
    pub cancel: &'a dyn Fn() -> bool,
    bytes: usize,
}
impl<'a> Reader<'a> {
    pub fn new(image: &'a Image, cancel: &'a dyn Fn() -> bool) -> Self {
        Self {
            image,
            cancel,
            bytes: 0,
        }
    }
    pub fn at(address: u64) -> Location {
        Location {
            space: "virtual".into(),
            address: Address(address),
        }
    }
    pub fn add(address: u64, offset: u64) -> Result<u64> {
        address
            .checked_add(offset)
            .ok_or_else(|| Error::new("language_layout", "metadata address overflows"))
    }
    pub fn bytes(
        &mut self,
        address: u64,
        length: usize,
        evidence: &mut Vec<Evidence>,
    ) -> Result<Vec<u8>> {
        check(self.cancel)?;
        self.bytes = self
            .bytes
            .checked_add(length)
            .filter(|v| *v <= 1024 * 1024)
            .ok_or_else(|| {
                Error::new(
                    "language_metadata_limit",
                    "metadata read budget1MiB reached",
                )
            })?;
        let at = Self::at(address);
        let (bytes, spans) = self
            .image
            .memory_bytes_with_cancel(&at, length, self.cancel)?;
        if spans.iter().any(|s| s.zero_fill || s.file_offset.is_none()) {
            return Err(Error::new(
                "language_layout",
                "metadata must have actual file-backed bytes",
            ));
        }
        evidence.push(Evidence {
            source: "mapped_metadata_bytes".into(),
            symbol_index: None,
            original_symbol: None,
            at: Some(at),
            hex: Some(crate::hex(&bytes)),
        });
        for span in spans {
            let offset = span.file_offset.unwrap();
            let raw = self.image.read_file(offset, span.length)?;
            evidence.push(Evidence {
                source: "file_bytes".into(),
                symbol_index: None,
                original_symbol: None,
                at: Some(Location {
                    space: "file".into(),
                    address: offset,
                }),
                hex: Some(raw.hex),
            });
        }
        Ok(bytes)
    }
    pub fn u32(&mut self, address: u64, e: &mut Vec<Evidence>) -> Result<u32> {
        Ok(u32::from_le_bytes(
            self.bytes(address, 4, e)?.try_into().unwrap(),
        ))
    }
    pub fn ptr(&mut self, address: u64, e: &mut Vec<Evidence>) -> Result<u64> {
        Ok(u64::from_le_bytes(
            self.bytes(address, 8, e)?.try_into().unwrap(),
        ))
    }
    /// Preserve an unresolved symbolic field without pretending it is a runtime pointer.
    pub fn raw(&mut self, address: u64, length: usize, e: &mut Vec<Evidence>) -> Result<Vec<u8>> {
        check(self.cancel)?;
        self.bytes = self
            .bytes
            .checked_add(length)
            .filter(|v| *v <= 1024 * 1024)
            .ok_or_else(|| {
                Error::new(
                    "language_metadata_limit",
                    "metadata read budget1MiB reached",
                )
            })?;
        let regions = self
            .image
            .regions
            .iter()
            .filter(|r| {
                r.space == "virtual"
                    && address >= r.start.0
                    && (address - r.start.0)
                        .checked_add(length as u64)
                        .is_some_and(|n| n <= r.file_size)
            })
            .collect::<Vec<_>>();
        if regions.len() != 1 {
            return Err(Error::new(
                "language_layout",
                "symbolic metadata needs one file-backed mapping",
            ));
        }
        let offset = Address(Self::add(
            regions[0].file_offset.0,
            address - regions[0].start.0,
        )?);
        let raw = self.image.read_file(offset, length)?;
        e.push(Evidence {
            source: "file_bytes".into(),
            symbol_index: None,
            original_symbol: None,
            at: Some(Location {
                space: "file".into(),
                address: offset,
            }),
            hex: Some(raw.hex.clone()),
        });
        crate::patch::bytes(&raw.hex)
    }
    pub fn relative(field: u64, offset: i32) -> Result<u64> {
        field
            .checked_add_signed(i64::from(offset))
            .ok_or_else(|| Error::new("language_layout", "relative metadata address overflows"))
    }
    pub fn string(&mut self, address: u64, e: &mut Vec<Evidence>) -> Result<String> {
        if address == 0 {
            return Err(Error::new(
                "language_layout",
                "required metadata string is null",
            ));
        }
        let mut value = vec![];
        for offset in 0..4096 {
            check(self.cancel)?;
            self.bytes = self
                .bytes
                .checked_add(1)
                .filter(|v| *v <= 1024 * 1024)
                .ok_or_else(|| {
                    Error::new(
                        "language_metadata_limit",
                        "metadata read budget1MiB reached",
                    )
                })?;
            let at = Self::at(Self::add(address, offset)?);
            let (b, spans) = self.image.memory_bytes_with_cancel(&at, 1, self.cancel)?;
            if spans.iter().any(|s| s.zero_fill || s.file_offset.is_none()) {
                return Err(Error::new(
                    "language_layout",
                    "metadata string is not file backed",
                ));
            }
            if b[0] == 0 {
                self.bytes(address, value.len() + 1, e)?;
                return String::from_utf8(value)
                    .map_err(|_| Error::new("language_layout", "metadata string is not UTF-8"));
            }
            value.push(b[0]);
        }
        Err(Error::new(
            "language_metadata_limit",
            "metadata string exceeds4095bytes",
        ))
    }
}
