//! Checked CodeView section offsets and OMAP source-to-image intervals. These
//! coordinates are distinct even when a binary has no post-link optimization.
use super::source::Msf;
use crate::{types::dwarf::DebugRange, Address, Error, Image, Location, Result};
const MAX_RECORDS: usize = 65536;
fn bad(message: &str) -> Error {
    Error::new("pdb_address_map", message)
}
fn word(data: &[u8], at: usize) -> Result<u32> {
    let end = at
        .checked_add(4)
        .ok_or_else(|| bad("debug header offset overflows"))?;
    Ok(u32::from_le_bytes(
        data.get(at..end)
            .ok_or_else(|| bad("debug header is truncated"))?
            .try_into()
            .unwrap(),
    ))
}
fn short(data: &[u8], at: usize) -> Result<u16> {
    let end = at
        .checked_add(2)
        .ok_or_else(|| bad("debug header offset overflows"))?;
    Ok(u16::from_le_bytes(
        data.get(at..end)
            .ok_or_else(|| bad("debug header is truncated"))?
            .try_into()
            .unwrap(),
    ))
}
#[derive(Debug, Clone)]
struct Section {
    rva: u32,
    size: u32,
}
#[derive(Debug)]
pub(super) struct Map {
    sections: Vec<Section>,
    omap: Option<Vec<(u32, u32)>>,
    steps: std::cell::Cell<usize>,
}
impl Map {
    pub fn parse(msf: &Msf<'_>) -> Result<Self> {
        let dbi = msf.stream(3)?.ok_or_else(|| bad("DBI stream is missing"))?;
        if dbi.len() < 64 {
            return Err(bad("DBI header is truncated"));
        }
        let mut at = 64usize;
        for offset in [24, 28, 32, 36, 40, 52] {
            at = at
                .checked_add(word(&dbi, offset)? as usize)
                .ok_or_else(|| bad("DBI substream sizes overflow"))?;
        }
        let optional = word(&dbi, 48)? as usize;
        let end = at
            .checked_add(optional)
            .ok_or_else(|| bad("DBI debug header overflows"))?;
        let header = dbi
            .get(at..end)
            .ok_or_else(|| bad("DBI debug header exceeds stream"))?;
        let stream = |index: usize| -> Result<Option<Vec<u8>>> {
            if (index + 1) * 2 > header.len() {
                return Ok(None);
            }
            let number = short(header, index * 2)?;
            if number == u16::MAX {
                return Ok(None);
            }
            msf.stream(number as usize)
        };
        let from = stream(4)?.filter(|bytes| !bytes.is_empty());
        let original = stream(10)?;
        let current = stream(5)?;
        let sections = if from.is_some() {
            original.ok_or_else(|| bad("OMAP requires original section headers"))?
        } else {
            current.ok_or_else(|| bad("PDB section headers are missing"))?
        };
        if sections.len() % 40 != 0 || sections.len() / 40 > MAX_RECORDS {
            return Err(bad("PDB section-header count/size is invalid"));
        }
        let mut output = vec![];
        for row in sections.chunks_exact(40) {
            let rva = word(row, 12)?;
            let size = word(row, 8)?.max(word(row, 16)?);
            rva.checked_add(size)
                .ok_or_else(|| bad("PDB section RVA range overflows"))?;
            output.push(Section { rva, size });
        }
        let omap = from
            .map(|raw| -> Result<Vec<(u32, u32)>> {
                if raw.len() % 8 != 0 || raw.len() / 8 > MAX_RECORDS {
                    return Err(bad("OMAP record count/size is invalid"));
                }
                let mut records = vec![];
                for row in raw.chunks_exact(8) {
                    let source = word(row, 0)?;
                    let target = word(row, 4)?;
                    if records.last().is_some_and(|(last, _)| source <= *last) {
                        return Err(bad("OMAP source addresses are not strictly ordered"));
                    }
                    records.push((source, target));
                }
                Ok(records)
            })
            .transpose()?;
        Ok(Self {
            sections: output,
            omap,
            steps: std::cell::Cell::new(0),
        })
    }
    fn original(&self, offset: ::pdb::PdbInternalSectionOffset, length: u32) -> Result<(u32, u32)> {
        let section = offset
            .section
            .checked_sub(1)
            .and_then(|i| self.sections.get(i as usize))
            .ok_or_else(|| bad("CodeView section ordinal is unavailable"))?;
        if offset
            .offset
            .checked_add(length)
            .is_none_or(|end| end > section.size)
        {
            return Err(bad("CodeView range exceeds its original section"));
        }
        let start = section
            .rva
            .checked_add(offset.offset)
            .ok_or_else(|| bad("CodeView RVA overflows"))?;
        let end = start
            .checked_add(length)
            .ok_or_else(|| bad("CodeView end RVA overflows"))?;
        Ok((start, end))
    }
    fn tick(&self) -> Result<()> {
        let next = self.steps.get() + 1;
        if next > MAX_RECORDS {
            return Err(Error::new(
                "pdb_limit",
                "PDB address translation exceeds65536 steps",
            ));
        }
        self.steps.set(next);
        Ok(())
    }
    fn translated(&self, start: u32, end: u32) -> Result<Vec<(u32, u32)>> {
        self.tick()?;
        let Some(table) = &self.omap else {
            return Ok(vec![(start, end)]);
        };
        let mut output = vec![];
        let mut at = start;
        let mut work = 0;
        while at < end {
            self.tick()?;
            work += 1;
            if work > MAX_RECORDS {
                return Err(bad("OMAP range work exceeds65536"));
            }
            let next = table.partition_point(|(source, _)| *source <= at);
            if next == 0 {
                let boundary = table.first().map_or(end, |r| r.0.min(end));
                if boundary <= at {
                    break;
                }
                at = boundary;
                continue;
            }
            let (source, target) = table[next - 1];
            let boundary = table.get(next).map_or(end, |r| r.0.min(end));
            if boundary <= at {
                return Err(bad("OMAP range cannot advance"));
            }
            if target != 0 {
                let begin = target
                    .checked_add(at - source)
                    .ok_or_else(|| bad("OMAP translated start overflows"))?;
                let finish = target
                    .checked_add(boundary - source)
                    .ok_or_else(|| bad("OMAP translated end overflows"))?;
                output.push((begin, finish));
            }
            at = boundary;
        }
        Ok(output)
    }
    pub fn ranges(
        &self,
        image: &Image,
        offset: ::pdb::PdbInternalSectionOffset,
        length: u32,
        executable: bool,
    ) -> Result<Vec<DebugRange>> {
        if length == 0 {
            return Ok(vec![]);
        }
        let (start, end) = self.original(offset, length)?;
        let base = image.info.load_base.unwrap_or_default().0;
        let mut result = vec![];
        for (start, end) in self.translated(start, end)? {
            let start = base
                .checked_add(start as u64)
                .ok_or_else(|| bad("image start address overflows"))?;
            let end = base
                .checked_add(end as u64)
                .ok_or_else(|| bad("image end address overflows"))?;
            if !image.regions.iter().any(|r| {
                r.space == "virtual"
                    && (!executable || r.permissions.contains('x'))
                    && start >= r.start.0
                    && r.end().is_ok_and(|limit| end <= limit)
            }) {
                return Err(bad("PDB mapped range leaves the selected image"));
            }
            result.push(DebugRange {
                start: Location {
                    space: "virtual".into(),
                    address: Address(start),
                },
                end: Address(end),
            });
        }
        Ok(result)
    }
    pub fn point(
        &self,
        image: &Image,
        offset: ::pdb::PdbInternalSectionOffset,
        executable: bool,
    ) -> Result<Option<Location>> {
        Ok(self
            .ranges(image, offset, 1, executable)?
            .into_iter()
            .next()
            .map(|r| r.start))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn omap_splits_and_eliminates_intervals_without_assuming_contiguity() {
        let map = Map {
            sections: vec![],
            steps: std::cell::Cell::new(0),
            omap: Some(vec![(100, 1000), (110, 0), (120, 2000), (130, 0)]),
        };
        assert_eq!(
            map.translated(105, 125).unwrap(),
            vec![(1005, 1010), (2000, 2005)]
        );
        assert!(map.translated(110, 120).unwrap().is_empty());
    }
    #[test]
    fn overflowing_and_unplaced_offsets_fail_explicitly() {
        let map = Map {
            steps: std::cell::Cell::new(0),
            sections: vec![Section { rva: 100, size: 20 }],
            omap: Some(vec![(100, u32::MAX - 2)]),
        };
        assert!(map.translated(100, 104).is_err());
        assert!(map
            .original(
                ::pdb::PdbInternalSectionOffset {
                    section: 0,
                    offset: 0
                },
                1
            )
            .is_err());
        assert!(map
            .original(
                ::pdb::PdbInternalSectionOffset {
                    section: 1,
                    offset: 19
                },
                2
            )
            .is_err());
    }
}
