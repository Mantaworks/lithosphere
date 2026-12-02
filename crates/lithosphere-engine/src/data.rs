//! Byte-linked data inspection; decoded values are interpretations, not type facts.
use crate::{Address, Error, Image, Location, ReadSpan, Region, Result};
use serde::{Deserialize, Serialize};
pub mod pattern;
pub mod rules;
pub mod search;

pub const MAX_RANGE_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_BLOCKS: u64 = 4096;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Range {
    pub at: Location,
    pub length: u64,
}
impl Range {
    pub fn end(&self) -> Result<Address> {
        self.at
            .address
            .0
            .checked_add(self.length)
            .map(Address)
            .ok_or_else(|| Error::new("range_overflow", "data range exceeds u64"))
    }
    pub fn bounded(&self, maximum: u64) -> Result<()> {
        self.end()?;
        if self.length == 0 || self.length > maximum {
            return Err(Error::new(
                "data_limit",
                format!("data range must contain1..{maximum} bytes"),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum Endian {
    Little,
    Big,
}

pub(crate) fn check(cancel: &dyn Fn() -> bool) -> Result<()> {
    if cancel() {
        Err(Error::new("cancelled", "data inspection cancelled"))
    } else {
        Ok(())
    }
}

/// File reads retain original bytes; mapped reads retain applied fixups/zero-fill.
pub fn read(
    image: &Image,
    range: &Range,
    cancel: &dyn Fn() -> bool,
) -> Result<(Vec<u8>, Vec<ReadSpan>)> {
    check(cancel)?;
    let end = range.end()?.0;
    let length = usize::try_from(range.length)
        .map_err(|_| Error::new("data_limit", "data range exceeds host index size"))?;
    image.validate_read_length(length)?;
    let result = if range.at.space == "file" {
        if end > image.bytes.len() as u64 {
            return Err(Error::new(
                "file_range",
                "data range exceeds actual file bytes",
            ));
        }
        (
            image.bytes[range.at.address.0 as usize..end as usize].to_vec(),
            vec![ReadSpan {
                location: range.at.clone(),
                length,
                file_offset: Some(range.at.address),
                zero_fill: false,
                fixup: None,
            }],
        )
    } else {
        image.memory_bytes_with_cancel(&range.at, length, cancel)?
    };
    check(cancel)?;
    Ok(result)
}

#[derive(Debug, Serialize)]
pub struct Mapping {
    pub region: Region,
    pub end: Address,
    pub file_end: Address,
    pub zero_fill_bytes: u64,
}
pub fn mappings(image: &Image, cancel: &dyn Fn() -> bool) -> Result<Vec<Mapping>> {
    let mut result = Vec::with_capacity(image.regions.len());
    for region in &image.regions {
        check(cancel)?;
        result.push(Mapping {
            region: region.clone(),
            end: Address(region.end()?),
            file_end: Address(
                region
                    .file_offset
                    .0
                    .checked_add(region.file_size)
                    .ok_or_else(|| Error::new("range_overflow", "file mapping overflows"))?,
            ),
            zero_fill_bytes: region.size - region.file_size,
        });
    }
    Ok(result)
}

#[derive(Debug, Serialize)]
pub struct MappingTarget {
    pub region: String,
    pub at: Location,
    pub file_offset: Option<Address>,
    pub contiguous_bytes: u64,
    pub zero_fill: bool,
    pub accessible: bool,
}
#[derive(Debug, Serialize)]
pub struct Translation {
    pub artifact_sha256: String,
    pub at: Location,
    pub status: &'static str,
    pub targets: Vec<MappingTarget>,
}
/// Return every alias of an original file byte; never choose one silently.
pub fn translate(image: &Image, at: &Location, cancel: &dyn Fn() -> bool) -> Result<Translation> {
    check(cancel)?;
    let mut targets = vec![];
    let file = at.space == "file";
    for region in &image.regions {
        check(cancel)?;
        let relative = if file {
            at.address
                .0
                .checked_sub(region.file_offset.0)
                .filter(|n| *n < region.file_size)
        } else if at.space == region.space {
            at.address
                .0
                .checked_sub(region.start.0)
                .filter(|n| *n < region.size)
        } else {
            None
        };
        let Some(relative) = relative else { continue };
        let backed = relative < region.file_size;
        targets.push(MappingTarget {
            region: region.name.clone(),
            at: Location {
                space: region.space.clone(),
                address: Address(
                    region.start.0.checked_add(relative).ok_or_else(|| {
                        Error::new("range_overflow", "translated address overflows")
                    })?,
                ),
            },
            file_offset: backed.then(|| Address(region.file_offset.0 + relative)),
            contiguous_bytes: if backed {
                region.file_size - relative
            } else {
                region.size - relative
            },
            zero_fill: !backed,
            accessible: region
                .permissions
                .chars()
                .any(|p| matches!(p, 'r' | 'w' | 'x')),
        });
    }
    let status = if file && at.address.0 >= image.info.file_size {
        "out_of_file"
    } else if targets.is_empty() {
        if file {
            "file_only"
        } else {
            "unmapped"
        }
    } else if targets.iter().all(|t| !t.accessible) {
        "reserved"
    } else if targets.len() > 1 {
        "aliases"
    } else if targets[0].zero_fill {
        "zero_fill"
    } else {
        "mapped"
    };
    Ok(Translation {
        artifact_sha256: image.info.artifact_sha256.clone(),
        at: at.clone(),
        status,
        targets,
    })
}

#[derive(Debug, Serialize)]
pub struct Number {
    pub kind: String,
    pub range: Range,
    pub bits: String,
    pub value: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub classification: Option<&'static str>,
}
#[derive(Debug, Serialize)]
pub struct Inspector {
    pub artifact_sha256: String,
    pub range: Range,
    pub endian: Endian,
    pub hex: String,
    pub spans: Vec<ReadSpan>,
    pub values: Vec<Number>,
    pub interpretation_only: bool,
}
fn unsigned(bytes: &[u8], endian: Endian) -> u128 {
    match endian {
        Endian::Little => bytes
            .iter()
            .rev()
            .fold(0, |value, b| (value << 8) | *b as u128),
        Endian::Big => bytes.iter().fold(0, |value, b| (value << 8) | *b as u128),
    }
}
pub fn inspect(
    image: &Image,
    range: &Range,
    endian: Endian,
    cancel: &dyn Fn() -> bool,
) -> Result<Inspector> {
    range.bounded(16)?;
    let (bytes, spans) = read(image, range, cancel)?;
    let mut values = vec![];
    for width in [8u32, 16, 24, 32, 48, 64, 128] {
        let count = width as usize / 8;
        if count > bytes.len() {
            continue;
        }
        let value = unsigned(&bytes[..count], endian);
        let signed = ((value << (128 - width)) as i128) >> (128 - width);
        let bits = format!("0x{value:0digits$x}", digits = count * 2);
        for (kind, value) in [
            (format!("u{width}"), value.to_string()),
            (format!("i{width}"), signed.to_string()),
        ] {
            values.push(Number {
                kind,
                range: Range {
                    at: range.at.clone(),
                    length: count as u64,
                },
                bits: bits.clone(),
                value,
                classification: None,
            });
        }
        if matches!(width, 32 | 64) {
            let f = if width == 32 {
                f32::from_bits(value as u32) as f64
            } else {
                f64::from_bits(value as u64)
            };
            let classification = if f.is_nan() {
                "nan"
            } else if f.is_infinite() {
                "infinity"
            } else if f == 0.0 {
                "zero"
            } else if width == 32 && f32::from_bits(value as u32).is_subnormal()
                || width == 64 && f.is_subnormal()
            {
                "subnormal"
            } else {
                "normal"
            };
            let text = if width == 32 {
                f32::from_bits(value as u32).to_string()
            } else {
                f.to_string()
            };
            values.push(Number {
                kind: format!("f{width}"),
                range: Range {
                    at: range.at.clone(),
                    length: count as u64,
                },
                bits,
                value: text,
                classification: Some(classification),
            });
        }
    }
    Ok(Inspector {
        artifact_sha256: image.info.artifact_sha256.clone(),
        range: range.clone(),
        endian,
        hex: crate::hex(&bytes),
        spans,
        values,
        interpretation_only: true,
    })
}

#[derive(Debug, Serialize)]
pub struct Block {
    pub range: Range,
    pub entropy: f64,
    pub unique_bytes: usize,
    pub printable_ascii_bytes: u64,
    pub zero_fill_bytes: u64,
    pub fixed_up_bytes: u64,
}
#[derive(Debug, Serialize)]
pub struct Statistics {
    pub artifact_sha256: String,
    pub range: Range,
    pub block_bytes: u64,
    pub histogram: Vec<u64>,
    pub entropy: f64,
    pub blocks: Vec<Block>,
    pub highest_block: usize,
    pub lowest_block: usize,
    pub interpretation_only: bool,
}
fn entropy(counts: &[u64], length: u64) -> f64 {
    counts
        .iter()
        .filter(|n| **n != 0)
        .map(|n| {
            let p = *n as f64 / length as f64;
            -p * p.log2()
        })
        .sum()
}
pub fn statistics(
    image: &Image,
    range: &Range,
    block_bytes: u64,
    cancel: &dyn Fn() -> bool,
) -> Result<Statistics> {
    check(cancel)?;
    range.bounded(MAX_RANGE_BYTES)?;
    if block_bytes == 0
        || block_bytes > 1024 * 1024
        || range.length.div_ceil(block_bytes) > MAX_BLOCKS
    {
        return Err(Error::new(
            "data_limit",
            "statistics require block size1..1048576 and at most4096 blocks",
        ));
    }
    let mut histogram = vec![0u64; 256];
    let mut blocks = vec![];
    let mut cursor = 0;
    let chunk_limit = image.limits.max_read_bytes.min(65536) as u64;
    if chunk_limit == 0 {
        return Err(Error::new(
            "read_limit",
            "statistics need a nonzero image read budget",
        ));
    }
    while cursor < range.length {
        check(cancel)?;
        let length = block_bytes.min(range.length - cursor);
        let at = Location {
            space: range.at.space.clone(),
            address: Address(range.at.address.0 + cursor),
        };
        let mut counts = [0u64; 256];
        let mut zero_fill_bytes = 0;
        let mut fixed_up_bytes = 0;
        let mut printable_ascii_bytes = 0;
        let mut offset = 0;
        while offset < length {
            let n = chunk_limit.min(length - offset);
            let (data, spans) = read(
                image,
                &Range {
                    at: Location {
                        space: at.space.clone(),
                        address: Address(at.address.0 + offset),
                    },
                    length: n,
                },
                cancel,
            )?;
            for (i, byte) in data.iter().enumerate() {
                if i % 4096 == 0 {
                    check(cancel)?;
                }
                counts[*byte as usize] += 1;
                if matches!(byte, 0x20..=0x7e) {
                    printable_ascii_bytes += 1;
                }
            }
            for span in spans {
                if span.zero_fill {
                    zero_fill_bytes += span.length as u64;
                }
                if span.fixup.is_some() {
                    fixed_up_bytes += span.length as u64;
                }
            }
            offset += n;
        }
        for (total, count) in histogram.iter_mut().zip(counts) {
            *total += count;
        }
        blocks.push(Block {
            range: Range { at, length },
            entropy: entropy(&counts, length),
            unique_bytes: counts.iter().filter(|n| **n > 0).count(),
            printable_ascii_bytes,
            zero_fill_bytes,
            fixed_up_bytes,
        });
        cursor += length;
    }
    let mut highest_block = 0;
    let mut lowest_block = 0;
    for (i, b) in blocks.iter().enumerate() {
        if b.entropy > blocks[highest_block].entropy {
            highest_block = i;
        }
        if b.entropy < blocks[lowest_block].entropy {
            lowest_block = i;
        }
    }
    check(cancel)?;
    Ok(Statistics {
        artifact_sha256: image.info.artifact_sha256.clone(),
        range: range.clone(),
        block_bytes,
        entropy: entropy(&histogram, range.length),
        histogram,
        blocks,
        highest_block,
        lowest_block,
        interpretation_only: true,
    })
}
