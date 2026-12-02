use super::{value, Input, PageArgs};
use clap::{Args, Subcommand};
use lithosphere_app::Inspection;
use lithosphere_engine::{data, parse_address, Address, Location, Result};
use serde_json::{json, Value};

#[derive(Args)]
pub struct At {
    #[arg(long, default_value = "file")]
    space: String,
    #[arg(long,default_value="0",value_parser=parse_address)]
    address: u64,
}
impl At {
    pub(super) fn location(&self) -> Location {
        Location {
            space: self.space.clone(),
            address: Address(self.address),
        }
    }
}
#[derive(Args)]
pub struct Range {
    #[command(flatten)]
    at: At,
    #[arg(long,default_value="16",value_parser=parse_address)]
    length: u64,
}
impl Range {
    fn range(&self) -> data::Range {
        data::Range {
            at: self.at.location(),
            length: self.length,
        }
    }
}
#[derive(Subcommand)]
pub enum Command {
    /// Compile real YARA-X rules; add --length to scan the selected bytes.
    Rules {
        #[command(flatten)]
        input: Input,
        #[command(flatten)]
        at: At,
        #[arg(long, value_parser=parse_address)]
        length: Option<u64>,
        #[arg(long)]
        rules: std::path::PathBuf,
        #[arg(long, default_value_t = 5000)]
        timeout_ms: u64,
        #[command(flatten)]
        page: PageArgs,
    },
    /// Evaluate a bounded JSON format description; every parsed field links to bytes.
    Parse {
        #[command(flatten)]
        input: Input,
        #[command(flatten)]
        at: At,
        #[arg(long,value_parser=parse_address)]
        length: u64,
        #[arg(long)]
        description: std::path::PathBuf,
        #[arg(long)]
        parent: Option<usize>,
        #[command(flatten)]
        page: PageArgs,
    },
    /// Typed JSON strategy over an explicit bounded range; matches link to bytes.
    Search {
        #[command(flatten)]
        input: Input,
        #[command(flatten)]
        at: At,
        #[arg(long,value_parser=parse_address)]
        length: u64,
        #[arg(long)]
        query: String,
        #[arg(long, default_value_t = 10000)]
        match_limit: usize,
        #[command(flatten)]
        page: PageArgs,
    },
    /// Original-file and mapped extents, including zero-fill.
    Maps {
        #[command(flatten)]
        input: Input,
        #[command(flatten)]
        page: PageArgs,
    },
    /// File aliases, mapped addresses and explicit gaps/reserved bytes.
    Translate {
        #[command(flatten)]
        input: Input,
        #[command(flatten)]
        at: At,
    },
    /// Exact numeric interpretations of1..16bytes; no inferred type claim.
    Inspect {
        #[command(flatten)]
        input: Input,
        #[command(flatten)]
        range: Range,
        #[arg(long,default_value="little",value_parser=["little","big"])]
        endian: String,
    },
    /// Address-linked entropy blocks and byte histogram over a bounded range.
    Statistics {
        #[command(flatten)]
        input: Input,
        #[command(flatten)]
        range: Range,
        #[arg(long,default_value="256",value_parser=parse_address)]
        block_bytes: u64,
    },
}
impl Command {
    pub(super) fn input(&self) -> &Input {
        match self {
            Self::Maps { input, .. }
            | Self::Rules { input, .. }
            | Self::Parse { input, .. }
            | Self::Search { input, .. }
            | Self::Translate { input, .. }
            | Self::Inspect { input, .. }
            | Self::Statistics { input, .. } => input,
        }
    }
}
pub fn execute(command: &Command, service: &Inspection) -> Result<Value> {
    let cancel =
        lithosphere_app::review::Cancellation::with_timeout(std::time::Duration::from_secs(10));
    match command {
        Command::Rules {
            at,
            length,
            rules,
            timeout_ms,
            page,
            ..
        } => {
            let bytes = super::project::read(rules, data::rules::MAX_SOURCE as u64)?;
            let source = std::str::from_utf8(&bytes)
                .map_err(|e| lithosphere_engine::Error::new("rules_compile", e.to_string()))?;
            let range = length.map(|length| data::Range {
                at: at.location(),
                length,
            });
            let report = service.data_rules(range.as_ref(), source, *timeout_ms, &cancel)?;
            lithosphere_app::data_rules::page(&report, &page.query())
        }
        Command::Parse {
            at,
            length,
            description,
            parent,
            page,
            ..
        } => {
            let bytes = super::project::read(description, 65536)?;
            let description = serde_json::from_slice::<data::pattern::Description>(&bytes)
                .map_err(|e| {
                    lithosphere_engine::Error::new("pattern_description", e.to_string())
                })?;
            let report = service.data_parse(
                &data::Range {
                    at: at.location(),
                    length: *length,
                },
                &description,
                &cancel,
            )?;
            value(lithosphere_app::data_review::pattern_page(
                &report,
                &page.query(),
                *parent,
            )?)
        }
        Command::Search {
            at,
            length,
            query,
            match_limit,
            page,
            ..
        } => {
            if query.len() > 16384 {
                return Err(lithosphere_engine::Error::new(
                    "search_query",
                    "query JSON exceeds16KiB",
                ));
            }
            let query = serde_json::from_str::<data::search::Query>(query)
                .map_err(|e| lithosphere_engine::Error::new("search_query", e.to_string()))?;
            let report = service.data_search(
                &[data::Range {
                    at: at.location(),
                    length: *length,
                }],
                &query,
                *match_limit,
                &cancel,
            )?;
            value(lithosphere_app::data_review::search_page(
                &report,
                &page.query(),
            )?)
        }
        Command::Maps { page, .. } => {
            let rows = service.data_mappings(&cancel)?;
            let q = page.query();
            let rows = rows.iter().filter(|r| {
                q.filter.as_ref().is_none_or(|f| {
                    format!(
                        "{} {} {}",
                        r.region.name, r.region.space, r.region.permissions
                    )
                    .to_lowercase()
                    .contains(&f.to_lowercase())
                })
            });
            Ok(json!({"page":lithosphere_app::page(rows,&q)?}))
        }
        Command::Translate { at, .. } => value(service.data_translate(&at.location(), &cancel)?),
        Command::Inspect { range, endian, .. } => value(service.data_inspect(
            &range.range(),
            if endian == "big" {
                data::Endian::Big
            } else {
                data::Endian::Little
            },
            &cancel,
        )?),
        Command::Statistics {
            range, block_bytes, ..
        } => value(service.data_statistics(&range.range(), *block_bytes, &cancel)?),
    }
}
