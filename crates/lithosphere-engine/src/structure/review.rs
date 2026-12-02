use super::{review_conditions::comparison, MappedLine, Statement};
use crate::{
    architecture::Architecture,
    high::Value,
    ir::{Binary, Register, Unary},
    memory::{Effect, Kind},
    ssa::{Function, Terminator},
    Address, Image, Location, Result,
};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Default)]
struct SavedFrame {
    stores: BTreeSet<usize>,
    loads: BTreeSet<usize>,
    locations: Vec<Location>,
}

fn boolean_mask(function: &Function, aliases: &[usize], id: usize) -> Option<(usize, usize)> {
    let Value::Binary {
        op: Binary::And,
        mut left,
        right,
    } = function.nodes[aliases[id]].value
    else {
        return None;
    };
    let Value::Constant { .. } = function.nodes[aliases[right]].value else {
        return None;
    };
    if let Value::Unary {
        op: Unary::Truncate,
        input,
    } = function.nodes[aliases[left]].value
    {
        // The typed constant mask excludes every bit removed by this cast.
        if function.nodes[aliases[right]].width == function.nodes[aliases[left]].width {
            left = input;
        }
    }
    Some((left, right))
}

fn truncated_argument(function: &Function, aliases: &[usize], id: usize) -> Option<usize> {
    let Value::Unary {
        op: Unary::Truncate,
        input,
    } = function.nodes[aliases[id]].value
    else {
        return None;
    };
    matches!(function.nodes[aliases[input]].value, Value::EntryRegister { register }
        if function.architecture.arguments().contains(&register))
    .then_some(input)
}

fn entry_sp_offset(function: &Function, aliases: &[usize], id: usize, depth: usize) -> Option<i64> {
    if depth == 0 {
        return None;
    }
    match function.nodes[aliases[id]].value {
        Value::EntryRegister {
            register: Register::Sp,
        } => Some(0),
        Value::Binary {
            op: Binary::Add | Binary::Sub,
            left,
            right,
        } => {
            let Value::Constant { value } = function.nodes[aliases[right]].value else {
                return None;
            };
            let base = entry_sp_offset(function, aliases, left, depth - 1)?;
            if matches!(
                function.nodes[aliases[id]].value,
                Value::Binary {
                    op: Binary::Add,
                    ..
                }
            ) {
                base.checked_add(value.0 as i64)
            } else {
                base.checked_sub(value.0 as i64)
            }
        }
        _ => None,
    }
}

fn saved_frame(function: &Function, aliases: &[usize]) -> SavedFrame {
    let mut result = SavedFrame::default();
    let (Some(frame), Some(memory)) = (&function.stack_frame, &function.memory) else {
        return result;
    };
    for slot in &frame.slots {
        let (Some(saved), [write]) = (slot.saved_register_pattern, slot.writes.as_slice()) else {
            continue;
        };
        let Some(store) = memory
            .versions
            .iter()
            .find(|v| matches!(&v.effect, Kind::Store { source, .. } if source == write))
        else {
            continue;
        };
        let Ok(offset) = slot.offset.parse::<i64>() else {
            continue;
        };
        if offset >= 0 || slot.width != 64 {
            continue;
        }
        for returned in function.return_states.iter().flatten() {
            let id = aliases[returned.registers[&saved]];
            let Value::Load { address, .. } = function.nodes[id].value else {
                continue;
            };
            if function.nodes[id].width != slot.width
                || entry_sp_offset(function, aliases, address, 20) != Some(offset)
            {
                continue;
            }
            if result.stores.insert(store.id) {
                result.locations.push(write.location.clone());
            }
            if result.loads.insert(id) {
                result.locations.extend(
                    function.nodes[id]
                        .sources
                        .iter()
                        .map(|s| s.location.clone()),
                );
            }
        }
    }
    result
}

#[derive(Default)]
pub struct ReviewTypes<'a> {
    pub return_registers: Option<(Register, Register)>,
    pub single_result: bool,
    pub aggregate: Option<&'a AggregateResult>,
    pub parameter_names: &'a [Option<String>],
}

#[derive(Debug)]
pub struct AggregateResult {
    pub name: String,
    pub fields: Vec<AggregateField>,
}

#[derive(Debug)]
pub struct AggregateField {
    pub name: String,
    pub register: Register,
    pub offset: u8,
    pub width: u8,
    pub signed: bool,
}

pub fn has_image_dispatch(function: &Function) -> bool {
    function.architecture == Architecture::Aarch64
        && function.graph.tail_transfers.is_empty()
        && function.memory.as_ref().is_some_and(|memory| {
            !memory
                .versions
                .iter()
                .any(|v| matches!(v.effect, Kind::Call { .. }))
        })
        && function
            .graph
            .control_image_evidence
            .as_ref()
            .is_some_and(|e| !e.reads.is_empty())
        && function
            .terminators
            .iter()
            .any(|t| matches!(t, Terminator::Dispatch { .. }))
}

pub fn has_x86_leaf_return(function: &Function) -> bool {
    function.machine_state
        && !function.calls
        && matches!(
            crate::abi::Profile::from_name(function.abi),
            Ok(crate::abi::Profile::DarwinX86_64 | crate::abi::Profile::SysvX86_64)
        )
        && function.graph.tail_transfers.is_empty()
        && function.return_states.iter().any(Option::is_some)
}

fn indexed_data_symbols<'a>(
    function: &Function,
    aliases: &[usize],
    image: &'a Image,
) -> BTreeMap<usize, (&'a str, usize)> {
    let mut accesses = BTreeMap::<Address, Vec<(usize, usize)>>::new();
    for node in &function.nodes {
        let Value::Load { address, .. } = node.value else {
            continue;
        };
        let address = aliases[address];
        let Value::Binary {
            op: Binary::Add,
            left,
            right,
        } = function.nodes[address].value
        else {
            continue;
        };
        for (base, index) in [(left, right), (right, left)] {
            if let Value::Constant { value } = function.nodes[aliases[base]].value {
                accesses.entry(value).or_default().push((address, index));
                break;
            }
        }
    }
    if accesses.is_empty() {
        return BTreeMap::new();
    }
    let mut result = BTreeMap::new();
    for symbol in &image.symbols {
        let Some(at) = &symbol.location else {
            continue;
        };
        if symbol.undefined || symbol.kind != "data" || at.space != function.entry.space {
            continue;
        }
        if let Some(uses) = accesses.get(&at.address) {
            for &(address, index) in uses {
                result
                    .entry(address)
                    .or_insert((symbol.name.as_str(), index));
            }
        }
    }
    result
}

/// Render the verified structure and its visible data flow as review pseudocode.
pub fn compact_program_lines(
    function: &Function,
    names: &BTreeMap<Address, &str>,
    image: &Image,
    mut types: ReviewTypes<'_>,
) -> Result<Option<Vec<MappedLine>>> {
    let versions = function
        .memory
        .as_ref()
        .map_or(&[][..], |memory| memory.versions.as_slice());
    let scalar_result = !function.machine_state && !function.calls;
    let image_dispatch = has_image_dispatch(function);
    let x86_leaf = has_x86_leaf_return(function);
    if !(scalar_result
        || x86_leaf
        || function.calls && function.architecture == Architecture::Aarch64
        || function.machine_state
            && (types.return_registers.is_some() || image_dispatch)
            && !function.calls)
        || versions
            .iter()
            .any(|v| matches!(v.effect, Kind::Context { .. }))
        || function.nodes.iter().any(|node| match node.value {
            Value::Argument { .. }
            | Value::EntryRegister { .. }
            | Value::CallRegister { .. }
            | Value::Load { .. }
            | Value::Phi { .. }
            | Value::Constant { .. }
            | Value::Binary { .. }
            | Value::Unary { .. }
            | Value::Select { .. } => false,
            _ => true,
        })
    {
        return Ok(None);
    }
    let result_registers = types.return_registers.unwrap_or(if x86_leaf {
        (Register::Rax, Register::Rdx)
    } else {
        (Register::X0, Register::X1)
    });
    types.aggregate = types.aggregate.filter(|aggregate| {
        !aggregate.fields.is_empty()
            && aggregate.fields.iter().all(|field| {
                (field.register == result_registers.0 || field.register == result_registers.1)
                    && field.width != 0
                    && u16::from(field.width) + u16::from(field.offset) <= 64
            })
    });
    let show_registers =
        (image_dispatch || x86_leaf) && types.return_registers.is_none() && !types.single_result;
    super::verify(function, &function.structure)?;
    let direct = super::review_calls::named_direct_calls(function, image, names);
    let preserved = crate::abi::Profile::from_name(function.abi)?.preserved();
    let mut aliases = Vec::with_capacity(function.nodes.len());
    for node in &function.nodes {
        let alias = match node.value {
            Value::CallRegister { version, register }
                if direct.contains_key(&version) && preserved.contains(&register) =>
            {
                let Kind::Call { ref registers, .. } = versions[version].effect else {
                    unreachable!()
                };
                aliases
                    .get(registers[&register])
                    .copied()
                    .unwrap_or(node.id)
            }
            _ => node.id,
        };
        aliases.push(alias);
    }
    let nonreturning = super::review_calls::nonreturning_calls(function, image, names, &direct);
    let terminal_calls = nonreturning
        .keys()
        .filter_map(|&version| {
            let record = &versions[version];
            let block = record.block?;
            let Kind::Call { source, .. } = &record.effect else {
                return None;
            };
            let last = *function.graph.blocks[block].instructions.last()?;
            (function.instruction_locations[last] == source.location).then_some(block)
        })
        .collect();
    let statements = super::review_structure(function, &terminal_calls)?;
    let frame = saved_frame(function, &aliases);
    let incoming = function.architecture.arguments().iter().copied().take(4);
    let mut work = Vec::new();
    for version in versions {
        match &version.effect {
            Kind::Call {
                target, registers, ..
            } => {
                work.push(*target);
                work.extend(incoming.clone().map(|r| registers[&r]));
            }
            Kind::Store { address, value, .. } if !frame.stores.contains(&version.id) => {
                work.extend([*address, *value])
            }
            _ => {}
        }
    }
    work.extend(function.nodes.iter().filter_map(|n| {
        (matches!(n.value, Value::Load { .. }) && !frame.loads.contains(&n.id)).then_some(n.id)
    }));
    let linked_tail_blocks: BTreeSet<_> = function
        .graph
        .blocks
        .iter()
        .filter(|block| {
            let location = block
                .instructions
                .last()
                .map(|&i| &function.instruction_locations[i]);
            function.graph.tail_transfers.iter().any(|p| {
                Some(&p.source) == location
                    && p.targets.len() == 1
                    && matches!(
                        p.targets[0].authority,
                        crate::transfer::Authority::LinkedImport { .. }
                    )
            })
        })
        .map(|b| b.id)
        .collect();
    for (block, (term, returned)) in function
        .terminators
        .iter()
        .zip(&function.return_states)
        .enumerate()
    {
        match term {
            Terminator::Branch { condition, .. } => {
                if let Some(predicate) = comparison(function, &aliases, *condition) {
                    for operand in [predicate.left, predicate.right] {
                        if let Some((value, mask)) = boolean_mask(function, &aliases, operand) {
                            work.extend([value, mask]);
                        } else {
                            work.push(if image_dispatch {
                                truncated_argument(function, &aliases, operand).unwrap_or(operand)
                            } else {
                                operand
                            });
                        }
                    }
                } else {
                    work.push(*condition);
                }
            }
            Terminator::Dispatch { value, .. } => work.push(*value),
            Terminator::Return { value } if scalar_result => work.push(*value),
            Terminator::TailTransfer { state, .. } => {
                work.push(state.target);
                if linked_tail_blocks.contains(&block) {
                    work.extend(incoming.clone().map(|r| state.registers[&r]));
                }
            }
            _ => {}
        }
        if let Some(state) = returned {
            if !frame.loads.contains(&state.target) {
                work.push(state.target);
            }
            work.push(state.registers[&result_registers.0]);
            if !types.single_result {
                work.push(state.registers[&result_registers.1]);
            }
        }
    }
    let mut needed = BTreeSet::new();
    while let Some(id) = work.pop() {
        let id = aliases[id];
        if needed.insert(id) {
            work.extend(function.nodes[id].value.inputs());
        }
    }
    let mut labels = BTreeSet::new();
    super::scan(
        &statements,
        &mut Vec::new(),
        &mut BTreeSet::new(),
        &mut labels,
    );
    let mut view = Review {
        function,
        names,
        indexed_data: indexed_data_symbols(function, &aliases, image),
        needed,
        labels,
        aliases,
        frame,
        nonreturning,
        terminal_calls,
        result_registers,
        types,
        show_registers,
        image_dispatch,
        linked_tail_blocks,
        lines: Vec::new(),
    };
    let title = if scalar_result {
        let name = names.get(&function.entry.address).map_or_else(
            || format!("function_{:x}", function.entry.address.0),
            |name| {
                if name
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
                    && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                {
                    (*name).to_owned()
                } else {
                    format!("{name:?}")
                }
            },
        );
        let parameters = function
            .parameters
            .iter()
            .map(|p| format!("u{} {}", p.width, view.argument_name(p.index)))
            .collect::<Vec<_>>()
            .join(", ");
        format!("u{} {name}({parameters})", function.return_width)
    } else {
        view.target(function.entry.address)
    };
    view.line(0, format!("{title} {{"), vec![function.entry.clone()]);
    if let Some((expression, locations)) =
        super::review_expr::render_return(function, |index| view.argument_name(index))
    {
        view.line(1, format!("return {expression};"), locations);
        view.line(0, "}", vec![]);
        return Ok(Some(view.lines));
    }
    if function.calls && !image_dispatch {
        view.line(1, "// Direct named calls follow the platform ABI. Calls show x0–x3 plus any other inputs in the SSA.", vec![]);
    }
    if x86_leaf {
        view.line(
            1,
            "// Integer return registers shown. Full register state is in the SSA.",
            vec![],
        );
    }
    if !view.frame.locations.is_empty() {
        view.line(
            1,
            "// Frame saves and restores grouped here.",
            view.frame.locations.clone(),
        );
    }
    for node in &function.nodes {
        if function.value_blocks[node.id].is_none() {
            view.definition(node.id, 1);
        }
    }
    view.body(&statements, 1);
    view.line(0, "}", vec![]);
    Ok(Some(view.lines))
}

struct Review<'a> {
    function: &'a Function,
    names: &'a BTreeMap<Address, &'a str>,
    indexed_data: BTreeMap<usize, (&'a str, usize)>,
    needed: BTreeSet<usize>,
    labels: BTreeSet<usize>,
    aliases: Vec<usize>,
    frame: SavedFrame,
    nonreturning: BTreeMap<usize, Vec<Location>>,
    terminal_calls: BTreeSet<usize>,
    result_registers: (Register, Register),
    types: ReviewTypes<'a>,
    show_registers: bool,
    image_dispatch: bool,
    linked_tail_blocks: BTreeSet<usize>,
    lines: Vec<MappedLine>,
}

impl Review<'_> {
    fn line(&mut self, depth: usize, text: impl AsRef<str>, locations: Vec<Location>) {
        self.lines.push(MappedLine {
            text: format!("{}{text}", "    ".repeat(depth), text = text.as_ref()),
            locations,
        });
    }

    fn block_end(&self, block: usize) -> Vec<Location> {
        let index = *self.function.graph.blocks[block]
            .instructions
            .last()
            .unwrap();
        vec![self.function.instruction_locations[index].clone()]
    }

    fn target(&self, address: Address) -> String {
        self.names.get(&address).map_or_else(
            || address.to_string(),
            |name| format!("{name:?} @ {address}"),
        )
    }

    fn argument_name(&self, index: usize) -> String {
        self.types
            .parameter_names
            .get(index)
            .and_then(|name| name.clone())
            .unwrap_or_else(|| format!("arg{index}"))
    }

    fn name(&self, id: usize) -> String {
        let id = self.aliases[id];
        match self.function.nodes[id].value {
            Value::Argument { index } => self.argument_name(index),
            Value::EntryRegister { register } => self
                .function
                .architecture
                .arguments()
                .iter()
                .position(|&r| r == register)
                .map_or_else(
                    || format!("entry.{register:?}").to_ascii_lowercase(),
                    |index| self.argument_name(index),
                ),
            Value::CallRegister { version, register } => {
                format!("call_{version}.{register:?}").to_ascii_lowercase()
            }
            Value::Constant { value } => value.to_string(),
            _ => format!("v{id}"),
        }
    }

    fn with_inline_constants(
        &self,
        mut locations: Vec<Location>,
        ids: impl IntoIterator<Item = usize>,
    ) -> Vec<Location> {
        for id in ids {
            let node = &self.function.nodes[self.aliases[id]];
            if matches!(node.value, Value::Constant { .. }) {
                for source in &node.sources {
                    if !locations.contains(&source.location) {
                        locations.push(source.location.clone());
                    }
                }
            }
        }
        locations
    }

    fn condition(&self, id: usize, invert: bool) -> String {
        let Some(predicate) = comparison(self.function, &self.aliases, id) else {
            let value = self.name(id);
            return if invert { format!("!{value}") } else { value };
        };
        let term = |id| {
            if let Some((value, mask)) = boolean_mask(self.function, &self.aliases, id) {
                format!("({} & {})", self.name(value), self.name(mask))
            } else {
                self.name(id)
            }
        };
        let operator = predicate.relation.operator(predicate.inverted ^ invert);
        let operand = |id: usize| {
            let width = self.function.nodes[self.aliases[id]].width;
            let signed = predicate.relation.is_signed();
            if self.image_dispatch {
                if let Some(input) = truncated_argument(self.function, &self.aliases, id) {
                    return format!(
                        "{}{width}({})",
                        if signed { 'i' } else { 'u' },
                        self.name(input)
                    );
                }
            }
            let value = term(id);
            if signed {
                format!("i{width}({value})")
            } else {
                value
            }
        };
        format!(
            "{} {operator} {}",
            operand(predicate.left),
            operand(predicate.right)
        )
    }

    fn field_value(&self, field: &AggregateField, id: usize) -> String {
        let mask = u64::MAX >> (64 - field.width);
        if let Value::Constant { value } = self.function.nodes[self.aliases[id]].value {
            let bits = (value.0 >> field.offset) & mask;
            return if field.signed {
                let shift = 64 - field.width;
                format!("{}", ((bits << shift) as i64) >> shift)
            } else if field.width < 64 || bits <= u64::from(u32::MAX) {
                bits.to_string()
            } else {
                Address(bits).to_string()
            };
        }
        let word = self.name(id);
        let value = if field.offset == 0 {
            word
        } else {
            format!("{word} >> {}", field.offset)
        };
        format!(
            "{}{width}({value})",
            if field.signed { 'i' } else { 'u' },
            width = field.width
        )
    }

    fn edge_values(&self, from: Option<usize>, to: usize) -> Vec<(usize, usize)> {
        self.function
            .nodes
            .iter()
            .filter_map(|node| {
                let Value::Phi {
                    block, ref inputs, ..
                } = node.value
                else {
                    return None;
                };
                if block != to || !self.needed.contains(&node.id) {
                    return None;
                }
                let input = inputs.iter().find(|input| input.predecessor == from)?;
                Some((node.id, self.aliases[input.value]))
            })
            .collect()
    }

    fn edge_line(&mut self, values: &[(usize, usize)], depth: usize, locations: Vec<Location>) {
        if values.is_empty() {
            return;
        }
        let destinations = values
            .iter()
            .map(|&(id, _)| self.name(id))
            .collect::<Vec<_>>()
            .join(", ");
        let inputs = values
            .iter()
            .map(|&(_, id)| self.name(id))
            .collect::<Vec<_>>()
            .join(", ");
        let locations = self.with_inline_constants(locations, values.iter().map(|&(_, id)| id));
        self.line(depth, format!("({destinations}) = ({inputs});"), locations);
    }

    fn goto_without_assignments(&self, body: &[Statement]) -> Option<usize> {
        match body {
            [Statement::Goto { target }] => Some(*target),
            [Statement::Edge { from, to }, Statement::Goto { target }]
                if to == target && self.edge_values(*from, *to).is_empty() =>
            {
                Some(*target)
            }
            _ => None,
        }
    }

    fn definition(&mut self, id: usize, depth: usize) {
        if !self.needed.contains(&id) {
            return;
        }
        let node = &self.function.nodes[id];
        let value = match node.value {
            Value::Load { address, .. } => format!("load{}({})", node.width, self.name(address)),
            Value::Unary { op, input } => {
                let input = self.name(input);
                match op {
                    Unary::Not if node.width == 1 => format!("!{input}"),
                    Unary::Not => format!("~{input}"),
                    Unary::Truncate | Unary::ZeroExtend => format!("u{}({input})", node.width),
                    Unary::SignExtend => format!("sign_extend{}({input})", node.width),
                    _ => format!("{op:?}({input})"),
                }
            }
            Value::Binary { .. } if self.indexed_data.contains_key(&id) => {
                let (symbol, index) = self.indexed_data[&id];
                format!("address_of({symbol:?}) + {}", self.name(index))
            }
            Value::Binary { op, left, right } => {
                let left = self.name(left);
                let right = self.name(right);
                match op {
                    Binary::Add => format!("{left} + {right}"),
                    Binary::Sub => format!("{left} - {right}"),
                    Binary::Mul => format!("{left} * {right}"),
                    Binary::And => format!("{left} & {right}"),
                    Binary::Or => format!("{left} | {right}"),
                    Binary::Xor => format!("{left} ^ {right}"),
                    Binary::Shl => format!("{left} << {right}"),
                    Binary::Shr => format!("{left} >> {right}"),
                    Binary::Eq => format!("{left} == {right}"),
                    _ => format!("{op:?}({left}, {right})"),
                }
            }
            Value::Select {
                condition,
                when_true,
                when_false,
            } => format!(
                "{} ? {} : {}",
                self.name(condition),
                self.name(when_true),
                self.name(when_false)
            ),
            _ => return,
        };
        let locations = node.sources.iter().map(|s| s.location.clone()).collect();
        let locations = self.with_inline_constants(locations, node.value.inputs());
        self.line(
            depth,
            format!("u{} v{id} = {value};", node.width),
            locations,
        );
    }

    fn body(&mut self, statements: &[Statement], depth: usize) {
        let function = self.function;
        let versions = function
            .memory
            .as_ref()
            .map_or(&[][..], |memory| memory.versions.as_slice());
        for statement in statements {
            match statement {
                Statement::Block { block } => {
                    if self.labels.contains(block) {
                        self.line(
                            depth,
                            format!("block_{block}:"),
                            vec![function.graph.blocks[*block].start.clone()],
                        );
                    }
                    for effect in &function.effects[*block] {
                        match *effect {
                            Effect::Value { id } => self.definition(id, depth),
                            Effect::Store { version } => {
                                if self.frame.stores.contains(&version) {
                                    continue;
                                }
                                if let Kind::Store {
                                    address,
                                    width,
                                    value,
                                    source,
                                    ..
                                } = &versions[version].effect
                                {
                                    self.line(
                                        depth,
                                        format!(
                                            "store{width}({}, {});",
                                            self.name(*address),
                                            self.name(*value)
                                        ),
                                        vec![source.location.clone()],
                                    );
                                }
                            }
                            Effect::Call { version } => {
                                if let Kind::Call {
                                    target,
                                    registers,
                                    source,
                                    ..
                                } = &versions[version].effect
                                {
                                    let target = match function.nodes[*target].value {
                                        Value::Constant { value } => self.target(value),
                                        _ => self.name(*target),
                                    };
                                    let inputs = function
                                        .architecture
                                        .arguments()
                                        .iter()
                                        .copied()
                                        .take(4)
                                        .map(|r| {
                                            format!(
                                                "{}={}",
                                                format!("{r:?}").to_ascii_lowercase(),
                                                self.name(registers[&r])
                                            )
                                        })
                                        .collect::<Vec<_>>()
                                        .join(", ");
                                    let returns = function.nodes.iter().any(|n| {
                                        self.needed.contains(&n.id) && matches!(n.value, Value::CallRegister { version: call, .. } if call == version)
                                    });
                                    let mut locations = vec![source.location.clone()];
                                    let output = if let Some(proof) =
                                        self.nonreturning.get(&version)
                                    {
                                        locations.extend(proof.iter().cloned());
                                        format!("call {target} ({inputs}, ...); // terminates via __assert_rtn")
                                    } else if returns {
                                        format!("call_{version} = call {target} ({inputs}, ...);")
                                    } else {
                                        format!("call {target} ({inputs}, ...);")
                                    };
                                    self.line(depth, output, locations);
                                }
                            }
                            Effect::Context { .. } => {
                                unreachable!("filtered by review support check")
                            }
                        }
                    }
                }
                Statement::Edge { from, to } => {
                    let locations = from.map_or_else(
                        || vec![function.entry.clone()],
                        |block| self.block_end(block),
                    );
                    self.edge_line(&self.edge_values(*from, *to), depth, locations);
                }
                Statement::If {
                    block,
                    condition,
                    then_body,
                    else_body,
                } => {
                    if self.image_dispatch {
                        if let (Some(taken), Some(fallthrough)) = (
                            self.goto_without_assignments(then_body),
                            self.goto_without_assignments(else_body),
                        ) {
                            self.line(
                                depth,
                                format!(
                                    "if ({}) goto block_{taken};",
                                    self.condition(*condition, false)
                                ),
                                self.block_end(*block),
                            );
                            self.line(
                                depth,
                                format!("goto block_{fallthrough};"),
                                self.block_end(*block),
                            );
                            continue;
                        }
                    }
                    let mut first = then_body.as_slice();
                    let mut second = else_body.as_slice();
                    let common = match (first.split_last(), second.split_last()) {
                        (
                            Some((Statement::Edge { from: Some(a), to }, left)),
                            Some((
                                Statement::Edge {
                                    from: Some(b),
                                    to: target,
                                },
                                right,
                            )),
                        ) if to == target => {
                            let values = self.edge_values(Some(*a), *to);
                            if !values.is_empty() && values == self.edge_values(Some(*b), *to) {
                                first = left;
                                second = right;
                                let locations = [self.block_end(*a), self.block_end(*b)].concat();
                                Some((values, locations))
                            } else {
                                None
                            }
                        }
                        _ => None,
                    };
                    let invert = first.is_empty() && !second.is_empty();
                    if invert {
                        std::mem::swap(&mut first, &mut second);
                    }
                    if !first.is_empty() || !second.is_empty() {
                        self.line(
                            depth,
                            format!("if ({}) {{", self.condition(*condition, invert)),
                            self.block_end(*block),
                        );
                        self.body(first, depth + 1);
                        if !second.is_empty()
                            && common.is_none()
                            && first.last().is_some_and(|statement| match statement {
                                Statement::Return { .. } | Statement::TailTransfer { .. } => true,
                                Statement::Block { block } => self.terminal_calls.contains(block),
                                _ => false,
                            })
                        {
                            self.line(depth, "}", vec![]);
                            self.body(second, depth);
                            continue;
                        }
                        if !second.is_empty() {
                            self.line(depth, "} else {", vec![]);
                            self.body(second, depth + 1);
                        }
                        self.line(depth, "}", vec![]);
                    }
                    if let Some((values, locations)) = common {
                        self.edge_line(&values, depth, locations);
                    }
                }
                Statement::Loop { header, body } => {
                    self.line(
                        depth,
                        "while (true) {",
                        vec![function.graph.blocks[*header].start.clone()],
                    );
                    self.body(body, depth + 1);
                    self.line(depth, "}", vec![]);
                }
                Statement::Dispatch { block, value, arms } => {
                    self.line(
                        depth,
                        format!("switch ({}) {{", self.name(*value)),
                        self.block_end(*block),
                    );
                    for arm in arms {
                        if self.image_dispatch {
                            if let Some(target) = self.goto_without_assignments(&arm.body) {
                                self.line(
                                    depth + 1,
                                    format!("case {}: goto block_{target};", arm.address),
                                    self.block_end(*block),
                                );
                                continue;
                            }
                        }
                        self.line(
                            depth + 1,
                            format!("case {}:", arm.address),
                            self.block_end(*block),
                        );
                        self.body(&arm.body, depth + 2);
                    }
                    self.line(
                        depth + 1,
                        "default: unresolved_transfer();",
                        self.block_end(*block),
                    );
                    self.line(depth, "}", vec![]);
                }
                Statement::Return { block, value } => {
                    let Some(state) = &function.return_states[*block] else {
                        let locations =
                            self.with_inline_constants(self.block_end(*block), [*value]);
                        self.line(depth, format!("return {};", self.name(*value)), locations);
                        continue;
                    };
                    let first = self.name(state.registers[&self.result_registers.0]);
                    let second = self.name(state.registers[&self.result_registers.1]);
                    let result = if let Some(aggregate) = &self.types.aggregate {
                        let fields = aggregate
                            .fields
                            .iter()
                            .map(|field| {
                                format!(
                                    ".{} = {}",
                                    field.name,
                                    self.field_value(field, state.registers[&field.register])
                                )
                            })
                            .collect::<Vec<_>>()
                            .join(", ");
                        format!("({}){{ {fields} }}", aggregate.name)
                    } else if self.types.single_result {
                        first
                    } else if self.show_registers {
                        let (a, b) = self.result_registers;
                        let a = format!("{a:?}").to_ascii_lowercase();
                        let b = format!("{b:?}").to_ascii_lowercase();
                        format!("registers({a}={first}, {b}={second})")
                    } else {
                        format!("({first}, {second})")
                    };
                    let ordinary_arm_return = matches!(
                        function.nodes[self.aliases[state.target]].value,
                        Value::EntryRegister {
                            register: Register::X30
                        }
                    ) && (self.show_registers
                        || self.types.aggregate.is_some());
                    let text = if ordinary_arm_return || self.frame.loads.contains(&state.target) {
                        format!("return {result};")
                    } else {
                        format!("return {result} to {};", self.name(state.target))
                    };
                    self.line(depth, text, self.block_end(*block));
                }
                Statement::TailTransfer { block } => {
                    let Terminator::TailTransfer { state, .. } = &function.terminators[*block]
                    else {
                        unreachable!()
                    };
                    let target = match function.nodes[state.target].value {
                        Value::Constant { value } => self.target(value),
                        _ => self.name(state.target),
                    };
                    let text = if self.linked_tail_blocks.contains(block) {
                        let args = function
                            .architecture
                            .arguments()
                            .iter()
                            .take(4)
                            .map(|r| self.name(state.registers[r]))
                            .collect::<Vec<_>>()
                            .join(", ");
                        format!("return tailcall {target} ({args}, ...);")
                    } else {
                        format!("transfer to {target} with current state;")
                    };
                    self.line(depth, text, self.block_end(*block));
                }
                Statement::Break => self.line(depth, "break;", vec![]),
                Statement::Continue => self.line(depth, "continue;", vec![]),
                Statement::Goto { target } => self.line(
                    depth,
                    format!("goto block_{target};"),
                    vec![function.graph.blocks[*target].start.clone()],
                ),
            }
        }
    }
}
