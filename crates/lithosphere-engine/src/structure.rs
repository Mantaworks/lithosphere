//! Conservative region structuring. Difficult regions retain explicit CFG edges.
use crate::{
    high::Value,
    ssa::{self, Function, Terminator},
    Error, Result,
};
use serde::Serialize;
use std::collections::BTreeSet;

mod review;
mod review_calls;
mod review_conditions;
mod review_expr;
pub use review::{
    compact_program_lines, has_image_dispatch, has_x86_leaf_return, AggregateField,
    AggregateResult, ReviewTypes,
};

#[derive(Debug, Clone, Serialize)]
pub struct DispatchArm {
    pub address: crate::Address,
    pub body: Vec<Statement>,
}
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Statement {
    TailTransfer {
        block: usize,
    },
    Dispatch {
        block: usize,
        value: usize,
        arms: Vec<DispatchArm>,
    },
    Block {
        block: usize,
    },
    Edge {
        from: Option<usize>,
        to: usize,
    },
    If {
        block: usize,
        condition: usize,
        then_body: Vec<Statement>,
        else_body: Vec<Statement>,
    },
    Loop {
        header: usize,
        body: Vec<Statement>,
    },
    Break,
    Continue,
    Goto {
        target: usize,
    },
    Return {
        block: usize,
        value: usize,
    },
}
#[derive(Clone, Copy)]
struct ActiveLoop {
    header: usize,
    exit: Option<usize>,
}
struct Structurer<'a> {
    function: &'a Function,
    visited: BTreeSet<usize>,
    active: Vec<ActiveLoop>,
    postdom: Vec<Option<usize>>,
    terminal_calls: &'a BTreeSet<usize>,
}
fn postdominators(function: &Function, terminal_calls: &BTreeSet<usize>) -> Vec<Option<usize>> {
    let graph = &function.graph;
    let n = graph.blocks.len();
    let exit = n;
    let mut can_exit = BTreeSet::from([exit]);
    loop {
        let old = can_exit.len();
        for b in &graph.blocks {
            if terminal_calls.contains(&b.id)
                || b.successors.is_empty()
                || b.successors.iter().any(|s| can_exit.contains(s))
            {
                can_exit.insert(b.id);
            }
        }
        if can_exit.len() == old {
            break;
        }
    }
    let mut sets = vec![can_exit.clone(); n + 1];
    sets[exit] = BTreeSet::from([exit]);
    for (b, set) in sets.iter_mut().enumerate().take(n) {
        if !can_exit.contains(&b) {
            *set = BTreeSet::from([b]);
        }
    }
    for _ in 0..=n {
        let mut changed = false;
        for b in &graph.blocks {
            if !can_exit.contains(&b.id) {
                continue;
            }
            let succ = if terminal_calls.contains(&b.id) || b.successors.is_empty() {
                vec![exit]
            } else {
                b.successors.clone()
            };
            let mut next = sets[succ[0]].clone();
            for &s in &succ[1..] {
                next = next.intersection(&sets[s]).copied().collect();
            }
            next.insert(b.id);
            if next != sets[b.id] {
                sets[b.id] = next;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    (0..n)
        .map(|b| {
            sets[b]
                .iter()
                .copied()
                .filter(|&d| d != b)
                .max_by_key(|&d| sets[d].len())
                .filter(|&d| d != exit)
        })
        .collect()
}
impl Structurer<'_> {
    fn transfer(
        &mut self,
        from: usize,
        to: usize,
        stop: Option<usize>,
        depth: usize,
    ) -> Result<Vec<Statement>> {
        let mut out = vec![Statement::Edge {
            from: Some(from),
            to,
        }];
        if let Some(active) = self.active.last() {
            if to == active.header {
                out.push(Statement::Continue);
                return Ok(out);
            }
            if Some(to) == active.exit {
                out.push(Statement::Break);
                return Ok(out);
            }
        }
        if self
            .active
            .iter()
            .any(|l| to == l.header || Some(to) == l.exit)
        {
            out.push(Statement::Goto { target: to });
            return Ok(out);
        }
        if Some(to) != stop {
            out.extend(self.region(to, stop, depth + 1)?);
        }
        Ok(out)
    }
    fn region(
        &mut self,
        start: usize,
        stop: Option<usize>,
        depth: usize,
    ) -> Result<Vec<Statement>> {
        if depth > 512 {
            return Err(Error::new(
                "analysis_limit",
                "structured-region depth exceeds block budget",
            ));
        }
        let mut out = vec![];
        let mut at = Some(start);
        while let Some(id) = at {
            if Some(id) == stop {
                break;
            }
            if self.visited.contains(&id) {
                out.push(Statement::Goto { target: id });
                break;
            }
            if !self.active.iter().any(|l| l.header == id) {
                if let Some(l) = self.function.graph.loops.iter().find(|l| l.header == id) {
                    let exits: BTreeSet<_> = l.exits.iter().map(|&(_, to)| to).collect();
                    if exits.len() <= 1 {
                        let exit = exits.first().copied();
                        self.active.push(ActiveLoop { header: id, exit });
                        let body = self.region(id, exit, depth + 1)?;
                        self.active.pop();
                        out.push(Statement::Loop { header: id, body });
                        at = exit;
                        continue;
                    }
                }
            }
            self.visited.insert(id);
            out.push(Statement::Block { block: id });
            if self.terminal_calls.contains(&id) {
                break;
            }
            match self.function.terminators[id].clone() {
                Terminator::Dispatch { .. } => {
                    return Err(Error::new(
                        "invalid_structure",
                        "computed dispatch requires explicit edge structuring",
                    ))
                }
                Terminator::TailTransfer { .. } => {
                    out.push(Statement::TailTransfer { block: id });
                    break;
                }
                Terminator::Return { value } => {
                    out.push(Statement::Return { block: id, value });
                    break;
                }
                Terminator::Goto { target } => {
                    out.extend(self.transfer(id, target, stop, depth)?);
                    break;
                }
                Terminator::Branch {
                    condition,
                    taken,
                    fallthrough,
                } => {
                    let join = self.postdom[id];
                    let branch_stop = join.or(stop);
                    let then_body = self.transfer(id, taken, branch_stop, depth)?;
                    let else_body = self.transfer(id, fallthrough, branch_stop, depth)?;
                    out.push(Statement::If {
                        block: id,
                        condition,
                        then_body,
                        else_body,
                    });
                    if join == stop
                        || self
                            .active
                            .iter()
                            .any(|l| join == Some(l.header) || join == l.exit)
                    {
                        break;
                    }
                    at = join;
                }
            }
        }
        Ok(out)
    }
}
fn explicit_block(f: &Function, block: usize) -> Vec<Statement> {
    let mut out = vec![Statement::Block { block }];
    let edge = |target| {
        vec![
            Statement::Edge {
                from: Some(block),
                to: target,
            },
            Statement::Goto { target },
        ]
    };
    match f.terminators[block] {
        Terminator::TailTransfer { .. } => out.push(Statement::TailTransfer { block }),
        Terminator::Dispatch { value, ref targets } => out.push(Statement::Dispatch {
            block,
            value,
            arms: targets
                .iter()
                .map(|target| DispatchArm {
                    address: target.address,
                    body: edge(target.block),
                })
                .collect(),
        }),
        Terminator::Goto { target } => out.extend(edge(target)),
        Terminator::Branch {
            condition,
            taken,
            fallthrough,
        } => out.push(Statement::If {
            block,
            condition,
            then_body: edge(taken),
            else_body: edge(fallthrough),
        }),
        Terminator::Return { value } => out.push(Statement::Return { block, value }),
    }
    out
}
pub fn recover(function: &Function) -> Result<Vec<Statement>> {
    ssa::verify(function)?;
    let mut out = vec![Statement::Edge {
        from: None,
        to: function.graph.entry,
    }];
    if !function.graph.irreducible_components.is_empty()
        || function
            .terminators
            .iter()
            .any(|t| matches!(t, Terminator::Dispatch { .. }))
    {
        out.push(Statement::Goto {
            target: function.graph.entry,
        });
        for block in 0..function.graph.blocks.len() {
            out.extend(explicit_block(function, block));
        }
    } else {
        let terminal_calls = BTreeSet::new();
        let mut builder = Structurer {
            function,
            visited: BTreeSet::new(),
            active: vec![],
            postdom: postdominators(function, &terminal_calls),
            terminal_calls: &terminal_calls,
        };
        out.extend(builder.region(function.graph.entry, None, 0)?);
        for block in 0..function.graph.blocks.len() {
            if !builder.visited.contains(&block) {
                out.extend(explicit_block(function, block));
            }
        }
    }
    verify(function, &out)?;
    Ok(out)
}

fn review_structure(
    function: &Function,
    terminal_calls: &BTreeSet<usize>,
) -> Result<Vec<Statement>> {
    if terminal_calls.is_empty()
        || !function.graph.loops.is_empty()
        || !function.graph.irreducible_components.is_empty()
        || function
            .terminators
            .iter()
            .any(|t| matches!(t, Terminator::Dispatch { .. }))
    {
        return Ok(function.structure.clone());
    }
    let mut builder = Structurer {
        function,
        visited: BTreeSet::new(),
        active: Vec::new(),
        postdom: postdominators(function, terminal_calls),
        terminal_calls,
    };
    let mut result = vec![Statement::Edge {
        from: None,
        to: function.graph.entry,
    }];
    result.extend(builder.region(function.graph.entry, None, 0)?);
    Ok(result)
}
fn scan(
    statements: &[Statement],
    blocks: &mut Vec<usize>,
    edges: &mut BTreeSet<(Option<usize>, usize)>,
    labels: &mut BTreeSet<usize>,
) {
    for s in statements {
        match s {
            Statement::Block { block } => blocks.push(*block),
            Statement::Edge { from, to } => {
                edges.insert((*from, *to));
            }
            Statement::Goto { target } => {
                labels.insert(*target);
            }
            Statement::If {
                then_body,
                else_body,
                ..
            } => {
                scan(then_body, blocks, edges, labels);
                scan(else_body, blocks, edges, labels);
            }
            Statement::Dispatch { arms, .. } => {
                for arm in arms {
                    scan(&arm.body, blocks, edges, labels);
                }
            }
            Statement::Loop { body, .. } => scan(body, blocks, edges, labels),
            _ => {}
        }
    }
}
pub fn verify(function: &Function, statements: &[Statement]) -> Result<()> {
    ssa::verify(function)?;
    verify_control(function, statements, &mut vec![], 0)?;
    let mut blocks = vec![];
    let mut edges = BTreeSet::new();
    let mut labels = BTreeSet::new();
    scan(statements, &mut blocks, &mut edges, &mut labels);
    let unique: BTreeSet<_> = blocks.iter().copied().collect();
    if blocks.len() != function.graph.blocks.len()
        || unique != (0..function.graph.blocks.len()).collect()
        || labels.iter().any(|l| !unique.contains(l))
    {
        return Err(Error::new(
            "invalid_structure",
            "structured blocks/labels do not cover the CFG exactly once",
        ));
    }
    let expected: BTreeSet<_> = function
        .graph
        .blocks
        .iter()
        .flat_map(|b| b.successors.iter().map(move |&to| (Some(b.id), to)))
        .chain([(None, function.graph.entry)])
        .collect();
    if edges != expected {
        return Err(Error::new(
            "invalid_structure",
            "structuring dropped or invented a CFG edge",
        ));
    }
    Ok(())
}
fn verify_control(
    function: &Function,
    statements: &[Statement],
    loops: &mut Vec<ActiveLoop>,
    depth: usize,
) -> Result<()> {
    if depth > 512 {
        return Err(Error::new(
            "invalid_structure",
            "structured nesting exceeds block budget",
        ));
    }
    for (n, statement) in statements.iter().enumerate() {
        let previous = n.checked_sub(1).and_then(|i| statements.get(i));
        let edge_target = if let Some(Statement::Edge { to, .. }) = previous {
            Some(*to)
        } else {
            None
        };
        match statement {
            Statement::TailTransfer { block } => {
                if !matches!(previous,Some(Statement::Block{block:source}) if source==block)
                    || !matches!(
                        function.terminators.get(*block),
                        Some(Terminator::TailTransfer { .. })
                    )
                {
                    return Err(Error::new(
                        "invalid_structure",
                        "tail transfer lost its exact source block",
                    ));
                }
            }
            Statement::Block { block } if *block >= function.graph.blocks.len() => {
                return Err(Error::new("invalid_structure", "unknown structured block"))
            }
            Statement::Dispatch { block, value, arms } => {
                let Some(Terminator::Dispatch {
                    value: expected,
                    targets,
                }) = function.terminators.get(*block)
                else {
                    return Err(Error::new(
                        "invalid_structure",
                        "dispatch has no original terminator",
                    ));
                };
                if value != expected
                    || !matches!(previous,Some(Statement::Block{block:origin}) if origin==block)
                    || arms.len() != targets.len()
                {
                    return Err(Error::new(
                        "invalid_structure",
                        "dispatch origin/value/coverage changed",
                    ));
                }
                for (arm, target) in arms.iter().zip(targets) {
                    if arm.address != target.address
                        || !matches!(arm.body.first(),Some(Statement::Edge{from:Some(origin),to}) if origin==block && *to==target.block)
                        || !matches!(arm.body.last(),Some(Statement::Goto{target:block}) if *block==target.block)
                    {
                        return Err(Error::new(
                            "invalid_structure",
                            "dispatch changed a target or its edge",
                        ));
                    }
                    verify_control(function, &arm.body, loops, depth + 1)?;
                }
            }
            Statement::If {
                block,
                condition,
                then_body,
                else_body,
            } => {
                let Some(Terminator::Branch {
                    condition: expected,
                    taken,
                    fallthrough,
                }) = function.terminators.get(*block)
                else {
                    return Err(Error::new("invalid_structure", "if has no original branch"));
                };
                if expected != condition
                    || !matches!(previous,Some(Statement::Block{block:origin}) if origin==block)
                    || !matches!(then_body.first(),Some(Statement::Edge{from:Some(origin),to}) if origin==block && to==taken)
                    || !matches!(else_body.first(),Some(Statement::Edge{from:Some(origin),to}) if origin==block && to==fallthrough)
                {
                    return Err(Error::new(
                        "invalid_structure",
                        "branch origin, condition or polarity changed",
                    ));
                }
                verify_control(function, then_body, loops, depth + 1)?;
                verify_control(function, else_body, loops, depth + 1)?;
            }
            Statement::Loop { header, body } => {
                let natural = function
                    .graph
                    .loops
                    .iter()
                    .find(|l| l.header == *header)
                    .ok_or_else(|| {
                        Error::new("invalid_structure", "loop header has no natural loop")
                    })?;
                let exits: BTreeSet<_> = natural.exits.iter().map(|&(_, to)| to).collect();
                if exits.len() > 1
                    || !matches!(body.first(),Some(Statement::Block{block}) if block==header)
                {
                    return Err(Error::new(
                        "invalid_structure",
                        "loop header/exit identity changed",
                    ));
                }
                loops.push(ActiveLoop {
                    header: *header,
                    exit: exits.first().copied(),
                });
                verify_control(function, body, loops, depth + 1)?;
                loops.pop();
            }
            Statement::Break => {
                if loops
                    .last()
                    .is_none_or(|l| l.exit.is_none() || l.exit != edge_target)
                {
                    return Err(Error::new(
                        "invalid_structure",
                        "break lost its loop-exit edge",
                    ));
                }
            }
            Statement::Continue => {
                if loops.last().is_none_or(|l| Some(l.header) != edge_target) {
                    return Err(Error::new(
                        "invalid_structure",
                        "continue lost its loop-header edge",
                    ));
                }
            }
            Statement::Goto { target } => {
                if edge_target != Some(*target) {
                    return Err(Error::new(
                        "invalid_structure",
                        "goto lost its incoming edge",
                    ));
                }
            }
            Statement::Return { block, value } => {
                let Some(Statement::Block {
                    block: source_block,
                }) = previous
                else {
                    return Err(Error::new(
                        "invalid_structure",
                        "return lost its source block",
                    ));
                };
                if source_block != block
                    || !matches!(function.terminators.get(*block),Some(Terminator::Return{value:expected}) if value==expected)
                {
                    return Err(Error::new("invalid_structure", "return value changed"));
                }
            }
            Statement::Edge { from: None, to }
                if depth != 0 || n != 0 || *to != function.graph.entry =>
            {
                return Err(Error::new(
                    "invalid_structure",
                    "implicit caller edge moved or duplicated",
                ))
            }
            _ => {}
        }
    }
    Ok(())
}
struct Emitter<'a> {
    mapped: Option<Vec<MappedLine>>,
    locations: Vec<crate::Location>,
    program: bool,
    function: &'a Function,
    labels: BTreeSet<usize>,
    out: String,
}
impl Emitter<'_> {
    fn block_end(&self, block: usize) -> Vec<crate::Location> {
        self.function.graph.blocks[block]
            .instructions
            .last()
            .and_then(|&n| self.function.instruction_locations.get(n))
            .cloned()
            .into_iter()
            .collect()
    }
    fn memory_context(&self) -> &'static str {
        if self.function.machine_state {
            "&ctx->memory"
        } else {
            "ctx"
        }
    }
    fn memory_fault(&self) -> &'static str {
        if self.function.machine_state {
            "ctx->memory.fault"
        } else {
            "ctx->fault"
        }
    }
    fn expression(&self, id: usize) -> Result<String> {
        match self.function.nodes[id].value {
            Value::SystemRegister { register, .. } => {
                Ok(format!("ctx->registers[{}]", register.index()))
            }
            Value::AtomicOld { version } => Ok(format!("atomic_old_{version}")),
            Value::ContextRead { read, .. } => {
                if !self.program {
                    return Err(Error::new(
                        "program_required",
                        "context read requires program runtime",
                    ));
                }
                Ok(match read {
                    crate::context::Read::Vector { register, offset } => format!(
                        "litho_context_read(ctx,&rt->fault,{},{offset},{})",
                        register.index(),
                        self.function.nodes[id].width
                    ),
                    crate::context::Read::Mxcsr => "litho_mxcsr_read(ctx,&rt->fault)".into(),
                })
            }
            Value::Float {
                format,
                operation,
                output,
                left,
                right,
                mxcsr,
                ..
            } => {
                if !self.program {
                    return Err(Error::new(
                        "program_required",
                        "FP intrinsic requires program runtime",
                    ));
                }
                Ok(format!(
                    "{}(v{left},v{right},v{mxcsr},&rt->fault)",
                    crate::context::intrinsic_name(format, operation, output)
                ))
            }
            Value::FloatIntrinsic {
                function,
                output,
                left,
                right,
                mxcsr,
                ..
            } => {
                if !self.program {
                    return Err(Error::new(
                        "program_required",
                        "FP intrinsic requires program runtime",
                    ));
                }
                Ok(format!(
                    "{}(v{left},v{right},v{mxcsr},&rt->fault)",
                    function.name(output)
                ))
            }
            Value::Divide {
                high,
                low,
                divisor,
                signed,
                remainder,
                ..
            } => {
                if !self.function.calls {
                    return Err(Error::new(
                        "program_required",
                        "checked division requires runtime",
                    ));
                }
                Ok(format!(
                    "litho_divide(v{high},v{low},v{divisor},{},{},{},&rt->fault)",
                    self.function.nodes[id].width,
                    u8::from(signed),
                    u8::from(remainder)
                ))
            }
            Value::EntryRegister { register } | Value::CallRegister { register, .. } => {
                Ok(format!("ctx->registers[{}]", register.index()))
            }
            Value::Load { address, .. } => Ok(format!(
                "litho_load({},v{address},{})",
                self.memory_context(),
                self.function.nodes[id].width
            )),
            _ => crate::codegen::node_expression(&self.function.nodes, id),
        }
    }
    fn line(&mut self, depth: usize, text: &str) {
        let indent = "    ".repeat(depth);
        if let Some(mapped) = &mut self.mapped {
            mapped.push(MappedLine {
                text: format!("{indent}{text}"),
                locations: self.locations.clone(),
            });
        }
        self.out.push_str(&indent);
        self.out.push_str(text);
        self.out.push('\n');
    }
    fn edge(&mut self, from: Option<usize>, to: usize, depth: usize) -> Result<()> {
        let phis: Vec<_> = self
            .function
            .nodes
            .iter()
            .filter_map(|n| {
                if let Value::Phi { block, inputs, .. } = &n.value {
                    (*block == to).then(|| {
                        (
                            n.id,
                            inputs
                                .iter()
                                .find(|p| p.predecessor == from)
                                .map(|p| p.value),
                        )
                    })
                } else {
                    None
                }
            })
            .collect();
        if phis.is_empty() {
            return Ok(());
        }
        self.line(depth, "{");
        for &(phi, input) in &phis {
            let input = input
                .ok_or_else(|| Error::new("invalid_structure", "missing phi transfer operand"))?;
            self.line(depth + 1, &format!("uint64_t edge_{phi} = v{input};"));
        }
        for &(phi, _) in &phis {
            self.line(depth + 1, &format!("v{phi} = edge_{phi};"));
        }
        self.line(depth, "}");
        Ok(())
    }
    fn body(&mut self, statements: &[Statement], depth: usize) -> Result<()> {
        for statement in statements {
            match statement {
                Statement::TailTransfer { block } => {
                    if !self.program {
                        return Err(Error::new(
                            "program_required",
                            "tail export requires the program trampoline",
                        ));
                    }
                    let Some(Terminator::TailTransfer { state, targets }) =
                        self.function.terminators.get(*block)
                    else {
                        return Err(Error::new(
                            "invalid_structure",
                            "tail source terminator differs",
                        ));
                    };
                    self.locations = self.block_end(*block);
                    for (&register, &id) in &state.registers {
                        self.line(
                            depth,
                            &format!("ctx->registers[{}] = v{id};", register.index()),
                        );
                    }
                    self.line(depth, &format!("switch (v{}) {{", state.target));
                    for target in targets {
                        self.line(
                            depth + 1,
                            &format!("case UINT64_C({}): break;", target.address.0),
                        );
                    }
                    self.line(depth + 1, "default: rt->fault = 6; return 0;");
                    self.line(depth, "}");
                    self.line(depth, &format!("rt->tail_target = v{};", state.target));
                    self.line(depth, "rt->has_tail = 1;");
                    self.line(depth, "return 0;");
                }
                Statement::Block { block } => {
                    self.locations = vec![self.function.graph.blocks[*block].start.clone()];
                    if self.labels.contains(block) {
                        self.line(depth, &format!("block_{block}: ;"));
                    }
                    if self.program {
                        self.line(depth, "if (!rt->blocks_left) { rt->fault = 1; return 0; }");
                        self.line(depth, "rt->blocks_left--;");
                    }
                    for effect in &self.function.effects[*block] {
                        match effect {
                            crate::memory::Effect::Context { version } => {
                                if !self.program {
                                    return Err(Error::new(
                                        "program_required",
                                        "context write requires program runtime",
                                    ));
                                }
                                let graph = self.function.memory.as_ref().ok_or_else(|| {
                                    Error::new(
                                        "invalid_structure",
                                        "context write lacks state graph",
                                    )
                                })?;
                                let crate::memory::Kind::Context { write, source, .. } =
                                    &graph.versions[*version].effect
                                else {
                                    return Err(Error::new(
                                        "invalid_structure",
                                        "context event has different kind",
                                    ));
                                };
                                let call = match *write {
                                    crate::memory::ContextWrite::Syscall {continuation,ref registers}=>{
                                        let setup=registers.iter().map(|(r,id)|format!("ctx->registers[{}]=v{id};",r.index())).collect::<Vec<_>>().join(" ");
                                        format!("{setup} litho_syscall(ctx,&rt->fault,UINT64_C({}));",continuation.0)
                                    },
                                    crate::memory::ContextWrite::Trap {class}=>format!("litho_trap(&rt->fault,{});",class.code()),
                                    crate::memory::ContextWrite::Atomic {operation,address,operand,expected}=>{
                                        let call=format!("litho_atomic(ctx,&rt->fault,{},{},v{address},v{operand},v{expected})",operation.code(),self.function.nodes[operand].width);
                                        if self.function.nodes.iter().any(|n|matches!(n.value,Value::AtomicOld {version:v} if v==*version)) {format!("atomic_old_{version}={call};")} else {format!("(void){call};")}
                                    },
                                    crate::memory::ContextWrite::Fence {ordering:kind}=>format!("litho_fence(&rt->fault,{});",kind.code()),
                                    crate::memory::ContextWrite::PackedMemory {operation,lane_width,destination,address} => format!("{}(ctx,&rt->fault,{},v{address},{},{lane_width});",operation.helper(true),destination.index(),operation.code()),
                                    crate::memory::ContextWrite::ShiftMemory {operation,lane_width,register,address} => format!("litho_context_shift_memory(ctx,&rt->fault,{},v{address},{},{lane_width});",register.index(),operation.code()),
                                    crate::memory::ContextWrite::ShiftDynamic {operation,lane_width,register,count} => format!("litho_context_shift_count(ctx,&rt->fault,{},{},{lane_width},v{count});",register.index(),operation.code()),
                                    crate::memory::ContextWrite::Transfer {register,address,store,aligned} => format!("litho_context_transfer(ctx,&rt->fault,{},v{address},{},{});",register.index(),u8::from(store),u8::from(aligned)),
                                    crate::memory::ContextWrite::Shift {operation,lane_width,register,count} => format!("litho_context_shift(ctx,&rt->fault,{},{},{lane_width},{count});",register.index(),operation.code()),
                                    crate::memory::ContextWrite::Neon{operation,vector_bits,lane_width,destination,ref sources}=>format!("litho_neon(ctx,&rt->fault,{},{vector_bits},{lane_width},{},{},(const unsigned[]){{{}}});",operation as u32,destination.index(),sources.len(),sources.iter().map(|r|r.index().to_string()).collect::<Vec<_>>().join(",")),
                                    crate::memory::ContextWrite::Packed {operation,lane_width,destination,source} => format!("{}(ctx,&rt->fault,{},{},{},{lane_width});",operation.helper(false),destination.index(),source.index(),operation.code()),
                                    crate::memory::ContextWrite::Copy {destination,source,destination_offset,source_offset,width} => format!("litho_context_copy(ctx,&rt->fault,{},{},{destination_offset},{source_offset},{width});",destination.index(),source.index()),
                                    crate::memory::ContextWrite::Vector { register, offset, value } => format!("litho_context_write(ctx,&rt->fault,{},{offset},{},v{value});",register.index(),self.function.nodes[value].width),
                                    crate::memory::ContextWrite::Zero { register, start, end } => format!("litho_context_zero(ctx,&rt->fault,{},{start},{end});",register.index()),
                                    crate::memory::ContextWrite::Mxcsr { value } => format!("litho_mxcsr_write(ctx,&rt->fault,v{value});"),
                                };
                                self.locations = vec![source.location.clone()];
                                self.line(depth, &call);
                                if matches!(
                                    write,
                                    crate::memory::ContextWrite::Syscall { .. }
                                        | crate::memory::ContextWrite::Atomic { .. }
                                        | crate::memory::ContextWrite::Transfer { .. }
                                        | crate::memory::ContextWrite::PackedMemory { .. }
                                        | crate::memory::ContextWrite::ShiftMemory { .. }
                                ) {
                                    self.line(depth, "if (ctx->memory.fault) return 0;");
                                }
                                self.line(depth, "if (rt->fault) return 0;");
                            }
                            crate::memory::Effect::Call { version } => {
                                if !self.program {
                                    return Err(Error::new(
                                        "program_required",
                                        "call export requires program context",
                                    ));
                                }
                                let memory = self.function.memory.as_ref().ok_or_else(|| {
                                    Error::new("invalid_structure", "call lacks memory")
                                })?;
                                let crate::memory::Kind::Call {
                                    target,
                                    return_to,
                                    registers,
                                    source,
                                    ..
                                } = &memory.versions[*version].effect
                                else {
                                    return Err(Error::new(
                                        "invalid_structure",
                                        "call event is not a call",
                                    ));
                                };
                                self.locations = vec![source.location.clone()];
                                for (&r, &id) in registers {
                                    self.line(
                                        depth,
                                        &format!("ctx->registers[{}] = v{id};", r.index()),
                                    );
                                }
                                self.line(
                                    depth,
                                    &format!(
                                        "litho_invoke(ctx, rt, v{target}, UINT64_C({}));",
                                        return_to.0
                                    ),
                                );
                                self.line(depth, "if (rt->fault || ctx->memory.fault) return 0;");
                            }
                            crate::memory::Effect::Value { id } => {
                                self.locations = self.function.nodes[*id]
                                    .sources
                                    .iter()
                                    .map(|s| s.location.clone())
                                    .collect();
                                let expression = self.expression(*id)?;
                                self.line(depth, &format!("v{id} = {expression};"));
                                if matches!(self.function.nodes[*id].value, Value::Load { .. }) {
                                    self.line(
                                        depth,
                                        &format!("if ({}) return 0;", self.memory_fault()),
                                    );
                                    self.line(depth, &format!("(void)v{id};"));
                                }
                                if matches!(
                                    self.function.nodes[*id].value,
                                    Value::Divide { .. }
                                        | Value::ContextRead { .. }
                                        | Value::Float { .. }
                                        | Value::FloatIntrinsic { .. }
                                ) {
                                    self.line(depth, "if (rt->fault) return 0;");
                                    self.line(depth, &format!("(void)v{id};"));
                                }
                            }
                            crate::memory::Effect::Store { version } => {
                                let memory = self.function.memory.as_ref().ok_or_else(|| {
                                    Error::new("invalid_structure", "store has no memory graph")
                                })?;
                                let crate::memory::Kind::Store {
                                    address,
                                    width,
                                    value,
                                    ref source,
                                    ..
                                } = memory.versions[*version].effect
                                else {
                                    return Err(Error::new(
                                        "invalid_structure",
                                        "store event is not a store",
                                    ));
                                };
                                self.locations = vec![source.location.clone()];
                                self.line(
                                    depth,
                                    &format!(
                                        "litho_store({},v{address},{width},v{value});",
                                        self.memory_context()
                                    ),
                                );
                                self.line(
                                    depth,
                                    &format!("if ({}) return 0;", self.memory_fault()),
                                );
                            }
                        }
                    }
                }
                Statement::Edge { from, to } => self.edge(*from, *to, depth)?,
                Statement::If {
                    block,
                    condition,
                    then_body,
                    else_body,
                    ..
                } => {
                    self.locations = self.block_end(*block);
                    self.line(depth, &format!("if (v{condition}) {{"));
                    self.body(then_body, depth + 1)?;
                    self.line(depth, "} else {");
                    self.body(else_body, depth + 1)?;
                    self.line(depth, "}");
                }
                Statement::Dispatch { block, value, arms } => {
                    self.locations = self.block_end(*block);
                    self.line(depth, &format!("switch ((uint64_t)v{value}) {{"));
                    for arm in arms {
                        self.line(depth + 1, &format!("case UINT64_C({}):", arm.address.0));
                        self.body(&arm.body, depth + 2)?;
                    }
                    self.locations = self.block_end(*block);
                    // No guessed fallthrough. The standalone export explicitly stops
                    // if runtime state violates the computed-target evidence.
                    self.line(depth + 1, "default: { extern void abort(void); abort(); }");
                    self.line(depth, "}");
                }
                Statement::Loop { header, body } => {
                    self.locations = vec![self.function.graph.blocks[*header].start.clone()];
                    self.line(depth, "while (1) {");
                    self.body(body, depth + 1)?;
                    self.line(depth, "}");
                }
                Statement::Break => self.line(depth, "break;"),
                Statement::Continue => self.line(depth, "continue;"),
                Statement::Goto { target } => self.line(depth, &format!("goto block_{target};")),
                Statement::Return { block, value } => {
                    self.locations = self.block_end(*block);
                    if let Some(state) = &self.function.return_states[*block] {
                        self.line(depth, &format!("ctx->return_target = v{};", state.target));
                        for (&register, &id) in &state.registers {
                            self.line(
                                depth,
                                &format!("ctx->registers[{}] = v{id};", register.index()),
                            );
                        }
                    }
                    self.line(
                        depth,
                        &format!("return (uint{}_t)v{value};", self.function.return_width),
                    );
                }
            }
        }
        Ok(())
    }
}
pub fn emit(function: &Function, statements: &[Statement]) -> Result<(String, String)> {
    if function.calls {
        return Err(Error::new(
            "program_required",
            "program function needs bounded runtime export",
        ));
    }
    let (c, p, _) = emit_mode(function, statements, "lithosphere_function", false, false)?;
    Ok((c, p))
}
#[derive(Debug, Clone, serde::Serialize)]
pub struct MappedLine {
    pub text: String,
    pub locations: Vec<crate::Location>,
}
pub fn mapped_lines(function: &Function, statements: &[Statement]) -> Result<Vec<MappedLine>> {
    let name = if function.calls {
        format!("litho_fn_{:x}", function.entry.address.0)
    } else {
        "lithosphere_function".into()
    };
    Ok(emit_mode(function, statements, &name, function.calls, true)?.2)
}
pub(crate) fn emit_program(
    function: &Function,
    statements: &[Statement],
    name: &str,
) -> Result<String> {
    Ok(emit_mode(function, statements, name, true, false)?.1)
}
fn emit_mode(
    function: &Function,
    statements: &[Statement],
    name: &str,
    program: bool,
    source_map: bool,
) -> Result<(String, String, Vec<MappedLine>)> {
    verify(function, statements)?;
    let mut labels = BTreeSet::new();
    scan(statements, &mut vec![], &mut BTreeSet::new(), &mut labels);
    let mut e = Emitter {
        mapped: source_map.then(Vec::new),
        locations: vec![],
        program,
        function,
        labels,
        out: String::new(),
    };
    let mut arguments = if function.parameters.is_empty() {
        "void".into()
    } else {
        function
            .parameters
            .iter()
            .map(|p| format!("uint64_t arg{}", p.index))
            .collect::<Vec<_>>()
            .join(", ")
    };
    if function.machine_state {
        arguments = "struct litho_machine *ctx".into();
        if program {
            arguments.push_str(", struct litho_runtime *rt");
        }
    } else if function.memory.is_some() {
        arguments = if function.parameters.is_empty() {
            "struct litho_memory *ctx".into()
        } else {
            format!("struct litho_memory *ctx, {arguments}")
        };
    }
    e.line(
        0,
        &format!(
            "{}uint{}_t {name}({arguments}) {{",
            if program { "static " } else { "" },
            function.return_width
        ),
    );
    if !function.machine_state {
        for index in crate::codegen::unused_arguments(&function.parameters, &function.nodes) {
            e.line(1, &format!("(void)arg{index};"));
        }
    }
    if function.memory.is_some() {
        if function.machine_state {
            e.line(1, "if (!ctx) return 0;");
        }
        e.line(
            1,
            &format!("if (!litho_memory_valid({})) return 0;", e.memory_context()),
        );
    }
    for version in function
        .nodes
        .iter()
        .filter_map(|n| {
            if let Value::AtomicOld { version } = n.value {
                Some(version)
            } else {
                None
            }
        })
        .collect::<BTreeSet<_>>()
    {
        e.line(1, &format!("uint64_t atomic_old_{version}=0;"));
    }
    for node in &function.nodes {
        e.line(1, &format!("uint64_t v{};", node.id));
    }
    for node in &function.nodes {
        if function.value_blocks[node.id].is_none() {
            e.locations = node.sources.iter().map(|s| s.location.clone()).collect();
            e.line(1, &format!("v{} = {};", node.id, e.expression(node.id)?));
        }
    }
    e.body(statements, 1)?;
    e.line(0, "}");
    if e.out.len() > 2 * 1024 * 1024 {
        return Err(Error::new(
            "analysis_limit",
            "structured output exceeds 2 MiB",
        ));
    }
    Ok((
        format!(
            "{}{}{}{}",
            crate::codegen::HELPERS,
            if function.memory.is_some() {
                crate::memory_codegen::DECLARATIONS
            } else {
                ""
            },
            if function.machine_state {
                function.architecture.machine_declaration()
            } else {
                "".into()
            },
            e.out
        ),
        e.out,
        e.mapped.unwrap_or_default(),
    ))
}
