//! Cached graph geometry and viewport-sized native rows. The full CFG stays intact.
use super::*;
use gpui_component::scroll::{Scrollbar, ScrollbarMode};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    ops::Range,
};

const COLUMN: f32 = 360.;
const MAX_PAINTED_EDGES: usize = 2048;

struct Geometry {
    points: Vec<Point<Pixels>>,
    cells: Vec<(usize, usize)>,
    rows: Vec<Vec<usize>>,
    successors: Vec<Vec<usize>>,
    parents: Vec<Vec<usize>>,
    width: f32,
    row_height: f32,
    node_height: f32,
    edge_count: usize,
    scale: f32,
}
impl Geometry {
    fn new(entry: usize, successors: Vec<Vec<usize>>, detailed: bool) -> Option<Self> {
        let count = successors.len();
        if entry >= count || successors.iter().flatten().any(|&to| to >= count) {
            return None;
        }
        let mut ranks = vec![usize::MAX; count];
        ranks[entry] = 0;
        let mut pending = VecDeque::from([entry]);
        while let Some(from) = pending.pop_front() {
            for &to in &successors[from] {
                if ranks[to] == usize::MAX {
                    ranks[to] = ranks[from] + 1;
                    pending.push_back(to);
                }
            }
        }
        // Retain unreachable blocks in a separate inspectable row.
        let levels = ranks.iter().map(|r| (*r).min(count)).max()? + 1;
        let mut rows = vec![vec![]; levels];
        let mut points = Vec::with_capacity(count);
        let mut cells = Vec::with_capacity(count);
        let mut parents = vec![vec![]; count];
        let row_height = if detailed { 180. } else { 128. };
        let node_height = if detailed { 132. } else { 80. };
        let mut width = 700f32;
        let mut edge_count = 0;
        for (id, rank) in ranks.into_iter().enumerate() {
            let level = rank.min(count);
            let column = rows[level].len();
            rows[level].push(id);
            cells.push((level, column));
            let position = point(
                px(column as f32 * COLUMN + 24.),
                px(level as f32 * row_height + 24.),
            );
            width = width.max(f32::from(position.x) + 350.);
            points.push(position);
            for &to in &successors[id] {
                parents[to].push(id);
                edge_count += 1;
            }
        }
        Some(Self {
            points,
            cells,
            rows,
            successors,
            parents,
            width,
            row_height,
            node_height,
            edge_count,
            scale: 1.,
        })
    }
    fn scaled(mut self, scale: f32) -> Self {
        self.scale = scale;
        self.width *= scale;
        self.row_height *= scale;
        self.node_height *= scale;
        for point in &mut self.points {
            point.x *= scale;
            point.y *= scale;
        }
        self
    }
    fn nodes(&self, row: usize, columns: Range<usize>) -> &[usize] {
        let Some(ids) = self.rows.get(row) else {
            return &[];
        };
        &ids[columns.start.min(ids.len())..columns.end.max(columns.start).min(ids.len())]
    }
    fn edges(&self, visible: Range<usize>, columns: Range<usize>) -> Vec<(usize, usize)> {
        let mut result = BTreeSet::new();
        let mut examined = 0;
        'scan: for row in visible.clone() {
            for &node in self.nodes(row, columns.clone()) {
                let outgoing = self.successors[node].iter().map(|&to| (node, to, false));
                let incoming = self.parents[node].iter().map(|&from| (from, node, true));
                for (from, to, incoming) in outgoing.chain(incoming) {
                    if examined >= MAX_PAINTED_EDGES * 2 || result.len() >= MAX_PAINTED_EDGES {
                        break 'scan;
                    }
                    examined += 1;
                    let (level, column) = self.cells[from];
                    if incoming && visible.contains(&level) && columns.contains(&column) {
                        continue; // The visible source supplies this connection once.
                    }
                    result.insert((from, to));
                }
            }
        }
        result.into_iter().collect()
    }
}
fn visible_cells(offset: Pixels, extent: Pixels, step: f32) -> Range<usize> {
    let start = (-f32::from(offset)).max(0.);
    let first = (start / step).floor() as usize;
    let last = ((start + f32::from(extent).max(1.)) / step).ceil() as usize;
    first.saturating_sub(1)..last.saturating_add(1)
}
struct Cached {
    review: Arc<FunctionReview>,
    detailed: bool,
    geometry: Geometry,
    instructions: Vec<Vec<SharedString>>,
    tail_proofs: Vec<Option<usize>>,
    sources: BTreeMap<(String, Address), usize>,
}
impl Cached {
    fn new(review: Arc<FunctionReview>, detailed: bool, scale: f32) -> Option<Self> {
        let graph = review.graph()?;
        if graph
            .blocks
            .iter()
            .enumerate()
            .any(|(i, block)| i != block.id)
        {
            return None;
        }
        let geometry = Geometry::new(
            graph.entry,
            graph.blocks.iter().map(|b| b.successors.clone()).collect(),
            detailed,
        )?
        .scaled(scale);
        let mut text = BTreeMap::new();
        for instruction in &review.instructions {
            text.entry((
                instruction.location.space.clone(),
                instruction.location.address,
            ))
            .or_insert_with(|| SharedString::from(instruction.text.clone()));
        }
        let mut proof_indices = BTreeMap::new();
        for (i, proof) in graph.tail_transfers.iter().enumerate() {
            // Preserve the previous source lookup's first matching proof.
            proof_indices
                .entry((proof.source.space.clone(), proof.source.address))
                .or_insert(i);
        }
        let locations = &review.analysis.as_ref()?.root().instruction_locations;
        let mut sources = BTreeMap::new();
        let mut instructions = Vec::with_capacity(graph.blocks.len());
        let mut tail_proofs = Vec::with_capacity(graph.blocks.len());
        for block in &graph.blocks {
            sources.insert((block.start.space.clone(), block.start.address), block.id);
            for n in &block.instructions {
                if let Some(at) = locations.get(*n) {
                    sources.insert((at.space.clone(), at.address), block.id);
                }
            }
            instructions.push(if detailed {
                block
                    .instructions
                    .iter()
                    .take(3)
                    .filter_map(|n| locations.get(*n))
                    .filter_map(|at| text.get(&(at.space.clone(), at.address)).cloned())
                    .collect()
            } else {
                vec![]
            });
            tail_proofs.push(
                block
                    .instructions
                    .last()
                    .and_then(|n| locations.get(*n))
                    .and_then(|at| proof_indices.get(&(at.space.clone(), at.address)).copied()),
            );
        }
        Some(Self {
            review,
            detailed,
            geometry,
            instructions,
            tail_proofs,
            sources,
        })
    }
}
#[derive(Default)]
pub(super) struct State {
    cache: Option<Arc<Cached>>,
    detailed: Option<bool>,
    vertical: UniformListScrollHandle,
}
impl State {
    pub(super) fn invalidate_size(&mut self) {
        self.cache = None;
        self.vertical = UniformListScrollHandle::new();
    }
    fn scroll(&self) -> ScrollHandle {
        self.vertical.0.borrow().base_handle.clone()
    }
}
impl Workbench {
    pub(super) fn reveal_graph_selection(&self) {
        let Some(layout) = &self.graph_ui.cache else {
            return;
        };
        let Some(selection) = self.navigation.current() else {
            return;
        };
        if selection.function.as_ref() != Some(&layout.review.entry) {
            return;
        }
        let Some(&block) = layout
            .sources
            .get(&(selection.location.space.clone(), selection.location.address))
        else {
            return;
        };
        let (row, _) = layout.geometry.cells[block];
        self.graph_ui
            .vertical
            .scroll_to_item(row, ScrollStrategy::Center);
        let scroll = self.graph_ui.scroll();
        let measured_width = f32::from(scroll.bounds().size.width);
        let width = if measured_width > 0. {
            measured_width
        } else {
            700.
        };
        let position = scroll.offset();
        let offset = -f32::from(position.x);
        let x = f32::from(layout.geometry.points[block].x);
        let scale = layout.geometry.scale;
        if x < offset || x + 320. * scale > offset + width {
            scroll.set_offset(point(px(-(x - 24. * scale).max(0.)), position.y));
        }
    }
    pub(super) fn graph_view(
        &mut self,
        review: Arc<FunctionReview>,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let Some(graph) = review.graph() else {
            return accessible_text(
                "graph-unavailable",
                "Control-flow reconstruction unavailable",
            )
            .p_4()
            .into_any_element();
        };
        let detailed = self.graph_ui.detailed.unwrap_or(graph.blocks.len() <= 200);
        let scale = self.code_scale();
        if self.graph_ui.cache.as_ref().is_none_or(|old| {
            !Arc::ptr_eq(&old.review, &review)
                || old.detailed != detailed
                || old.geometry.scale != scale
        }) {
            let Some(layout) = Cached::new(review, detailed, scale) else {
                return accessible_text("graph-invalid", "Graph has no valid inspectable blocks")
                    .p_4()
                    .into_any_element();
            };
            self.graph_ui.cache = Some(Arc::new(layout));
            self.reveal_graph_selection();
        }
        let Some(layout) = self.graph_ui.cache.clone() else {
            return div().into_any_element();
        };
        let selected_block = self
            .navigation
            .current()
            .and_then(|s| {
                layout
                    .sources
                    .get(&(s.location.space.clone(), s.location.address))
            })
            .copied();
        let header = div()
            .h(px(30.))
            .flex_shrink_0()
            .px_3()
            .flex()
            .items_center()
            .gap_2()
            .child(
                accessible_text(
                    "graph-count",
                    format!(
                        "{} blocks · {} connections",
                        layout.geometry.points.len(),
                        layout.geometry.edge_count
                    ),
                )
                .text_color(rgb(MUTED))
                .text_size(px(11.)),
            )
            .when(layout.geometry.edge_count > MAX_PAINTED_EDGES, |header| {
                header.child(
                    accessible_text("graph-edge-detail", "Dense connections summarized")
                        .text_size(px(11.))
                        .text_color(rgb(MUTED)),
                )
            })
            .child(div().flex_1())
            .child(
                command("Instructions")
                    .selected(detailed)
                    .accessibility_label("Show block instructions")
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.graph_ui.detailed = Some(!detailed);
                        this.graph_ui.cache = None;
                        this.graph_ui.vertical = UniformListScrollHandle::new();
                        cx.notify();
                    })),
            );
        let row_layout = layout.clone();
        let mut listing = uniform_list(
            "graph-rows",
            layout.geometry.rows.len(),
            cx.processor(move |this, visible: Range<usize>, window, cx| {
                let columns = visible_cells(
                    this.graph_ui.scroll().offset().x,
                    window.bounds().size.width,
                    COLUMN * row_layout.geometry.scale,
                );
                visible
                    .map(|row| {
                        let mut element = div()
                            .relative()
                            .h(px(row_layout.geometry.row_height))
                            .w(px(row_layout.geometry.width));
                        for &block in row_layout.geometry.nodes(row, columns.clone()) {
                            element = element.child(this.graph_node(
                                &row_layout,
                                block,
                                selected_block,
                                cx,
                            ));
                        }
                        element.into_any_element()
                    })
                    .collect()
            }),
        )
        .track_scroll(&self.graph_ui.vertical)
        .with_horizontal_sizing_behavior(ListHorizontalSizingBehavior::Unconstrained)
        .on_scroll(cx.listener(|this, event: &ScrollEvent, _, _| {
            if !this.trace.enabled {
                return;
            }
            let scroll = this.graph_ui.scroll();
            let at = scroll.offset();
            let limit = scroll.max_offset();
            this.event(
                "graph_scroll",
                json!({
                    "delta": format!("{:?}", event.delta),
                    "offset": [f32::from(at.x), f32::from(at.y)],
                    "maximum": [f32::from(limit.x), f32::from(limit.y)]
                }),
            );
        }))
        .size_full();
        // One native scroll owner handles both axes, culling and source reveals.
        listing.style().restrict_scroll_to_axis = Some(true);
        let scroll = self.graph_ui.scroll();
        let scrollbar = Scrollbar::horizontal(&scroll)
            .mode(ScrollbarMode::Always)
            .viewport_from_layout()
            .scroll_size(size(
                px(layout.geometry.width),
                px(layout.geometry.rows.len() as f32 * layout.geometry.row_height),
            ))
            .styles(|styles| {
                styles
                    .track(|style| style.bg(rgb(0x19191d).into()).width(px(12.)))
                    .thumb(|style| style.bg(rgb(0x68686f)).width(px(6.)))
            });
        let painted = layout.clone();
        let lines = canvas(
            |_, _, _| (),
            move |bounds, _, window, _| {
                // UniformList resolves deferred reveals during prepaint. Read
                // its final offset after all children have prepainted.
                let offset = scroll.offset();
                let rows = visible_cells(offset.y, bounds.size.height, painted.geometry.row_height);
                let columns =
                    visible_cells(offset.x, bounds.size.width, COLUMN * painted.geometry.scale);
                let origin = bounds.origin + offset;
                let edges = painted.geometry.edges(rows, columns);
                for (from, to) in edges {
                    let a = painted.geometry.points[from] + origin;
                    let b = painted.geometry.points[to] + origin;
                    let start = point(
                        a.x + px(155. * painted.geometry.scale),
                        a.y + px(painted.geometry.node_height),
                    );
                    let end = point(b.x + px(155. * painted.geometry.scale), b.y);
                    let mut path = PathBuilder::stroke(px(1.5));
                    path.move_to(start);
                    if end.y > start.y {
                        let mid = start.y + (end.y - start.y) / 2.;
                        path.line_to(point(start.x, mid));
                        path.line_to(point(end.x, mid));
                    } else {
                        let side = a.x.min(b.x) - px(12.);
                        path.line_to(point(start.x, start.y + px(16.)));
                        path.line_to(point(side, start.y + px(16.)));
                        path.line_to(point(side, end.y - px(12.)));
                        path.line_to(point(end.x, end.y - px(12.)));
                    }
                    path.line_to(end);
                    path.move_to(point(end.x - px(4.), end.y - px(6.)));
                    path.line_to(end);
                    path.line_to(point(end.x + px(4.), end.y - px(6.)));
                    if let Ok(path) = path.build() {
                        window.paint_path(path, rgb(0x7a9486));
                    }
                }
            },
        )
        .absolute()
        .inset_0();
        div()
            .size_full()
            .flex()
            .flex_col()
            .child(header)
            .child(
                div()
                    .id("graph")
                    .relative()
                    .flex_1()
                    .min_h_0()
                    .overflow_hidden()
                    .child(lines)
                    .child(listing)
                    .child(div().absolute().inset_0().child(scrollbar)),
            )
            .into_any_element()
    }
    fn graph_node(
        &mut self,
        layout: &Arc<Cached>,
        block_id: usize,
        selected_block: Option<usize>,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let review = layout.review.clone();
        let scale = layout.geometry.scale;
        let Some(graph) = review.graph() else {
            return div().into_any_element();
        };
        let Some(block) = graph.blocks.get(block_id) else {
            return div().into_any_element();
        };
        // Existing semantic labels, keyboard activation and checked tail menus follow.
        let location = block.start.clone();
        let selected = selected_block == Some(block.id);
        let instructions = layout.instructions[block.id].clone();
        let successors = if block.successors.len() <= 8 {
            format!("{:?}", block.successors)
        } else {
            format!(
                "{:?} · {} total",
                &block.successors[..8],
                block.successors.len()
            )
        };
        let function = review.entry.clone();
        let click = location.clone();
        let key = location.clone();
        let key_function = function.clone();
        let tail = layout.tail_proofs[block.id].and_then(|i| graph.tail_transfers.get(i));
        let description = tail.map_or_else(
            || {
                format!(
                    "Block {} at {}, successors {}",
                    block.id, location.address, successors
                )
            },
            |proof| {
                format!(
                    "Block {} at {}, {} tail targets",
                    block.id,
                    location.address,
                    proof.targets.len()
                )
            },
        );
        let body = div()
            .id(("block-select", block.id))
            .w_full()
            .role(Role::Button)
            .aria_label(SharedString::from(description))
            .focusable()
            .tab_stop(true)
            .cursor_pointer()
            .on_click(cx.listener(move |this, _, window, cx| {
                this.input("graph_block", window);
                this.visit(
                    Selection {
                        location: click.clone(),
                        function: Some(function.clone()),
                    },
                    cx,
                );
            }))
            .on_key_down(cx.listener(move |this, event: &KeyDownEvent, window, cx| {
                if event.keystroke.key == "enter" || event.keystroke.key == "space" {
                    this.input("graph_block_key", window);
                    this.visit(
                        Selection {
                            location: key.clone(),
                            function: Some(key_function.clone()),
                        },
                        cx,
                    );
                }
            }))
            .child(
                div()
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(format!("Block {}  {}", block.id, location.address)),
            )
            .child(
                div()
                    .mt_2()
                    .font_family("Menlo")
                    .text_size(px(11. * scale))
                    .flex()
                    .flex_col()
                    .children(
                        instructions
                            .into_iter()
                            .map(|line| div().overflow_hidden().text_ellipsis().child(line)),
                    ),
            );
        let footer = if let Some(proof) = tail {
            let source = proof.source.clone();
            let menu_review = Arc::clone(&review);
            let index = self.index.clone();
            let owner = cx.entity().downgrade();
            Button::new(SharedString::from(format!("tail-targets-{}-{}",source.space,source.address)))
                .label(format!("Tail targets · {}",proof.targets.len()))
                .ghost().small()
                .dropdown_menu(move |mut menu,_,_| {
                    if let Some(proof)=menu_review.graph().and_then(|graph|graph.tail_transfers.iter().find(|proof|proof.source==source)) {
                        for boundary in &proof.targets {
                            let target=boundary.entry.clone();
                            let name=index.as_ref().and_then(|i|i.functions.iter().find(|f|f.location==target)).map(|f|f.name.as_str());
                            let label=name.map_or_else(||target.address.to_string(),|name|format!("{name}  {}",target.address));
                            let available=matches!(menu_review.analysis.as_ref(),Some(lithosphere_app::review::Analysis::Program{program}) if program.units.iter().any(|u|u.function.entry==target));
                            let label=if available {label}else{format!("{label} (unavailable)")};
                            let owner=owner.clone();let expected=Arc::clone(&menu_review);
                            menu=menu.item(PopupMenuItem::new(label).disabled(!available).on_click(move |_,window,app| {
                                let _=owner.update(app,|this,cx| {
                                    if this.review.as_ref().is_none_or(|review|!Arc::ptr_eq(&review.data,&expected)) {
                                        this.event("tail_menu_stale",json!({}));return;
                                    }
                                    // The trigger belongs to the graph, which disappears on
                                    // navigation. Move focus to the persistent workbench before
                                    // dismissal can restore a now-detached trigger handle.
                                    this.root_focus.focus(window,cx);
                                    this.input("tail_target",window);
                                    this.view=View::Pseudocode;
                                    this.visit(Selection{location:target.clone(),function:Some(target.clone())},cx);
                                });
                            }));
                        }
                    }
                    menu
                }).into_any_element()
        } else {
            div()
                .text_color(rgb(MUTED))
                .text_size(px(11. * scale))
                .child(format!(
                    "{} instructions · successors {}",
                    block.instructions.len(),
                    successors
                ))
                .into_any_element()
        };
        let node = div()
            .id(("block", block.id))
            .absolute()
            .left(layout.geometry.points[block.id].x)
            .top(px(24. * scale))
            .w(px(320. * scale))
            .h(px(layout.geometry.node_height))
            .p(px(12. * scale))
            .text_size(px(13. * scale))
            .rounded_md()
            .bg(rgb(if selected { SELECTED } else { PANEL }))
            .border_1()
            .border_color(rgb(0x4b5b53))
            .child(body)
            .child(div().mt_2().child(footer));
        node.into_any_element()
    }
}

#[cfg(test)]
mod tests {
    use super::Geometry;
    #[test]
    fn enlarged_graph_preserves_source_cells_and_viewport_topology() {
        let successors = vec![vec![1, 2, 3], vec![4], vec![4], vec![4], vec![]];
        let normal = Geometry::new(0, successors.clone(), true).unwrap();
        let large = Geometry::new(0, successors, true).unwrap().scaled(2.);
        assert_eq!(normal.cells, large.cells);
        let source = large.points[2];
        let columns = super::visible_cells(-source.x, gpui::px(640.), super::COLUMN * large.scale);
        assert!(large.nodes(1, columns.clone()).contains(&2));
        assert!(large.edges(1..2, columns).contains(&(0, 2)));
        assert!(large.points[2].x + gpui::px(640.) < large.points[3].x);
        assert!(large.points[2].y + gpui::px(large.node_height) < large.points[4].y);
    }
    #[test]
    fn deep_graph_queries_only_the_requested_rows_and_neighbour_edges() {
        let successors = (0..10_000)
            .map(|i| if i < 9999 { vec![i + 1] } else { vec![] })
            .collect();
        let graph = Geometry::new(0, successors, true).unwrap();
        assert_eq!(graph.nodes(5000, 0..2), &[5000]);
        assert_eq!(
            graph.edges(5000..5003, 0..2),
            vec![(4999, 5000), (5000, 5001), (5001, 5002), (5002, 5003)]
        );
        assert_eq!(graph.points.len(), 10_000);
    }
    #[test]
    fn wide_graph_queries_keep_incoming_connections_from_offscreen_sources() {
        let mut successors = vec![vec![]; 10_000];
        successors[0] = (1..10_000).collect();
        let graph = Geometry::new(0, successors, false).unwrap();
        assert_eq!(graph.nodes(1, 2000..2003), &[2001, 2002, 2003]);
        assert_eq!(
            graph.edges(1..2, 2000..2003),
            vec![(0, 2001), (0, 2002), (0, 2003)]
        );
        assert!(graph.edges(0..2, 0..10_000).len() <= super::MAX_PAINTED_EDGES);
        assert_eq!(graph.successors[0].len(), 9999); // Drawing never truncates facts.
    }
    #[test]
    fn invalid_topology_is_explicit_and_unreachable_blocks_remain_addressable() {
        assert!(Geometry::new(1, vec![vec![]], true).is_none());
        assert!(Geometry::new(0, vec![vec![1]], true).is_none());
        let graph = Geometry::new(0, vec![vec![1], vec![], vec![], vec![], vec![]], true).unwrap();
        assert_eq!(graph.nodes(5, 0..10), &[2, 3, 4]);
        assert_eq!(graph.nodes(5, 1..2), &[3]);
        assert!(graph.nodes(100, 0..10).is_empty());
    }
}
