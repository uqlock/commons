//! Theme layouts: how the window is arranged, as a tree of regions holding the pieces
//! the browser draws, chosen per layout setting (ADR 0031).
//!
//! A layout is data from outside the browser, written as JSON or compiled from JSX by
//! the JavaScript SDK, so it is parsed as hostile input: unknown, repeated and `null`
//! fields are refused, objects cannot be written as arrays, values are typed, and the
//! tree is bounded in depth and size. A layout can hide or misplace what the browser
//! must always show (the address field with its lock, the page, the tabs, the window's
//! draggable title bar), and which of them it shows depends on the settings it reads.
//! It is therefore checked once for every combination of the settings it reads, and
//! refused whole if any combination breaks a rule; the error names the combination.
//!
//! The rules come in two kinds. The invariants of ADR 0031 hold for any layout. The
//! arrangement rules say what the browser's views can draw today: one top bar across
//! the window above a row of the sidebar and the page area, the developer tools' dock
//! beside the page, and each region's pieces in the browser's order. A layout the
//! browser could not draw as written is refused rather than drawn differently.

use crate::quote;
use serde::{Deserialize, Deserializer, Serialize};
use std::fmt;
use std::ops::RangeInclusive;

/// Deepest nesting of nodes, the window included.
pub const MAX_DEPTH: usize = 16;
/// Most nodes in a layout, both branches of every `when` counted.
pub const MAX_NODES: usize = 256;
/// Widths a sidebar may have, in DIP: as narrow as the browser's compact sidebar (a
/// column of icons) and at most a third of a 1200 DIP window.
pub const SIDEBAR_WIDTH: RangeInclusive<u16> = 52..=400;
/// Heights a top bar may have, in DIP: one row of controls of the interface's sizes.
pub const TOP_BAR_HEIGHT: RangeInclusive<u16> = 32..=64;
/// The smallest page area a layout must leave, in DIP: width and height.
pub const PAGE_MIN: (u32, u32) = (400, 300);
/// What the browser keeps around the page area along each axis, in DIP: its margin on
/// both sides (`PAGE_MARGIN` in `shell/layout.rs` is 8; counted on both sides even
/// where a region brings its own gap, so the check errs towards refusing).
pub const PAGE_GAPS: u32 = 16;
/// The window height the page's minimum is checked at, in DIP: below it no layout is
/// expected to fit.
pub const REFERENCE_HEIGHT: u32 = 540;

/// Where the address field is (the `address_bar` setting).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AddressBar {
    Sidebar,
    Top,
}

/// Which side of the pages the sidebar is on (the `sidebar_side` setting).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SidebarSide {
    Left,
    Right,
}

/// Where the developer tools' dock is (the `dock_side` setting).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DockSide {
    Right,
    Bottom,
}

/// The window's width, in three classes, so a layout can change with the window
/// without depending on exact sizes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WidthClass {
    /// Below 960 DIP.
    Narrow,
    /// 960 to 1599 DIP.
    Regular,
    /// 1600 DIP and wider.
    Wide,
}

impl WidthClass {
    /// Every class, narrowest first.
    pub const ALL: [WidthClass; 3] = [Self::Narrow, Self::Regular, Self::Wide];

    /// The class of a window `width` DIP wide.
    pub fn of(width: i32) -> WidthClass {
        match width {
            ..960 => Self::Narrow,
            960..1600 => Self::Regular,
            _ => Self::Wide,
        }
    }

    /// The width the page's minimum is checked at: the narrowest window of the class.
    /// A narrow window has no lower bound, so 720 DIP stands for it: the narrowest
    /// window a layout is expected to fit.
    pub fn reference_width(self) -> u32 {
        match self {
            Self::Narrow => 720,
            Self::Regular => 960,
            Self::Wide => 1600,
        }
    }
}

/// The values a layout can read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Settings {
    pub address_bar: AddressBar,
    pub sidebar_side: SidebarSide,
    pub compact: bool,
    pub dock_side: DockSide,
    pub width: WidthClass,
}

/// One value a layout can read, named by its binding (`/settings/address_bar`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Setting {
    AddressBar,
    SidebarSide,
    Compact,
    DockSide,
    Width,
}

impl Setting {
    /// Every setting a layout can read.
    pub const ALL: [Setting; 5] = [
        Self::AddressBar,
        Self::SidebarSide,
        Self::Compact,
        Self::DockSide,
        Self::Width,
    ];

    /// The binding a layout names it by.
    pub fn binding(self) -> &'static str {
        match self {
            Self::AddressBar => "/settings/address_bar",
            Self::SidebarSide => "/settings/sidebar_side",
            Self::Compact => "/settings/compact",
            Self::DockSide => "/settings/dock_side",
            Self::Width => "/window/width",
        }
    }

    fn from_binding(binding: &str) -> Option<Setting> {
        Self::ALL.into_iter().find(|s| s.binding() == binding)
    }

    /// Every value the setting can have.
    fn values(self) -> Vec<Value> {
        match self {
            Self::AddressBar => vec![
                Value::AddressBar(AddressBar::Sidebar),
                Value::AddressBar(AddressBar::Top),
            ],
            Self::SidebarSide => vec![
                Value::SidebarSide(SidebarSide::Left),
                Value::SidebarSide(SidebarSide::Right),
            ],
            Self::Compact => vec![Value::Compact(false), Value::Compact(true)],
            Self::DockSide => vec![
                Value::DockSide(DockSide::Right),
                Value::DockSide(DockSide::Bottom),
            ],
            Self::Width => WidthClass::ALL.into_iter().map(Value::Width).collect(),
        }
    }
}

/// A value of one setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Value {
    AddressBar(AddressBar),
    SidebarSide(SidebarSide),
    Compact(bool),
    DockSide(DockSide),
    Width(WidthClass),
}

impl Value {
    fn setting(self) -> Setting {
        match self {
            Self::AddressBar(_) => Setting::AddressBar,
            Self::SidebarSide(_) => Setting::SidebarSide,
            Self::Compact(_) => Setting::Compact,
            Self::DockSide(_) => Setting::DockSide,
            Self::Width(_) => Setting::Width,
        }
    }

    /// The value as `theme.json` writes it.
    fn json(self) -> serde_json::Value {
        let text = match self {
            Self::Compact(on) => return serde_json::Value::Bool(on),
            Self::AddressBar(AddressBar::Sidebar) => "sidebar",
            Self::AddressBar(AddressBar::Top) => "top",
            Self::SidebarSide(SidebarSide::Left) => "left",
            Self::SidebarSide(SidebarSide::Right) => "right",
            Self::DockSide(DockSide::Right) => "right",
            Self::DockSide(DockSide::Bottom) => "bottom",
            Self::Width(WidthClass::Narrow) => "narrow",
            Self::Width(WidthClass::Regular) => "regular",
            Self::Width(WidthClass::Wide) => "wide",
        };
        serde_json::Value::String(text.to_string())
    }

    fn of(settings: &Settings, setting: Setting) -> Value {
        match setting {
            Setting::AddressBar => Self::AddressBar(settings.address_bar),
            Setting::SidebarSide => Self::SidebarSide(settings.sidebar_side),
            Setting::Compact => Self::Compact(settings.compact),
            Setting::DockSide => Self::DockSide(settings.dock_side),
            Setting::Width => Self::Width(settings.width),
        }
    }
}

impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self.setting() {
            Setting::AddressBar => "address_bar",
            Setting::SidebarSide => "sidebar_side",
            Setting::Compact => "compact",
            Setting::DockSide => "dock_side",
            Setting::Width => "width",
        };
        write!(f, "{name} {}", self.json())
    }
}

/// How a test compares the setting with its value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "ts"), derive(ts_rs::TS), ts(export, export_to = crate::SDK_BINDINGS))]
#[serde(rename_all = "snake_case")]
pub enum LayoutOp {
    Eq,
    Ne,
}

/// A test as `theme.json` writes it: the same shape as a widget's `when` test.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "ts"), derive(ts_rs::TS), ts(export, export_to = crate::SDK_BINDINGS))]
#[serde(deny_unknown_fields)]
pub struct LayoutTest {
    /// One of the bindings of [`Setting::binding`].
    pub bind: String,
    pub op: LayoutOp,
    /// A value of the setting: `true` or `false` for `compact`, a name for the others.
    #[cfg_attr(any(test, feature = "ts"), ts(type = "string | boolean"))]
    pub value: serde_json::Value,
}

/// A checked test: the setting, its value and whether they must be equal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Test {
    pub value: Value,
    pub equal: bool,
}

impl Test {
    fn holds(self, settings: &Settings) -> bool {
        (Value::of(settings, self.value.setting()) == self.value) == self.equal
    }
}

impl TryFrom<LayoutTest> for Test {
    type Error = String;

    fn try_from(raw: LayoutTest) -> Result<Test, String> {
        let setting = Setting::from_binding(&raw.bind).ok_or_else(|| {
            format!(
                "{} is not a setting a layout can read; use one of {}",
                quote(&raw.bind),
                Setting::ALL.map(Setting::binding).join(", ")
            )
        })?;
        let value = setting
            .values()
            .into_iter()
            .find(|v| v.json() == raw.value)
            .ok_or_else(|| {
                let allowed: Vec<String> = setting
                    .values()
                    .iter()
                    .map(|v| v.json().to_string())
                    .collect();
                let written = match &raw.value {
                    serde_json::Value::String(s) => quote(s),
                    serde_json::Value::Bool(b) => b.to_string(),
                    _ => "a value that is neither text nor true or false".to_string(),
                };
                format!(
                    "{} cannot be {written}; it is one of {}",
                    raw.bind,
                    allowed.join(", ")
                )
            })?;
        Ok(Test {
            value,
            equal: raw.op == LayoutOp::Eq,
        })
    }
}

impl From<Test> for LayoutTest {
    fn from(test: Test) -> LayoutTest {
        LayoutTest {
            bind: test.value.setting().binding().to_string(),
            op: if test.equal {
                LayoutOp::Eq
            } else {
                LayoutOp::Ne
            },
            value: test.value.json(),
        }
    }
}

impl Serialize for Test {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        LayoutTest::from(*self).serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Test {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Test, D::Error> {
        let raw = LayoutTest::deserialize(deserializer)?;
        Test::try_from(raw).map_err(serde::de::Error::custom)
    }
}

/// Widget placements a layout may put in a region (`docs/plugins/widgets.md`, section
/// 3): the top bar's and the sidebar's. The others belong to pieces the browser places
/// itself (tabs, the address field, pages, menus).
pub const PLACEMENTS: &[(&str, Region)] = &[
    ("titlebar.leading", Region::TopBar),
    ("titlebar.center", Region::TopBar),
    ("titlebar.trailing", Region::TopBar),
    ("sidebar.top", Region::Sidebar),
    ("sidebar.between", Region::Sidebar),
    ("sidebar.bottom", Region::Sidebar),
    ("sidebar.panel", Region::Sidebar),
    ("sidebar.compact", Region::Sidebar),
    ("footer", Region::Sidebar),
    ("status", Region::Sidebar),
];

/// The regions that hold pieces: each is one view of the UI page.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Region {
    TopBar,
    Sidebar,
}

/// A node of a layout, as `theme.json` writes it (`"kind"` names it).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "ts"), derive(ts_rs::TS), ts(export, export_to = crate::SDK_BINDINGS))]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum LayoutNode {
    /// The whole window; only the root.
    Window { children: Vec<LayoutNode> },
    /// The bar across the top of the window, which is its title bar.
    TopBar {
        /// In DIP, within [`TOP_BAR_HEIGHT`].
        height: u16,
        children: Vec<LayoutNode>,
    },
    /// The sidebar beside the pages.
    Sidebar {
        /// In DIP, within [`SIDEBAR_WIDTH`].
        width: u16,
        children: Vec<LayoutNode>,
    },
    /// Regions side by side.
    Row { children: Vec<LayoutNode> },
    /// Regions one above the other.
    Column { children: Vec<LayoutNode> },
    /// The page area: the tab's page, or two in split view.
    Page {},
    /// The developer tools' dock (on profiles that have it).
    Dock {},
    /// The tabs as a vertical list, with the pinned tabs above it.
    TabList {},
    /// The address field with its lock.
    Omnibox {},
    /// Home, back, forward and reload.
    NavButtons {},
    /// The workspace switcher.
    Workspaces {},
    /// The profile button, which starts the footer row.
    Footer {},
    /// The downloads button.
    Downloads {},
    /// Empty space; in the top bar it moves the window.
    Spacer {},
    /// Where widgets of a placement go.
    Placement { id: String },
    /// `then` when the test holds, otherwise `else` (or nothing).
    When {
        #[cfg_attr(any(test, feature = "ts"), ts(as = "LayoutTest"))]
        test: Test,
        then: Box<LayoutNode>,
        #[serde(
            rename = "else",
            default,
            deserialize_with = "present",
            skip_serializing_if = "Option::is_none"
        )]
        #[cfg_attr(any(test, feature = "ts"), ts(optional))]
        otherwise: Option<Box<LayoutNode>>,
    },
}

/// A field that is written must have a value: `null` is refused rather than read as
/// absent, so a file means one thing.
fn present<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Box<LayoutNode>>, D::Error> {
    Box::<LayoutNode>::deserialize(deserializer).map(Some)
}

/// What a region of an arranged window holds, in order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[cfg_attr(any(test, feature = "ts"), derive(ts_rs::TS), ts(export, export_to = crate::UI_BINDINGS))]
#[serde(rename_all = "snake_case")]
pub enum Piece {
    TabList,
    Omnibox,
    NavButtons,
    Workspaces,
    Footer,
    Downloads,
    Spacer,
    /// Where the widgets of a placement of [`PLACEMENTS`] go, by its id.
    Placement(&'static str),
}

impl Piece {
    fn name(self) -> String {
        match self {
            Self::TabList => "tab_list".into(),
            Self::Omnibox => "omnibox".into(),
            Self::NavButtons => "nav_buttons".into(),
            Self::Workspaces => "workspaces".into(),
            Self::Footer => "footer".into(),
            Self::Downloads => "downloads".into(),
            Self::Spacer => "spacer".into(),
            Self::Placement(id) => format!("placement {id}"),
        }
    }
}

/// The browser's order of the pieces of the sidebar, top to bottom: a sidebar holds a
/// selection of them in this order (placements anywhere).
const SIDEBAR_ORDER: &[Piece] = &[
    Piece::Omnibox,
    Piece::TabList,
    Piece::Footer,
    Piece::Workspaces,
    Piece::Downloads,
];

/// One region of an arranged window and what it holds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(any(test, feature = "ts"), derive(ts_rs::TS), ts(export, export_to = crate::UI_BINDINGS))]
pub struct Bar {
    /// Width of a sidebar or height of a top bar, in DIP.
    pub size: u16,
    pub pieces: Vec<Piece>,
}

/// A layout as the browser's views draw it for one combination of settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(any(test, feature = "ts"), derive(ts_rs::TS), ts(export, export_to = crate::UI_BINDINGS))]
#[serde(rename_all = "camelCase")]
pub struct Arrangement {
    /// Across the window above everything else; its height is `size`.
    pub top_bar: Bar,
    /// Beside the page area, on `sidebar_side`; its width is `size`.
    pub sidebar: Bar,
    #[cfg_attr(any(test, feature = "ts"), ts(type = "\"left\" | \"right\""))]
    pub sidebar_side: SidebarSide,
    /// Where the dock is, beside or below the page.
    #[cfg_attr(any(test, feature = "ts"), ts(type = "\"right\" | \"bottom\""))]
    pub dock_side: DockSide,
}

impl Serialize for SidebarSide {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(match self {
            Self::Left => "left",
            Self::Right => "right",
        })
    }
}

impl Serialize for DockSide {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(match self {
            Self::Right => "right",
            Self::Bottom => "bottom",
        })
    }
}

impl Arrangement {
    /// Whether `piece` is in `region`.
    pub fn holds(&self, region: Region, piece: Piece) -> bool {
        match region {
            Region::TopBar => self.top_bar.pieces.contains(&piece),
            Region::Sidebar => self.sidebar.pieces.contains(&piece),
        }
    }
}

/// Why a layout is refused: the rule, and the settings under which it breaks when it
/// breaks only under some.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LayoutError {
    /// The values of the settings the layout reads, in the combination that broke the
    /// rule; empty when the rule does not depend on them.
    pub when: Vec<Value>,
    pub problem: String,
}

impl LayoutError {
    fn new(problem: impl Into<String>) -> Self {
        LayoutError {
            when: Vec::new(),
            problem: problem.into(),
        }
    }
}

impl fmt::Display for LayoutError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("layout")?;
        if !self.when.is_empty() {
            let when: Vec<String> = self.when.iter().map(Value::to_string).collect();
            write!(f, " with {}", when.join(", "))?;
        }
        write!(f, ": {}", self.problem)
    }
}

impl std::error::Error for LayoutError {}

/// A layout that passed every check, in every combination of the settings it reads.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(transparent)]
pub struct Layout {
    root: LayoutNode,
    #[serde(skip)]
    reads: Vec<Setting>,
}

impl Layout {
    /// Checks a layout read from `theme.json`. `text` is the layout's JSON; it is read
    /// on its own (not from an already parsed value) so that repeated fields, which a
    /// parsed value has already merged, are refused.
    pub fn parse(text: &str) -> Result<Layout, LayoutError> {
        let loose: serde_json::Value = serde_json::from_str(text)
            .map_err(|e| LayoutError::new(format!("is not JSON: {e}")))?;
        refuse_arrays(&loose)?;
        let root: LayoutNode =
            serde_json::from_str(text).map_err(|e| LayoutError::new(e.to_string()))?;
        Layout::check(root)
    }

    /// Checks a layout tree.
    pub fn check(root: LayoutNode) -> Result<Layout, LayoutError> {
        let mut count = 0;
        structure(&root, Context::Root, 1, &mut count)?;
        let mut reads = Vec::new();
        settings_read(&root, &mut reads);
        reads.sort_unstable();
        reads.dedup();
        let layout = Layout { root, reads };
        for settings in layout.combinations() {
            layout
                .arrange_checked(&settings)
                .map_err(|(problem, page)| {
                    // The page's size depends on the window's width whether the layout
                    // reads it or not.
                    let mut named = layout.reads.clone();
                    if page && !named.contains(&Setting::Width) {
                        named.push(Setting::Width);
                    }
                    LayoutError {
                        when: named.iter().map(|s| Value::of(&settings, *s)).collect(),
                        problem,
                    }
                })?;
        }
        Ok(layout)
    }

    /// The settings the layout reads; it arranges the window the same whatever the
    /// others are.
    pub fn reads(&self) -> &[Setting] {
        &self.reads
    }

    /// The layout's tree.
    pub fn root(&self) -> &LayoutNode {
        &self.root
    }

    /// The window as the layout arranges it under `settings`. Every combination passed
    /// [`Layout::check`], so this cannot fail for a checked layout.
    pub fn arrange(&self, settings: &Settings) -> Result<Arrangement, LayoutError> {
        self.arrange_checked(settings)
            .map_err(|(problem, _)| LayoutError::new(problem))
    }

    /// Every combination of the settings the layout reads and of the window's width
    /// classes, which decide whether the page keeps its minimum; the other settings
    /// keep one value.
    fn combinations(&self) -> Vec<Settings> {
        let mut all = vec![Settings {
            address_bar: AddressBar::Sidebar,
            sidebar_side: SidebarSide::Left,
            compact: false,
            dock_side: DockSide::Right,
            width: WidthClass::Regular,
        }];
        let mut varied = self.reads.clone();
        if !varied.contains(&Setting::Width) {
            varied.push(Setting::Width);
        }
        for setting in &varied {
            all = all
                .into_iter()
                .flat_map(|base| {
                    setting.values().into_iter().map(move |value| {
                        let mut s = base;
                        match value {
                            Value::AddressBar(v) => s.address_bar = v,
                            Value::SidebarSide(v) => s.sidebar_side = v,
                            Value::Compact(v) => s.compact = v,
                            Value::DockSide(v) => s.dock_side = v,
                            Value::Width(v) => s.width = v,
                        }
                        s
                    })
                })
                .collect();
        }
        all
    }

    /// The arrangement under `settings`, or the rule it breaks and whether that rule is
    /// the page's minimum size.
    fn arrange_checked(&self, settings: &Settings) -> Result<Arrangement, (String, bool)> {
        let window = resolve(&self.root, settings)
            .pop()
            .ok_or(("the window is missing".to_string(), false))?;
        invariants(&window).map_err(|e| (e, false))?;
        let arrangement = arrangement(&window).map_err(|e| (e, false))?;
        let width = settings.width.reference_width();
        let page_width = width
            .saturating_sub(u32::from(arrangement.sidebar.size))
            .saturating_sub(PAGE_GAPS);
        let page_height = REFERENCE_HEIGHT
            .saturating_sub(u32::from(arrangement.top_bar.size))
            .saturating_sub(PAGE_GAPS);
        if page_width < PAGE_MIN.0 || page_height < PAGE_MIN.1 {
            return Err((
                format!(
                    "leaves the page {page_width} by {page_height} DIP in a window of {width} \
                     by {REFERENCE_HEIGHT}, below the {} by {} required",
                    PAGE_MIN.0, PAGE_MIN.1
                ),
                true,
            ));
        }
        Ok(arrangement)
    }
}

/// Where a node stands, which decides what it may be.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Context {
    Root,
    /// Inside the window, a row or a column.
    Regions,
    /// Inside a top bar or a sidebar.
    Pieces(Region),
}

fn kind(node: &LayoutNode) -> &'static str {
    match node {
        LayoutNode::Window { .. } => "window",
        LayoutNode::TopBar { .. } => "top_bar",
        LayoutNode::Sidebar { .. } => "sidebar",
        LayoutNode::Row { .. } => "row",
        LayoutNode::Column { .. } => "column",
        LayoutNode::Page {} => "page",
        LayoutNode::Dock {} => "dock",
        LayoutNode::TabList {} => "tab_list",
        LayoutNode::Omnibox {} => "omnibox",
        LayoutNode::NavButtons {} => "nav_buttons",
        LayoutNode::Workspaces {} => "workspaces",
        LayoutNode::Footer {} => "footer",
        LayoutNode::Downloads {} => "downloads",
        LayoutNode::Spacer {} => "spacer",
        LayoutNode::Placement { .. } => "placement",
        LayoutNode::When { .. } => "when",
    }
}

/// The checks that do not depend on the settings: where each node may stand, sizes,
/// placements, depth and size of the tree.
fn structure(
    node: &LayoutNode,
    context: Context,
    depth: usize,
    count: &mut usize,
) -> Result<(), LayoutError> {
    *count += 1;
    if *count > MAX_NODES {
        return Err(LayoutError::new(format!("has more than {MAX_NODES} nodes")));
    }
    if depth > MAX_DEPTH {
        return Err(LayoutError::new(format!(
            "is nested deeper than {MAX_DEPTH} levels"
        )));
    }
    let misplaced = |what: &str| {
        Err(LayoutError::new(format!(
            "{} cannot stand {what}",
            kind(node)
        )))
    };
    let children = |nodes: &[LayoutNode], inner: Context, count: &mut usize| {
        nodes
            .iter()
            .try_for_each(|child| structure(child, inner, depth + 1, count))
    };
    match (node, context) {
        (LayoutNode::Window { children: c }, Context::Root) => children(c, Context::Regions, count),
        (LayoutNode::Window { .. }, _) => misplaced("anywhere but at the root"),
        (_, Context::Root) => Err(LayoutError::new(format!(
            "starts with {}, not a window",
            kind(node)
        ))),
        (
            LayoutNode::When {
                then, otherwise, ..
            },
            _,
        ) => {
            structure(then, context, depth + 1, count)?;
            match otherwise {
                Some(other) => structure(other, context, depth + 1, count),
                None => Ok(()),
            }
        }
        (
            LayoutNode::TopBar {
                height,
                children: c,
            },
            Context::Regions,
        ) => {
            if !TOP_BAR_HEIGHT.contains(height) {
                return Err(LayoutError::new(format!(
                    "top_bar height {height} is outside {} to {} DIP",
                    TOP_BAR_HEIGHT.start(),
                    TOP_BAR_HEIGHT.end()
                )));
            }
            children(c, Context::Pieces(Region::TopBar), count)
        }
        (LayoutNode::Sidebar { width, children: c }, Context::Regions) => {
            if !SIDEBAR_WIDTH.contains(width) {
                return Err(LayoutError::new(format!(
                    "sidebar width {width} is outside {} to {} DIP",
                    SIDEBAR_WIDTH.start(),
                    SIDEBAR_WIDTH.end()
                )));
            }
            children(c, Context::Pieces(Region::Sidebar), count)
        }
        (
            LayoutNode::Row { children: c } | LayoutNode::Column { children: c },
            Context::Regions,
        ) => children(c, Context::Regions, count),
        (LayoutNode::Page {} | LayoutNode::Dock {}, Context::Regions) => Ok(()),
        (
            LayoutNode::TopBar { .. }
            | LayoutNode::Sidebar { .. }
            | LayoutNode::Row { .. }
            | LayoutNode::Column { .. }
            | LayoutNode::Page {}
            | LayoutNode::Dock {},
            Context::Pieces(_),
        ) => misplaced("inside a top_bar or a sidebar"),
        (LayoutNode::Placement { id }, Context::Pieces(region)) => {
            match PLACEMENTS.iter().find(|(name, _)| name == id) {
                None => Err(LayoutError::new(format!(
                    "placement {} is not a placement a layout can place",
                    quote(id)
                ))),
                Some((_, home)) if *home != region => Err(LayoutError::new(format!(
                    "placement {id} belongs in the {}",
                    region_name(*home)
                ))),
                Some(_) => Ok(()),
            }
        }
        (_, Context::Pieces(_)) => Ok(()),
        (_, Context::Regions) => misplaced("outside a top_bar or a sidebar"),
    }
}

fn region_name(region: Region) -> &'static str {
    match region {
        Region::TopBar => "top_bar",
        Region::Sidebar => "sidebar",
    }
}

/// Adds the settings the tests under `node` read to `out`.
fn settings_read(node: &LayoutNode, out: &mut Vec<Setting>) {
    match node {
        LayoutNode::When {
            test,
            then,
            otherwise,
        } => {
            out.push(test.value.setting());
            settings_read(then, out);
            if let Some(other) = otherwise {
                settings_read(other, out);
            }
        }
        LayoutNode::Window { children }
        | LayoutNode::TopBar { children, .. }
        | LayoutNode::Sidebar { children, .. }
        | LayoutNode::Row { children }
        | LayoutNode::Column { children } => {
            children.iter().for_each(|c| settings_read(c, out));
        }
        _ => {}
    }
}

/// `node` under `settings`, without `when` nodes: none, one or (for a container) one
/// node whose children are resolved the same way.
fn resolve(node: &LayoutNode, settings: &Settings) -> Vec<LayoutNode> {
    let all = |children: &[LayoutNode]| -> Vec<LayoutNode> {
        children.iter().flat_map(|c| resolve(c, settings)).collect()
    };
    match node {
        LayoutNode::When {
            test,
            then,
            otherwise,
        } => {
            if test.holds(settings) {
                resolve(then, settings)
            } else {
                otherwise
                    .as_ref()
                    .map(|o| resolve(o, settings))
                    .unwrap_or_default()
            }
        }
        LayoutNode::Window { children } => vec![LayoutNode::Window {
            children: all(children),
        }],
        LayoutNode::TopBar { height, children } => vec![LayoutNode::TopBar {
            height: *height,
            children: all(children),
        }],
        LayoutNode::Sidebar { width, children } => vec![LayoutNode::Sidebar {
            width: *width,
            children: all(children),
        }],
        LayoutNode::Row { children } => vec![LayoutNode::Row {
            children: all(children),
        }],
        LayoutNode::Column { children } => vec![LayoutNode::Column {
            children: all(children),
        }],
        other => vec![other.clone()],
    }
}

/// Every node of a resolved tree, depth first.
fn walk<'a>(node: &'a LayoutNode, out: &mut Vec<&'a LayoutNode>) {
    out.push(node);
    if let LayoutNode::Window { children }
    | LayoutNode::TopBar { children, .. }
    | LayoutNode::Sidebar { children, .. }
    | LayoutNode::Row { children }
    | LayoutNode::Column { children } = node
    {
        children.iter().for_each(|c| walk(c, out));
    }
}

/// ADR 0031's invariants on a resolved window: one address field (its lock is part of
/// it), one page area, one tab list, one title bar to move the window by, the dock
/// beside the page, and no piece shown twice.
fn invariants(window: &LayoutNode) -> Result<(), String> {
    let mut nodes = Vec::new();
    walk(window, &mut nodes);
    let count = |name: &str| nodes.iter().filter(|n| kind(n) == name).count();
    let exactly_one = |name: &str, what: &str| match count(name) {
        1 => Ok(()),
        0 => Err(format!("has no {name}: {what} must always be shown")),
        n => Err(format!("has {n} of {name}: {what} must be shown once")),
    };
    exactly_one("omnibox", "the address field with its lock")?;
    exactly_one("page", "the page area")?;
    exactly_one("tab_list", "the tab list")?;
    exactly_one(
        "top_bar",
        "the top bar, the window's title bar, by which it is moved,",
    )?;
    exactly_one(
        "sidebar",
        "the sidebar, where prompts and permission requests rise,",
    )?;
    exactly_one("dock", "the developer tools' dock")?;
    for piece in ["nav_buttons", "workspaces", "footer", "downloads"] {
        if count(piece) > 1 {
            return Err(format!(
                "has {} of {piece}: a piece is shown once",
                count(piece)
            ));
        }
    }
    let mut placements: Vec<&str> = nodes
        .iter()
        .filter_map(|n| match n {
            LayoutNode::Placement { id } => Some(id.as_str()),
            _ => None,
        })
        .collect();
    placements.sort_unstable();
    if let Some(twice) = placements.windows(2).find(|w| w[0] == w[1]) {
        return Err(format!("places {} twice", twice[0]));
    }
    // The window's draggable space: the top bar's empty space moves the window
    // (ADR 0015), so it keeps some.
    for node in &nodes {
        if let LayoutNode::TopBar { children, .. } = node
            && !children.iter().any(|c| matches!(c, LayoutNode::Spacer {}))
        {
            return Err(
                "has no spacer in the top_bar: the bar's empty space moves the window".to_string(),
            );
        }
    }
    Ok(())
}

/// What the browser's views draw for a resolved window, or why they cannot draw it.
fn arrangement(window: &LayoutNode) -> Result<Arrangement, String> {
    const SHAPE: &str = "the browser can arrange a window only as a top_bar above a row of \
                         the sidebar and the page area, where the page area is a row or a \
                         column of the page and then the dock";
    let LayoutNode::Window { children } = window else {
        return Err(SHAPE.to_string());
    };
    let [
        LayoutNode::TopBar {
            height,
            children: bar,
        },
        LayoutNode::Row { children: row },
    ] = children.as_slice()
    else {
        return Err(SHAPE.to_string());
    };
    let (sidebar, stage, sidebar_side) = match row.as_slice() {
        [s @ LayoutNode::Sidebar { .. }, stage] => (s, stage, SidebarSide::Left),
        [stage, s @ LayoutNode::Sidebar { .. }] => (s, stage, SidebarSide::Right),
        _ => return Err(SHAPE.to_string()),
    };
    let LayoutNode::Sidebar {
        width,
        children: side,
    } = sidebar
    else {
        return Err(SHAPE.to_string());
    };
    let dock_side = match stage {
        LayoutNode::Row { children }
            if matches!(
                children.as_slice(),
                [LayoutNode::Page {}, LayoutNode::Dock {}]
            ) =>
        {
            DockSide::Right
        }
        LayoutNode::Column { children }
            if matches!(
                children.as_slice(),
                [LayoutNode::Page {}, LayoutNode::Dock {}]
            ) =>
        {
            DockSide::Bottom
        }
        _ => return Err(SHAPE.to_string()),
    };
    let top_bar = pieces(bar)?;
    if top_bar.iter().any(|p| {
        !matches!(
            p,
            Piece::NavButtons | Piece::Omnibox | Piece::Spacer | Piece::Placement(_)
        )
    }) {
        return Err(
            "the top_bar can hold only nav_buttons, the omnibox, spacers and its \
                    placements"
                .to_string(),
        );
    }
    if top_bar
        .iter()
        .position(|p| *p == Piece::NavButtons)
        .is_some_and(|i| i != 0)
    {
        return Err("nav_buttons must come first in the top_bar".to_string());
    }
    let sidebar = pieces(side)?;
    let mut order = SIDEBAR_ORDER.iter();
    for piece in &sidebar {
        match piece {
            Piece::Placement(_) => {}
            Piece::NavButtons | Piece::Spacer => {
                return Err(format!("the sidebar cannot hold {} yet", piece.name()));
            }
            _ if order.any(|p| p == piece) => {}
            _ => {
                return Err(format!(
                    "the sidebar holds its pieces in the order {}",
                    SIDEBAR_ORDER
                        .iter()
                        .map(|p| p.name())
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
        }
    }
    Ok(Arrangement {
        top_bar: Bar {
            size: *height,
            pieces: top_bar,
        },
        sidebar: Bar {
            size: *width,
            pieces: sidebar,
        },
        sidebar_side,
        dock_side,
    })
}

/// The pieces of a resolved region, in order.
fn pieces(children: &[LayoutNode]) -> Result<Vec<Piece>, String> {
    children
        .iter()
        .map(|child| match child {
            LayoutNode::TabList {} => Ok(Piece::TabList),
            LayoutNode::Omnibox {} => Ok(Piece::Omnibox),
            LayoutNode::NavButtons {} => Ok(Piece::NavButtons),
            LayoutNode::Workspaces {} => Ok(Piece::Workspaces),
            LayoutNode::Footer {} => Ok(Piece::Footer),
            LayoutNode::Downloads {} => Ok(Piece::Downloads),
            LayoutNode::Spacer {} => Ok(Piece::Spacer),
            LayoutNode::Placement { id } => PLACEMENTS
                .iter()
                .find(|(name, _)| name == id)
                .map(|(name, _)| Piece::Placement(name))
                .ok_or_else(|| format!("placement {} is unknown", quote(id))),
            other => Err(format!("{} is not a piece", kind(other))),
        })
        .collect()
}

/// Refuses a layout, as parsed loosely, that writes a node as an array (see
/// `check_arrays`). Run on the text's loose parse before the strict one.
pub(crate) fn refuse_arrays(layout: &serde_json::Value) -> Result<(), LayoutError> {
    check_arrays(layout, false)
}

/// Refuses arrays anywhere but as the value of `children`, and arrays directly inside
/// arrays. Serde's derived types also read an object written as an array of its
/// fields in order, where unknown and repeated fields cannot be detected; without this
/// check every node would have a second, positional encoding (as `package::manifest`
/// refuses for manifests). `list` says whether `value` is the value of `children`.
fn check_arrays(value: &serde_json::Value, list: bool) -> Result<(), LayoutError> {
    match value {
        serde_json::Value::Object(map) => map
            .iter()
            .try_for_each(|(key, v)| check_arrays(v, key == "children")),
        serde_json::Value::Array(items) if list => {
            items.iter().try_for_each(|v| check_arrays(v, false))
        }
        serde_json::Value::Array(_) => Err(LayoutError::new(
            "has an array where an object or a value belongs; only children is a list",
        )),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests;
