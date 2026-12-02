use super::*;
use crate::builtin::default_layout;
use serde_json::{Value as Json, json};

fn parse(layout: &Json) -> Result<Layout, LayoutError> {
    Layout::parse(&layout.to_string())
}

/// The problem a layout is refused for, with the combination it names.
fn refused(layout: &Json) -> String {
    parse(layout).unwrap_err().to_string()
}

fn when(bind: &str, value: Json, then: Json) -> Json {
    json!({"kind": "when", "test": {"bind": bind, "op": "eq", "value": value}, "then": then})
}

fn when_else(bind: &str, value: Json, then: Json, otherwise: Json) -> Json {
    json!({"kind": "when", "test": {"bind": bind, "op": "eq", "value": value},
           "then": then, "else": otherwise})
}

fn top_bar(children: Vec<Json>) -> Json {
    json!({"kind": "top_bar", "height": 40, "children": children})
}

fn sidebar(width: u16, children: Vec<Json>) -> Json {
    json!({"kind": "sidebar", "width": width, "children": children})
}

fn piece(kind: &str) -> Json {
    json!({ "kind": kind })
}

fn stage() -> Json {
    json!({"kind": "row", "children": [piece("page"), piece("dock")]})
}

/// A window of a top bar and a row of `side` and the page area, in that order.
fn window(bar: Json, side: Json) -> Json {
    json!({"kind": "window", "children": [bar, {"kind": "row", "children": [side, stage()]}]})
}

/// The smallest layout that passes: the address field in the sidebar.
fn minimal() -> Json {
    window(
        top_bar(vec![piece("nav_buttons"), piece("spacer")]),
        sidebar(248, vec![piece("omnibox"), piece("tab_list")]),
    )
}

fn settings(address_bar: AddressBar, side: SidebarSide, compact: bool, dock: DockSide) -> Settings {
    Settings {
        address_bar,
        sidebar_side: side,
        compact,
        dock_side: dock,
        width: WidthClass::Regular,
    }
}

#[test]
fn the_minimal_layout_passes_and_reads_no_setting() {
    let layout = parse(&minimal()).unwrap();
    assert_eq!(layout.reads(), &[]);
}

#[test]
fn the_browser_layout_arranges_the_window_as_before_in_every_combination() {
    let layout = default_layout().unwrap();
    assert_eq!(
        layout.reads(),
        &[
            Setting::AddressBar,
            Setting::SidebarSide,
            Setting::Compact,
            Setting::DockSide
        ]
    );
    // Written from the browser's constants before layouts existed: the top bar is 40
    // DIP (`TOP_BAR_HEIGHT` in shell/top_bar.rs) with the navigation at its start and
    // the address field when it is at the top; the sidebar is 248 DIP, 52 compact
    // (`SIDEBAR_WIDTH`, `COMPACT_SIDEBAR_WIDTH` in shell/window.rs), holding the
    // address field when it is there, the tabs and the footer row.
    for address_bar in [AddressBar::Sidebar, AddressBar::Top] {
        for side in [SidebarSide::Left, SidebarSide::Right] {
            for compact in [false, true] {
                for dock in [DockSide::Right, DockSide::Bottom] {
                    for width in WidthClass::ALL {
                        let s = Settings {
                            width,
                            ..settings(address_bar, side, compact, dock)
                        };
                        let top = address_bar == AddressBar::Top;
                        let mut bar = vec![Piece::NavButtons, Piece::Spacer];
                        let mut column = vec![];
                        if top {
                            bar.push(Piece::Omnibox);
                        } else {
                            column.push(Piece::Omnibox);
                        }
                        bar.push(Piece::Spacer);
                        column.extend([
                            Piece::TabList,
                            Piece::Footer,
                            Piece::Workspaces,
                            Piece::Downloads,
                        ]);
                        let expected = Arrangement {
                            top_bar: Bar {
                                size: 40,
                                pieces: bar,
                            },
                            sidebar: Bar {
                                size: if compact { 52 } else { 248 },
                                pieces: column,
                            },
                            sidebar_side: side,
                            dock_side: dock,
                        };
                        assert_eq!(layout.arrange(&s).unwrap(), expected, "{s:?}");
                    }
                }
            }
        }
    }
}

#[test]
fn a_layout_writes_back_to_the_same_json() {
    let text = include_str!("../../layouts/default.json");
    let layout = Layout::parse(text).unwrap();
    let written: Json = serde_json::to_value(&layout).unwrap();
    assert_eq!(written, serde_json::from_str::<Json>(text).unwrap());
}

#[test]
fn the_width_classes_have_their_bounds() {
    assert_eq!(WidthClass::of(0), WidthClass::Narrow);
    assert_eq!(WidthClass::of(959), WidthClass::Narrow);
    assert_eq!(WidthClass::of(960), WidthClass::Regular);
    assert_eq!(WidthClass::of(1599), WidthClass::Regular);
    assert_eq!(WidthClass::of(1600), WidthClass::Wide);
    assert_eq!(WidthClass::of(-5), WidthClass::Narrow);
}

#[test]
fn the_address_field_is_shown_exactly_once_in_every_combination() {
    // None at all.
    let none = window(
        top_bar(vec![piece("spacer")]),
        sidebar(248, vec![piece("tab_list")]),
    );
    assert_eq!(
        refused(&none),
        "layout: has no omnibox: the address field with its lock must always be shown"
    );
    // Two.
    let two = window(
        top_bar(vec![piece("spacer"), piece("omnibox")]),
        sidebar(248, vec![piece("omnibox"), piece("tab_list")]),
    );
    assert_eq!(
        refused(&two),
        "layout: has 2 of omnibox: the address field with its lock must be shown once"
    );
    // Missing in one combination only: at the top when the address bar is set to the
    // top, and nowhere otherwise. The error names the combination.
    let missing = window(
        top_bar(vec![
            piece("spacer"),
            when("/settings/address_bar", json!("top"), piece("omnibox")),
        ]),
        sidebar(248, vec![piece("tab_list")]),
    );
    assert_eq!(
        refused(&missing),
        "layout with address_bar \"sidebar\": has no omnibox: the address field with its \
         lock must always be shown"
    );
    // Shown twice in one combination: the second test is `ne`, which also holds for
    // the compact sidebar.
    let both = window(
        top_bar(vec![
            piece("spacer"),
            when("/settings/compact", json!(true), piece("omnibox")),
        ]),
        sidebar(
            248,
            vec![
                json!({"kind": "when", "test": {"bind": "/settings/address_bar", "op": "ne",
                       "value": "top"}, "then": piece("omnibox")}),
                piece("tab_list"),
            ],
        ),
    );
    assert_eq!(
        refused(&both),
        "layout with address_bar \"sidebar\", compact true: has 2 of omnibox: the address \
         field with its lock must be shown once"
    );
}

#[test]
fn the_page_tabs_title_bar_sidebar_and_dock_are_each_shown_once() {
    let no_tabs = window(
        top_bar(vec![piece("spacer")]),
        sidebar(248, vec![piece("omnibox")]),
    );
    assert!(
        refused(&no_tabs).contains("has no tab_list"),
        "{}",
        refused(&no_tabs)
    );
    let two_tabs = window(
        top_bar(vec![piece("spacer")]),
        sidebar(
            248,
            vec![piece("omnibox"), piece("tab_list"), piece("tab_list")],
        ),
    );
    assert!(refused(&two_tabs).contains("has 2 of tab_list"));

    let no_page = json!({"kind": "window", "children": [
        top_bar(vec![piece("spacer")]),
        {"kind": "row", "children": [sidebar(248, vec![piece("omnibox"), piece("tab_list")]), piece("dock")]}]});
    assert!(refused(&no_page).contains("has no page"));
    let two_pages = json!({"kind": "window", "children": [
        top_bar(vec![piece("spacer")]),
        {"kind": "row", "children": [sidebar(248, vec![piece("omnibox"), piece("tab_list")]), stage(), piece("page")]}]});
    assert!(refused(&two_pages).contains("has 2 of page"));

    let no_bar = json!({"kind": "window", "children": [
        {"kind": "row", "children": [sidebar(248, vec![piece("omnibox"), piece("tab_list")]), stage()]}]});
    assert!(refused(&no_bar).contains("has no top_bar"));
    let two_bars = json!({"kind": "window", "children": [
        top_bar(vec![piece("spacer")]), top_bar(vec![piece("spacer")]),
        {"kind": "row", "children": [sidebar(248, vec![piece("omnibox"), piece("tab_list")]), stage()]}]});
    assert!(refused(&two_bars).contains("has 2 of top_bar"));

    let no_sidebar = json!({"kind": "window", "children": [
        top_bar(vec![piece("spacer"), piece("omnibox"), piece("tab_list")]),
        {"kind": "row", "children": [stage()]}]});
    assert!(refused(&no_sidebar).contains("has no sidebar"));
    let two_sidebars = json!({"kind": "window", "children": [
        top_bar(vec![piece("spacer")]),
        {"kind": "row", "children": [sidebar(248, vec![piece("omnibox"), piece("tab_list")]), stage(), sidebar(100, vec![])]}]});
    assert!(refused(&two_sidebars).contains("has 2 of sidebar"));

    let no_dock = json!({"kind": "window", "children": [
        top_bar(vec![piece("spacer")]),
        {"kind": "row", "children": [sidebar(248, vec![piece("omnibox"), piece("tab_list")]), piece("page")]}]});
    assert!(refused(&no_dock).contains("has no dock"));
}

#[test]
fn pieces_and_placements_are_shown_once() {
    for name in ["nav_buttons", "workspaces", "footer", "downloads"] {
        let twice = window(
            top_bar(vec![piece("spacer")]),
            sidebar(
                248,
                vec![
                    piece("omnibox"),
                    piece("tab_list"),
                    piece(name),
                    piece(name),
                ],
            ),
        );
        assert!(
            refused(&twice).contains(&format!("has 2 of {name}")),
            "{name}: {}",
            refused(&twice)
        );
    }
    let placement = json!({"kind": "placement", "id": "sidebar.top"});
    let twice = window(
        top_bar(vec![piece("spacer")]),
        sidebar(
            248,
            vec![
                piece("omnibox"),
                placement.clone(),
                piece("tab_list"),
                placement,
            ],
        ),
    );
    assert_eq!(refused(&twice), "layout: places sidebar.top twice");
}

#[test]
fn the_top_bar_keeps_empty_space_to_move_the_window() {
    let full = window(
        top_bar(vec![piece("nav_buttons")]),
        sidebar(248, vec![piece("omnibox"), piece("tab_list")]),
    );
    assert_eq!(
        refused(&full),
        "layout: has no spacer in the top_bar: the bar's empty space moves the window"
    );
}

#[test]
fn the_page_keeps_its_minimum_size_in_every_width_class() {
    // 400 DIP of sidebar leaves 720 - 400 - 16 = 304 DIP of page in the narrowest
    // window the check uses: refused there even though the layout does not read the
    // width, and the error names the width.
    let wide = window(
        top_bar(vec![piece("spacer")]),
        sidebar(400, vec![piece("omnibox"), piece("tab_list")]),
    );
    assert_eq!(
        refused(&wide),
        "layout with width \"narrow\": leaves the page 304 by 484 DIP in a window of 720 by \
         540, below the 400 by 300 required"
    );
    // 304 DIP: 720 - 304 - 16 = 400 fits exactly.
    let fits = window(
        top_bar(vec![piece("spacer")]),
        sidebar(304, vec![piece("omnibox"), piece("tab_list")]),
    );
    assert!(parse(&fits).is_ok());
    let over = window(
        top_bar(vec![piece("spacer")]),
        sidebar(305, vec![piece("omnibox"), piece("tab_list")]),
    );
    assert!(refused(&over).contains("leaves the page 399 by 484"));
    // A layout that narrows its sidebar in narrow windows may be wide elsewhere.
    let narrow_aware = window(
        top_bar(vec![piece("spacer")]),
        when_else(
            "/window/width",
            json!("narrow"),
            sidebar(248, vec![piece("omnibox"), piece("tab_list")]),
            sidebar(400, vec![piece("omnibox"), piece("tab_list")]),
        ),
    );
    let layout = parse(&narrow_aware).unwrap();
    assert_eq!(layout.reads(), &[Setting::Width]);
    let at = |width| {
        layout
            .arrange(&Settings {
                width,
                ..settings(
                    AddressBar::Sidebar,
                    SidebarSide::Left,
                    false,
                    DockSide::Right,
                )
            })
            .unwrap()
            .sidebar
            .size
    };
    assert_eq!(at(WidthClass::Narrow), 248);
    assert_eq!(at(WidthClass::Regular), 400);
}

#[test]
fn sizes_are_bounded_per_region() {
    for height in [31, 65, 0] {
        let bar = json!({"kind": "top_bar", "height": height, "children": [piece("spacer")]});
        let layout = window(bar, sidebar(248, vec![piece("omnibox"), piece("tab_list")]));
        assert_eq!(
            refused(&layout),
            format!("layout: top_bar height {height} is outside 32 to 64 DIP")
        );
    }
    for width in [51, 401] {
        let layout = window(
            top_bar(vec![piece("spacer")]),
            sidebar(width, vec![piece("omnibox"), piece("tab_list")]),
        );
        assert_eq!(
            refused(&layout),
            format!("layout: sidebar width {width} is outside 52 to 400 DIP")
        );
    }
    // Not whole numbers of DIP, negative, too large for the field or not numbers.
    for height in [
        json!(40.5),
        json!(-40),
        json!(70000),
        json!("40"),
        json!(null),
    ] {
        let bar = json!({"kind": "top_bar", "height": height, "children": [piece("spacer")]});
        let layout = window(bar, sidebar(248, vec![piece("omnibox"), piece("tab_list")]));
        assert!(parse(&layout).is_err(), "{height}");
    }
}

#[test]
fn every_region_and_piece_stands_only_where_it_belongs() {
    let ok_side = sidebar(248, vec![piece("omnibox"), piece("tab_list")]);
    let ok_bar = top_bar(vec![piece("spacer")]);
    // The root is a window, and the window is only the root.
    assert_eq!(
        refused(&ok_bar),
        "layout: starts with top_bar, not a window"
    );
    let nested =
        json!({"kind": "window", "children": [ok_bar.clone(), {"kind": "window", "children": []}]});
    assert_eq!(
        refused(&nested),
        "layout: window cannot stand anywhere but at the root"
    );
    let root_when = when("/settings/compact", json!(true), minimal());
    assert_eq!(
        refused(&root_when),
        "layout: starts with when, not a window"
    );
    // Pieces only in a top bar or a sidebar.
    for name in [
        "omnibox",
        "tab_list",
        "nav_buttons",
        "workspaces",
        "footer",
        "downloads",
        "spacer",
    ] {
        let loose = json!({"kind": "window", "children": [ok_bar.clone(),
            {"kind": "row", "children": [ok_side.clone(), stage(), piece(name)]}]});
        assert_eq!(
            refused(&loose),
            format!("layout: {name} cannot stand outside a top_bar or a sidebar")
        );
    }
    // Regions never inside a top bar or a sidebar, even behind a `when`.
    for region in [
        piece("page"),
        piece("dock"),
        json!({"kind": "row", "children": []}),
        json!({"kind": "column", "children": []}),
        top_bar(vec![]),
        sidebar(100, vec![]),
    ] {
        let kind = region["kind"].as_str().unwrap().to_string();
        let inside = window(
            top_bar(vec![
                piece("spacer"),
                when("/settings/compact", json!(true), region),
            ]),
            ok_side.clone(),
        );
        assert_eq!(
            refused(&inside),
            format!("layout: {kind} cannot stand inside a top_bar or a sidebar")
        );
    }
}

#[test]
fn the_browser_draws_only_the_arrangements_its_views_have() {
    let side = || sidebar(248, vec![piece("omnibox"), piece("tab_list")]);
    let bar = || top_bar(vec![piece("spacer")]);
    let shape = "the browser can arrange a window only as a top_bar above a row";
    // The sidebar above the page area, the top bar below the row, the dock before the
    // page, the page area as a single node.
    for layout in [
        json!({"kind": "window", "children": [bar(), {"kind": "column", "children": [side(), stage()]}]}),
        json!({"kind": "window", "children": [{"kind": "row", "children": [side(), stage()]}, bar()]}),
        json!({"kind": "window", "children": [bar(), {"kind": "row", "children": [side(),
            {"kind": "row", "children": [piece("dock"), piece("page")]}]}]}),
        json!({"kind": "window", "children": [bar(), {"kind": "row", "children": [side(), piece("page"), piece("dock")]}]}),
        json!({"kind": "window", "children": [bar(), {"kind": "row", "children": [side(),
            {"kind": "row", "children": [{"kind": "column", "children": [piece("page")]}, piece("dock")]}]}]}),
    ] {
        assert!(
            refused(&layout).contains(shape),
            "{layout}: {}",
            refused(&layout)
        );
    }
    // The dock below the page, the sidebar on the right.
    let right = json!({"kind": "window", "children": [bar(), {"kind": "row", "children": [
        {"kind": "column", "children": [piece("page"), piece("dock")]}, side()]}]});
    let arranged = parse(&right)
        .unwrap()
        .arrange(&settings(
            AddressBar::Sidebar,
            SidebarSide::Left,
            false,
            DockSide::Right,
        ))
        .unwrap();
    assert_eq!(arranged.sidebar_side, SidebarSide::Right);
    assert_eq!(arranged.dock_side, DockSide::Bottom);
}

#[test]
fn each_region_holds_its_pieces_in_the_browsers_order() {
    // The top bar: navigation first; no tabs, footer, workspaces or downloads.
    let late_nav = window(
        top_bar(vec![piece("spacer"), piece("nav_buttons")]),
        sidebar(248, vec![piece("omnibox"), piece("tab_list")]),
    );
    assert_eq!(
        refused(&late_nav),
        "layout: nav_buttons must come first in the top_bar"
    );
    for name in ["tab_list", "footer", "workspaces", "downloads"] {
        let mut pieces = vec![piece("omnibox")];
        if name != "tab_list" {
            pieces.push(piece("tab_list"));
        }
        let layout = window(
            top_bar(vec![piece("spacer"), piece(name)]),
            sidebar(248, pieces),
        );
        // The window shows each once, so only the place is wrong.
        assert_eq!(
            refused(&layout),
            "layout: the top_bar can hold only nav_buttons, the omnibox, spacers and its \
             placements",
            "{name}"
        );
    }
    // The sidebar: no navigation and no spacer yet, and its pieces in order.
    for name in ["nav_buttons", "spacer"] {
        let layout = window(
            top_bar(vec![piece("spacer")]),
            sidebar(248, vec![piece("omnibox"), piece("tab_list"), piece(name)]),
        );
        assert_eq!(
            refused(&layout),
            format!("layout: the sidebar cannot hold {name} yet")
        );
    }
    let order = "layout: the sidebar holds its pieces in the order omnibox, tab_list, footer, \
                 workspaces, downloads";
    for pieces in [
        vec!["tab_list", "omnibox"],
        vec!["omnibox", "footer", "tab_list"],
        vec!["omnibox", "tab_list", "downloads", "workspaces"],
    ] {
        let layout = window(
            top_bar(vec![piece("spacer")]),
            sidebar(248, pieces.iter().map(|p| piece(p)).collect()),
        );
        assert_eq!(refused(&layout), order, "{pieces:?}");
    }
    // A selection in order passes, placements anywhere in their own region.
    let selection = window(
        top_bar(vec![
            piece("spacer"),
            json!({"kind": "placement", "id": "titlebar.trailing"}),
        ]),
        sidebar(
            248,
            vec![
                json!({"kind": "placement", "id": "sidebar.top"}),
                piece("omnibox"),
                piece("tab_list"),
                json!({"kind": "placement", "id": "status"}),
                piece("downloads"),
            ],
        ),
    );
    let arranged = parse(&selection)
        .unwrap()
        .arrange(&settings(
            AddressBar::Top,
            SidebarSide::Left,
            true,
            DockSide::Bottom,
        ))
        .unwrap();
    assert_eq!(
        arranged.sidebar.pieces,
        vec![
            Piece::Placement("sidebar.top"),
            Piece::Omnibox,
            Piece::TabList,
            Piece::Placement("status"),
            Piece::Downloads
        ]
    );
    assert_eq!(
        arranged.top_bar.pieces,
        vec![Piece::Spacer, Piece::Placement("titlebar.trailing")]
    );
}

#[test]
fn placements_are_those_of_the_catalog_in_their_own_region() {
    let with = |bar_piece: Json, side_piece: Json| {
        window(
            top_bar(vec![piece("spacer"), bar_piece]),
            sidebar(248, vec![piece("omnibox"), piece("tab_list"), side_piece]),
        )
    };
    for (id, region) in PLACEMENTS {
        let placement = json!({"kind": "placement", "id": id});
        let (good, bad) = match region {
            Region::TopBar => (
                with(placement.clone(), piece("footer")),
                with(piece("spacer"), placement),
            ),
            Region::Sidebar => (
                with(piece("spacer"), placement.clone()),
                with(placement, piece("footer")),
            ),
        };
        assert!(parse(&good).is_ok(), "{id}");
        assert_eq!(
            refused(&bad),
            format!(
                "layout: placement {id} belongs in the {}",
                region_name(*region)
            ),
        );
    }
    for id in [
        "tab.accessory",
        "shield.sections",
        "Sidebar.top",
        "sidebar.top ",
        "omnibox.leading",
        "",
        "sidebar.top\u{202e}",
    ] {
        let layout = with(piece("spacer"), json!({"kind": "placement", "id": id}));
        assert_eq!(
            refused(&layout),
            format!(
                "layout: placement {} is not a placement a layout can place",
                quote(id)
            ),
            "{id}"
        );
    }
}

#[test]
fn tests_read_only_the_layout_settings_with_their_own_values() {
    let with_test = |test: Json| {
        window(
            top_bar(vec![
                piece("spacer"),
                json!({"kind": "when", "test": test, "then": piece("spacer")}),
            ]),
            sidebar(248, vec![piece("omnibox"), piece("tab_list")]),
        )
    };
    // Every setting with every value it can have, both operators.
    for (bind, values) in [
        (
            "/settings/address_bar",
            vec![json!("sidebar"), json!("top")],
        ),
        (
            "/settings/sidebar_side",
            vec![json!("left"), json!("right")],
        ),
        ("/settings/compact", vec![json!(true), json!(false)]),
        ("/settings/dock_side", vec![json!("right"), json!("bottom")]),
        (
            "/window/width",
            vec![json!("narrow"), json!("regular"), json!("wide")],
        ),
    ] {
        for value in values {
            for op in ["eq", "ne"] {
                let test = json!({"bind": bind, "op": op, "value": value});
                assert!(parse(&with_test(test.clone())).is_ok(), "{test}");
            }
        }
    }
    // Other bindings: the widgets' roots, odd spellings, prefixes and suffixes.
    for bind in [
        "/data/address_bar",
        "/settings/Address_bar",
        "/SETTINGS/compact",
        "/settings/theme",
        "/settings/address_bar/",
        "settings/compact",
        "/settings",
        "",
        "/settings/compact\u{0}",
    ] {
        let message = refused(&with_test(json!({"bind": bind, "op": "eq", "value": true})));
        assert!(
            message.contains("is not a setting a layout can read"),
            "{bind:?}: {message}"
        );
    }
    // Values outside the setting's own: odd casing, another setting's values, the
    // wrong type, and nothing at all.
    for (bind, value) in [
        ("/settings/address_bar", json!("Top")),
        ("/settings/address_bar", json!("bottom")),
        ("/settings/address_bar", json!(true)),
        ("/settings/sidebar_side", json!("top")),
        ("/settings/compact", json!("true")),
        ("/settings/compact", json!(1)),
        ("/settings/dock_side", json!("left")),
        ("/window/width", json!("medium")),
        ("/window/width", json!(1280)),
        ("/settings/compact", json!(null)),
        ("/settings/compact", json!({"value": true})),
    ] {
        let message = refused(&with_test(
            json!({"bind": bind, "op": "eq", "value": value}),
        ));
        assert!(message.contains("cannot be"), "{bind} {value}: {message}");
    }
    // Operators of widgets' tests that a layout has no use for, odd casing, and tests
    // with fields missing or extra.
    for test in [
        json!({"bind": "/settings/compact", "op": "exists", "value": true}),
        json!({"bind": "/settings/compact", "op": "lt", "value": true}),
        json!({"bind": "/settings/compact", "op": "EQ", "value": true}),
        json!({"bind": "/settings/compact", "op": "eq"}),
        json!({"bind": "/settings/compact", "value": true}),
        json!({"op": "eq", "value": true}),
        json!({"bind": "/settings/compact", "op": "eq", "value": true, "format": "integer"}),
    ] {
        assert!(parse(&with_test(test.clone())).is_err(), "{test}");
    }
}

#[test]
fn unknown_repeated_and_null_fields_are_refused() {
    let side = || sidebar(248, vec![piece("omnibox"), piece("tab_list")]);
    // Unknown fields on every kind of node, including those without fields of their
    // own.
    let extra = window(top_bar(vec![json!({"kind": "spacer", "size": 8})]), side());
    assert!(
        refused(&extra).contains("unknown field `size`"),
        "{}",
        refused(&extra)
    );
    let page = json!({"kind": "window", "children": [top_bar(vec![piece("spacer")]),
        {"kind": "row", "children": [side(), {"kind": "row", "children": [
            {"kind": "page", "style": "display: none"}, piece("dock")]}]}]});
    assert!(refused(&page).contains("unknown field `style`"));
    // Unknown kinds and kinds in another case.
    for kind in ["Page", "PAGE", "tab_strip", "tabstrip", "html", "lock", ""] {
        let layout = window(top_bar(vec![piece("spacer"), piece(kind)]), side());
        assert!(
            refused(&layout).contains("unknown variant"),
            "{kind}: {}",
            refused(&layout)
        );
    }
    // A node without a kind.
    let kindless = window(top_bar(vec![json!({"id": "footer"})]), side());
    assert!(refused(&kindless).contains("missing field `kind`"));
    // `null` where a value belongs.
    let null_else = window(
        top_bar(vec![
            piece("spacer"),
            json!({"kind": "when", "test": {"bind": "/settings/compact", "op": "eq", "value": true},
                   "then": piece("spacer"), "else": null}),
        ]),
        side(),
    );
    assert!(parse(&null_else).is_err());
    let null_children = json!({"kind": "window", "children": null});
    assert!(parse(&null_children).is_err());
    // Repeated fields, which a loosely parsed value would have merged: written as text.
    let base = minimal().to_string();
    let repeated_height = base.replacen("\"height\":40", "\"height\":40,\"height\":64", 1);
    assert_ne!(repeated_height, base);
    assert!(
        Layout::parse(&repeated_height)
            .unwrap_err()
            .to_string()
            .contains("duplicate field `height`")
    );
    let repeated_kind = base.replacen(
        "{\"kind\":\"page\"}",
        "{\"kind\":\"page\",\"kind\":\"omnibox\"}",
        1,
    );
    assert_ne!(repeated_kind, base);
    assert!(Layout::parse(&repeated_kind).is_err(), "{repeated_kind}");
    let repeated_children = base.replacen(
        "\"children\":[{\"kind\":\"page\"},{\"kind\":\"dock\"}]",
        "\"children\":[{\"kind\":\"page\"},{\"kind\":\"dock\"}],\"children\":[]",
        1,
    );
    assert_ne!(repeated_children, base);
    assert!(Layout::parse(&repeated_children).is_err());
}

#[test]
fn nodes_cannot_be_written_as_arrays() {
    let side = sidebar(248, vec![piece("omnibox"), piece("tab_list")]);
    // Serde reads a struct from an array of its fields in order; refused everywhere.
    for layout in [
        json!(["window", []]),
        window(
            top_bar(vec![piece("spacer"), json!(["spacer"])]),
            side.clone(),
        ),
        window(
            json!({"kind": "top_bar", "height": [40], "children": [piece("spacer")]}),
            side.clone(),
        ),
        window(
            top_bar(vec![
                piece("spacer"),
                json!({"kind": "when", "test": ["/settings/compact", "eq", true], "then": piece("spacer")}),
            ]),
            side.clone(),
        ),
        json!({"kind": "window", "children": [[top_bar(vec![piece("spacer")])]]}),
    ] {
        assert_eq!(
            refused(&layout),
            "layout: has an array where an object or a value belongs; only children is a list",
            "{layout}"
        );
    }
}

#[test]
fn the_tree_is_bounded_in_depth_and_size() {
    // Sixteen levels: the window, the top bar and fourteen nested `when`s around a
    // spacer, the last level.
    let nest = |levels: usize| {
        let mut node = piece("spacer");
        for _ in 0..levels {
            node = when("/settings/compact", json!(true), node);
        }
        window(
            top_bar(vec![piece("spacer"), node]),
            sidebar(248, vec![piece("omnibox"), piece("tab_list")]),
        )
    };
    assert!(parse(&nest(13)).is_ok());
    assert_eq!(
        refused(&nest(14)),
        "layout: is nested deeper than 16 levels"
    );
    // 256 nodes: the minimal layout has 11; spacers fill up the top bar.
    let fill = |spacers: usize| {
        let mut bar = vec![piece("nav_buttons")];
        bar.extend((0..spacers).map(|_| piece("spacer")));
        window(
            top_bar(bar),
            sidebar(248, vec![piece("omnibox"), piece("tab_list")]),
        )
    };
    assert!(parse(&fill(246)).is_ok());
    assert_eq!(refused(&fill(247)), "layout: has more than 256 nodes");
    // Both branches of every `when` count.
    let branches = (0..130).map(|_| {
        when_else(
            "/settings/compact",
            json!(true),
            piece("spacer"),
            piece("spacer"),
        )
    });
    let mut bar = vec![piece("spacer")];
    bar.extend(branches);
    let layout = window(
        top_bar(bar),
        sidebar(248, vec![piece("omnibox"), piece("tab_list")]),
    );
    assert_eq!(refused(&layout), "layout: has more than 256 nodes");
}

#[test]
fn hostile_text_in_errors_is_quoted() {
    let layout = window(
        top_bar(vec![
            piece("spacer"),
            json!({"kind": "when", "test": {"bind": "/settings/\u{1b}[31m\u{202e}x", "op": "eq", "value": true},
                   "then": piece("spacer")}),
        ]),
        sidebar(248, vec![piece("omnibox"), piece("tab_list")]),
    );
    let message = refused(&layout);
    assert!(message.contains("\\u{1b}[31m\\u{202e}x"), "{message}");
    assert!(!message.contains('\u{1b}') && !message.contains('\u{202e}'));
}

#[test]
fn not_json_and_wrong_shapes_are_refused() {
    for text in [
        "",
        "{",
        "null",
        "[]",
        "\"window\"",
        "{\"kind\": \"window\"}",
    ] {
        assert!(Layout::parse(text).is_err(), "{text:?}");
    }
}
