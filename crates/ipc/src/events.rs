//! Events: typed notifications about what already happened in the browser, as they
//! travel to plugins.
//!
//! Events are what plugins (and the browser's own subscribers) observe. They never ask
//! anything and nobody answers them, so no browser thread ever waits for a receiver.
//! This module holds their wire format: the kinds with their `domain.action` names and
//! the payloads. Which capability a kind needs, and what a receiver may see of an
//! event, is the browser's decision and lives with the bus (`plugins::events`). The
//! catalog lists only kinds the browser emits; kinds planned for later milestones are
//! listed in `docs/plugins/events-and-contributions.md`.

use crate::json::{i53, u53};
use crate::limits::{
    MAX_FILE_NAME, MAX_ICON_NAME, MAX_KEY, MAX_NAME, MAX_PAGE_TITLE, MAX_PLUGIN_ID, MAX_URL,
};
use crate::text::Text;
use crate::{GroupId, TabId, WorkspaceId};
use serde::{Deserialize, Serialize};

/// Generates `EventKind` with its wire names, so the names live in one place.
macro_rules! event_kinds {
    ($($variant:ident = $name:literal,)*) => {
        /// The kind of an [`Event`], without its payload. Indexes the bus's per-kind
        /// "anyone listening?" flags.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[cfg_attr(any(test, feature = "ts"), derive(ts_rs::TS), ts(export, export_to = crate::SDK_BINDINGS))]
        pub enum EventKind {
            $(#[serde(rename = $name)] $variant,)*
        }

        impl EventKind {
            /// Every kind, in declaration order (`kind as usize` is its index).
            pub const ALL: &[EventKind] = &[$(EventKind::$variant,)*];
            pub const COUNT: usize = Self::ALL.len();

            /// The `domain.action` name used on the wire.
            pub fn name(self) -> &'static str {
                match self {
                    $(EventKind::$variant => $name,)*
                }
            }
        }
    };
}

event_kinds! {
    TabCreated = "tab.created",
    TabClosed = "tab.closed",
    TabActivated = "tab.activated",
    TabMoved = "tab.moved",
    TabPinned = "tab.pinned",
    TabMuted = "tab.muted",
    TabAudible = "tab.audible",
    TabSlept = "tab.slept",
    TabWoke = "tab.woke",
    TabDiscarded = "tab.discarded",
    TabLoading = "tab.loading",
    TabLoaded = "tab.loaded",
    NavigationCommitted = "navigation.committed",
    NavigationFailed = "navigation.failed",
    NavigationZoomChanged = "navigation.zoom_changed",
    FindStarted = "find.started",
    FindEnded = "find.ended",
    WorkspaceCreated = "workspace.created",
    WorkspaceSwitched = "workspace.switched",
    WorkspaceRenamed = "workspace.renamed",
    WorkspaceMoved = "workspace.moved",
    WorkspaceDeleted = "workspace.deleted",
    WorkspaceStyled = "workspace.styled",
    GroupCreated = "group.created",
    GroupRenamed = "group.renamed",
    GroupRecoloured = "group.recoloured",
    GroupCollapsed = "group.collapsed",
    GroupDissolved = "group.dissolved",
    GroupClosed = "group.closed",
    GroupMoved = "group.moved",
    SplitOpened = "split.opened",
    SplitClosed = "split.closed",
    SplitResized = "split.resized",
    DownloadStarted = "download.started",
    DownloadProgressed = "download.progressed",
    DownloadCompleted = "download.completed",
    DownloadCanceled = "download.canceled",
    WindowFocused = "window.focused",
    WindowBlurred = "window.blurred",
    WindowThemeChanged = "window.theme_changed",
    WindowCompactChanged = "window.compact_changed",
    SettingsOpened = "settings.opened",
    SettingsClosed = "settings.closed",
    SettingsChanged = "settings.changed",
    GestureSidebarEmptyMiddleClick = "gesture.sidebar_empty_middle_click",
    GestureSidebarEmptyDoubleClick = "gesture.sidebar_empty_double_click",
    HotkeyPressed = "contribution.hotkey_pressed",
    EventsDropped = "plugin.events_dropped",
    BrowserStarted = "browser.started",
}

/// A preference that changed (`settings.changed`). Values are not included: the
/// download folder is a file system path, which no receiver may see.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "ts"), derive(ts_rs::TS), ts(export, export_to = crate::SDK_BINDINGS))]
#[serde(rename_all = "snake_case")]
pub enum Setting {
    Theme,
    FollowSystemTheme,
    SearchEngine,
    AdBlocking,
    DownloadDir,
    MemoryBudget,
    Shortcuts,
    Gestures,
    AddressBar,
    SidebarSide,
    /// Whether the new tab row is above the tabs or after the last one.
    NewTabPosition,
    /// Where links opened from a tab go: in a group with it, next to it or at the end.
    LinkTabs,
    /// What a page's request for files shows: the upload menu or the system's chooser.
    FileChooser,
    /// The list of custom search engines (added, edited or removed).
    SearchEngines,
    RemoteSuggestions,
    FilterLists,
    /// Privacy signals, cookies, tracking parameters and background connections.
    Privacy,
    /// Accent colour, density, corners, glass or the address's tints.
    Appearance,
    /// An option of Settings, Chromium (a Chromium feature or preference).
    Chromium,
}

/// Where a tab is or navigated to. Each field needs more than the event's base
/// capability: `origin` needs `tabs.origins` (or `tabs.urls`), `url` and `title` need
/// `tabs.urls`. The browser's redaction clears what the receiver may not see. An
/// address longer than `MAX_URL` is not passed on (`url` is null, the origin is
/// kept), and titles are cut to `MAX_PAGE_TITLE` characters.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "ts"), derive(ts_rs::TS), ts(export, export_to = crate::SDK_BINDINGS))]
#[serde(deny_unknown_fields)]
pub struct Location {
    pub origin: Option<Text<MAX_URL>>,
    pub url: Option<Text<MAX_URL>>,
    pub title: Option<Text<MAX_PAGE_TITLE>>,
}

impl Location {
    /// The full location of `url` with `title` (empty: none); the origin is derived.
    /// An address over `MAX_URL` characters is left out rather than cut, since a cut
    /// address is a different one; a long title is cut.
    pub fn of(url: &str, title: &str) -> Self {
        Self {
            origin: origin_of(url).and_then(|o| Text::new(o).ok()),
            url: Text::new(url).ok(),
            title: (!title.is_empty()).then(|| Text::truncated(title)),
        }
    }

    /// The location of a tab's page, or none at all for a tab in a private session:
    /// what a private tab shows is never passed on, whatever the receiver's grants.
    pub fn of_tab(url: &str, title: &str, private: bool) -> Self {
        if private {
            Self::default()
        } else {
            Self::of(url, title)
        }
    }
}

/// `scheme://host[:port]` of a hierarchical URL, without user name or password;
/// `None` for URLs without an authority (`about:blank`, `data:`), whose origin is opaque.
pub fn origin_of(url: &str) -> Option<String> {
    let (scheme, rest) = url.split_once("://")?;
    if scheme.is_empty()
        || !scheme
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
    {
        return None;
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    // Credentials in the authority are never part of an origin.
    let host = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    if host.is_empty() && scheme != "file" {
        return None;
    }
    Some(format!(
        "{}://{}",
        scheme.to_ascii_lowercase(),
        host.to_ascii_lowercase()
    ))
}

/// A notification about something that happened. Serialized with its kind's name in
/// `kind`, as the plugin SDK receives it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "ts"), derive(ts_rs::TS), ts(export, export_to = crate::SDK_BINDINGS))]
#[serde(tag = "kind", deny_unknown_fields)]
pub enum Event {
    /// `opener`: the tab it was opened from as a link, where the browser placed it
    /// (`spaces::link_landing`); absent when it was opened otherwise, and when either
    /// tab is private.
    #[serde(rename = "tab.created")]
    TabCreated {
        tab: TabId,
        workspace: WorkspaceId,
        location: Location,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[cfg_attr(any(test, feature = "ts"), ts(optional))]
        opener: Option<TabId>,
    },
    #[serde(rename = "tab.closed")]
    TabClosed { tab: TabId },
    #[serde(rename = "tab.activated")]
    TabActivated { tab: TabId },
    /// The tab's new place: just before `before` (`None`: at the end), in `workspace`
    /// and `group`.
    #[serde(rename = "tab.moved")]
    TabMoved {
        tab: TabId,
        before: Option<TabId>,
        workspace: WorkspaceId,
        group: Option<GroupId>,
    },
    #[serde(rename = "tab.pinned")]
    TabPinned { tab: TabId, pinned: bool },
    #[serde(rename = "tab.muted")]
    TabMuted { tab: TabId, muted: bool },
    #[serde(rename = "tab.audible")]
    TabAudible { tab: TabId, audible: bool },
    /// Frozen by the tab governor: its page runs no code until it wakes.
    #[serde(rename = "tab.slept")]
    TabSlept { tab: TabId },
    #[serde(rename = "tab.woke")]
    TabWoke { tab: TabId },
    /// Unloaded by the tab governor; it reloads when shown.
    #[serde(rename = "tab.discarded")]
    TabDiscarded { tab: TabId },
    #[serde(rename = "tab.loading")]
    TabLoading { tab: TabId },
    #[serde(rename = "tab.loaded")]
    TabLoaded { tab: TabId },
    #[serde(rename = "navigation.committed")]
    NavigationCommitted { tab: TabId, location: Location },
    /// `error` is Chromium's network error code (negative).
    #[serde(rename = "navigation.failed")]
    NavigationFailed {
        tab: TabId,
        error: i32,
        location: Location,
    },
    #[serde(rename = "navigation.zoom_changed")]
    NavigationZoomChanged { tab: TabId, percent: u32 },
    /// The find bar searches this tab. The search text is never included.
    #[serde(rename = "find.started")]
    FindStarted { tab: TabId },
    #[serde(rename = "find.ended")]
    FindEnded { tab: TabId },
    #[serde(rename = "workspace.created")]
    WorkspaceCreated { workspace: WorkspaceId },
    #[serde(rename = "workspace.switched")]
    WorkspaceSwitched { workspace: WorkspaceId },
    #[serde(rename = "workspace.renamed")]
    WorkspaceRenamed {
        workspace: WorkspaceId,
        name: Text<MAX_NAME>,
    },
    /// Placed just before `before` (`None`: at the end).
    #[serde(rename = "workspace.moved")]
    WorkspaceMoved {
        workspace: WorkspaceId,
        before: Option<WorkspaceId>,
    },
    #[serde(rename = "workspace.deleted")]
    WorkspaceDeleted { workspace: WorkspaceId },
    /// `icon` and `color` are the names the browser uses (`home`, `blue`).
    #[serde(rename = "workspace.styled")]
    WorkspaceStyled {
        workspace: WorkspaceId,
        icon: Text<MAX_ICON_NAME>,
        color: Text<MAX_ICON_NAME>,
    },
    #[serde(rename = "group.created")]
    GroupCreated {
        group: GroupId,
        workspace: WorkspaceId,
    },
    #[serde(rename = "group.renamed")]
    GroupRenamed {
        group: GroupId,
        name: Text<MAX_NAME>,
    },
    #[serde(rename = "group.recoloured")]
    GroupRecoloured {
        group: GroupId,
        color: Text<MAX_ICON_NAME>,
    },
    #[serde(rename = "group.collapsed")]
    GroupCollapsed { group: GroupId, collapsed: bool },
    /// The group is gone; its tabs stay.
    #[serde(rename = "group.dissolved")]
    GroupDissolved { group: GroupId },
    /// The group's tabs were closed.
    #[serde(rename = "group.closed")]
    GroupClosed { group: GroupId },
    /// The group and its tabs now sit just before tab `before` (`None`: at the end of
    /// the list) in `workspace`.
    #[serde(rename = "group.moved")]
    GroupMoved {
        group: GroupId,
        before: Option<TabId>,
        workspace: WorkspaceId,
    },
    #[serde(rename = "split.opened")]
    SplitOpened { left: TabId, right: TabId },
    #[serde(rename = "split.closed")]
    SplitClosed {},
    /// Share of the page area the left page takes, in percent.
    #[serde(rename = "split.resized")]
    SplitResized { percent: u32 },
    /// `name` is the file name only, never a path.
    #[serde(rename = "download.started")]
    DownloadStarted {
        download: u32,
        name: Text<MAX_FILE_NAME>,
    },
    /// `total` is negative when the server sent no size.
    #[serde(rename = "download.progressed")]
    DownloadProgressed {
        download: u32,
        #[cfg_attr(any(test, feature = "ts"), ts(type = "number"))]
        #[serde(with = "i53")]
        received: i64,
        #[cfg_attr(any(test, feature = "ts"), ts(type = "number"))]
        #[serde(with = "i53")]
        total: i64,
    },
    #[serde(rename = "download.completed")]
    DownloadCompleted { download: u32 },
    #[serde(rename = "download.canceled")]
    DownloadCanceled { download: u32 },
    #[serde(rename = "window.focused")]
    WindowFocused {},
    #[serde(rename = "window.blurred")]
    WindowBlurred {},
    #[serde(rename = "window.theme_changed")]
    WindowThemeChanged { light: bool },
    #[serde(rename = "window.compact_changed")]
    WindowCompactChanged { compact: bool },
    #[serde(rename = "settings.opened")]
    SettingsOpened {},
    #[serde(rename = "settings.closed")]
    SettingsClosed {},
    #[serde(rename = "settings.changed")]
    SettingsChanged { setting: Setting },
    /// Middle-click on empty space in the sidebar. The event says nothing about what
    /// the gesture's binding did (the clipboard is never revealed).
    #[serde(rename = "gesture.sidebar_empty_middle_click")]
    GestureSidebarEmptyMiddleClick {},
    #[serde(rename = "gesture.sidebar_empty_double_click")]
    GestureSidebarEmptyDoubleClick {},
    /// A hotkey bound to `owner`'s command was pressed; only `owner` receives it.
    #[serde(rename = "contribution.hotkey_pressed")]
    HotkeyPressed {
        owner: Text<MAX_PLUGIN_ID>,
        command: Text<MAX_KEY>,
    },
    /// The receiver's queue overflowed and `count` events were lost; it should
    /// resynchronise through list requests.
    #[serde(rename = "plugin.events_dropped")]
    EventsDropped {
        #[cfg_attr(any(test, feature = "ts"), ts(type = "number"))]
        #[serde(with = "u53")]
        count: u64,
    },
    #[serde(rename = "browser.started")]
    BrowserStarted {},
}

impl Event {
    pub fn kind(&self) -> EventKind {
        match self {
            Event::TabCreated { .. } => EventKind::TabCreated,
            Event::TabClosed { .. } => EventKind::TabClosed,
            Event::TabActivated { .. } => EventKind::TabActivated,
            Event::TabMoved { .. } => EventKind::TabMoved,
            Event::TabPinned { .. } => EventKind::TabPinned,
            Event::TabMuted { .. } => EventKind::TabMuted,
            Event::TabAudible { .. } => EventKind::TabAudible,
            Event::TabSlept { .. } => EventKind::TabSlept,
            Event::TabWoke { .. } => EventKind::TabWoke,
            Event::TabDiscarded { .. } => EventKind::TabDiscarded,
            Event::TabLoading { .. } => EventKind::TabLoading,
            Event::TabLoaded { .. } => EventKind::TabLoaded,
            Event::NavigationCommitted { .. } => EventKind::NavigationCommitted,
            Event::NavigationFailed { .. } => EventKind::NavigationFailed,
            Event::NavigationZoomChanged { .. } => EventKind::NavigationZoomChanged,
            Event::FindStarted { .. } => EventKind::FindStarted,
            Event::FindEnded { .. } => EventKind::FindEnded,
            Event::WorkspaceCreated { .. } => EventKind::WorkspaceCreated,
            Event::WorkspaceSwitched { .. } => EventKind::WorkspaceSwitched,
            Event::WorkspaceRenamed { .. } => EventKind::WorkspaceRenamed,
            Event::WorkspaceMoved { .. } => EventKind::WorkspaceMoved,
            Event::WorkspaceDeleted { .. } => EventKind::WorkspaceDeleted,
            Event::WorkspaceStyled { .. } => EventKind::WorkspaceStyled,
            Event::GroupCreated { .. } => EventKind::GroupCreated,
            Event::GroupRenamed { .. } => EventKind::GroupRenamed,
            Event::GroupRecoloured { .. } => EventKind::GroupRecoloured,
            Event::GroupCollapsed { .. } => EventKind::GroupCollapsed,
            Event::GroupDissolved { .. } => EventKind::GroupDissolved,
            Event::GroupClosed { .. } => EventKind::GroupClosed,
            Event::GroupMoved { .. } => EventKind::GroupMoved,
            Event::SplitOpened { .. } => EventKind::SplitOpened,
            Event::SplitClosed { .. } => EventKind::SplitClosed,
            Event::SplitResized { .. } => EventKind::SplitResized,
            Event::DownloadStarted { .. } => EventKind::DownloadStarted,
            Event::DownloadProgressed { .. } => EventKind::DownloadProgressed,
            Event::DownloadCompleted { .. } => EventKind::DownloadCompleted,
            Event::DownloadCanceled { .. } => EventKind::DownloadCanceled,
            Event::WindowFocused { .. } => EventKind::WindowFocused,
            Event::WindowBlurred { .. } => EventKind::WindowBlurred,
            Event::WindowThemeChanged { .. } => EventKind::WindowThemeChanged,
            Event::WindowCompactChanged { .. } => EventKind::WindowCompactChanged,
            Event::SettingsOpened { .. } => EventKind::SettingsOpened,
            Event::SettingsClosed { .. } => EventKind::SettingsClosed,
            Event::SettingsChanged { .. } => EventKind::SettingsChanged,
            Event::GestureSidebarEmptyMiddleClick { .. } => {
                EventKind::GestureSidebarEmptyMiddleClick
            }
            Event::GestureSidebarEmptyDoubleClick { .. } => {
                EventKind::GestureSidebarEmptyDoubleClick
            }
            Event::HotkeyPressed { .. } => EventKind::HotkeyPressed,
            Event::EventsDropped { .. } => EventKind::EventsDropped,
            Event::BrowserStarted { .. } => EventKind::BrowserStarted,
        }
    }
}

/// One event of every kind, for the tests of this crate and of the crates that queue
/// and redact events.
#[cfg(any(test, feature = "test-support"))]
pub mod samples {
    use super::*;

    /// One event of every kind, with every field a receiver could be denied filled in.
    pub fn sample_events() -> Vec<Event> {
        let location = || Location::of("https://user:pw@example.org:8443/a?token=1", "Title");
        let events = vec![
            Event::TabCreated {
                tab: 1,
                workspace: 0,
                location: location(),
                opener: Some(2),
            },
            Event::TabClosed { tab: 1 },
            Event::TabActivated { tab: 1 },
            Event::TabMoved {
                tab: 1,
                before: None,
                workspace: 0,
                group: Some(2),
            },
            Event::TabPinned {
                tab: 1,
                pinned: true,
            },
            Event::TabMuted {
                tab: 1,
                muted: true,
            },
            Event::TabAudible {
                tab: 1,
                audible: true,
            },
            Event::TabSlept { tab: 1 },
            Event::TabWoke { tab: 1 },
            Event::TabDiscarded { tab: 1 },
            Event::TabLoading { tab: 1 },
            Event::TabLoaded { tab: 1 },
            Event::NavigationCommitted {
                tab: 1,
                location: location(),
            },
            Event::NavigationFailed {
                tab: 1,
                error: -105,
                location: location(),
            },
            Event::NavigationZoomChanged {
                tab: 1,
                percent: 110,
            },
            Event::FindStarted { tab: 1 },
            Event::FindEnded { tab: 1 },
            Event::WorkspaceCreated { workspace: 1 },
            Event::WorkspaceSwitched { workspace: 1 },
            Event::WorkspaceRenamed {
                workspace: 1,
                name: Text::truncated("Work"),
            },
            Event::WorkspaceMoved {
                workspace: 1,
                before: None,
            },
            Event::WorkspaceDeleted { workspace: 1 },
            Event::WorkspaceStyled {
                workspace: 1,
                icon: Text::truncated("home"),
                color: Text::truncated("blue"),
            },
            Event::GroupCreated {
                group: 2,
                workspace: 0,
            },
            Event::GroupRenamed {
                group: 2,
                name: Text::truncated("News"),
            },
            Event::GroupRecoloured {
                group: 2,
                color: Text::truncated("red"),
            },
            Event::GroupCollapsed {
                group: 2,
                collapsed: true,
            },
            Event::GroupDissolved { group: 2 },
            Event::GroupClosed { group: 2 },
            Event::GroupMoved {
                group: 2,
                before: None,
                workspace: 1,
            },
            Event::SplitOpened { left: 1, right: 3 },
            Event::SplitClosed {},
            Event::SplitResized { percent: 40 },
            Event::DownloadStarted {
                download: 1,
                name: Text::truncated("report.txt"),
            },
            Event::DownloadProgressed {
                download: 1,
                received: 10,
                total: 100,
            },
            Event::DownloadCompleted { download: 1 },
            Event::DownloadCanceled { download: 1 },
            Event::WindowFocused {},
            Event::WindowBlurred {},
            Event::WindowThemeChanged { light: true },
            Event::WindowCompactChanged { compact: true },
            Event::SettingsOpened {},
            Event::SettingsClosed {},
            Event::SettingsChanged {
                setting: Setting::Theme,
            },
            Event::GestureSidebarEmptyMiddleClick {},
            Event::GestureSidebarEmptyDoubleClick {},
            Event::HotkeyPressed {
                owner: Text::truncated("org.example.a"),
                command: Text::truncated("reset"),
            },
            Event::EventsDropped { count: 3 },
            Event::BrowserStarted {},
        ];
        // Exactly one sample per kind, in catalog order.
        assert_eq!(
            events.iter().map(Event::kind).collect::<Vec<_>>(),
            EventKind::ALL
        );
        events
    }
}

#[cfg(test)]
mod tests {
    use super::samples::sample_events;
    use super::*;

    #[test]
    fn every_kind_has_one_sample_and_a_matching_wire_name() {
        for event in sample_events() {
            let json = serde_json::to_value(&event).unwrap();
            assert_eq!(json["kind"], event.kind().name(), "{event:?}");
            let back: Event = serde_json::from_value(json).unwrap();
            assert_eq!(back, event);
        }
    }

    #[test]
    fn origins_drop_credentials_paths_and_case() {
        assert_eq!(
            origin_of("HTTPS://User:Pw@Example.ORG:8443/a?b#c").as_deref(),
            Some("https://example.org:8443")
        );
        assert_eq!(
            origin_of("http://a.test?x=1").as_deref(),
            Some("http://a.test")
        );
        assert_eq!(
            origin_of("file:///home/u/a.html").as_deref(),
            Some("file://")
        );
        assert_eq!(origin_of("about:blank"), None);
        assert_eq!(origin_of("data:text/html,<p>x"), None);
        assert_eq!(origin_of("https://"), None);
        assert_eq!(origin_of("://host"), None);
        assert_eq!(origin_of("ja vascript://x"), None);
    }

    #[test]
    fn unknown_fields_are_refused_in_every_event_and_in_locations() {
        for event in sample_events() {
            let mut json = serde_json::to_value(&event).unwrap();
            json["extra"] = 1.into();
            assert!(serde_json::from_value::<Event>(json).is_err(), "{event:?}");
        }
        let json = serde_json::json!({
            "kind": "navigation.committed", "tab": 1,
            "location": { "origin": null, "url": null, "title": null, "extra": 1 }
        });
        assert!(serde_json::from_value::<Event>(json).is_err());
    }

    #[test]
    fn duplicate_fields_and_wrong_tag_casing_are_refused() {
        assert!(serde_json::from_str::<Event>(r#"{"kind":"tab.closed","tab":1,"tab":2}"#).is_err());
        assert!(
            serde_json::from_str::<Event>(r#"{"kind":"tab.closed","kind":"tab.closed","tab":1}"#)
                .is_err()
        );
        assert!(serde_json::from_str::<Event>(r#"{"kind":"Tab.Closed","tab":1}"#).is_err());
        assert!(serde_json::from_str::<Event>(r#"{"kind":"TAB.CLOSED","tab":1}"#).is_err());
        assert!(serde_json::from_str::<Event>(r#"{"kind":"tab.closed","tab":1}"#).is_ok());
    }

    #[test]
    fn integers_past_two_to_the_53_are_refused_both_ways() {
        let max = crate::json::MAX_SAFE_INTEGER;
        let at = format!(r#"{{"kind":"plugin.events_dropped","count":{max}}}"#);
        assert!(serde_json::from_str::<Event>(&at).is_ok());
        let past = format!(r#"{{"kind":"plugin.events_dropped","count":{}}}"#, max + 1);
        assert!(serde_json::from_str::<Event>(&past).is_err());
        let negative = format!(
            r#"{{"kind":"download.progressed","download":1,"received":0,"total":-{}}}"#,
            max + 1
        );
        assert!(serde_json::from_str::<Event>(&negative).is_err());
        assert!(serde_json::to_string(&Event::EventsDropped { count: max + 1 }).is_err());
    }

    #[test]
    fn strings_are_refused_past_their_limits() {
        let name = |n: usize| {
            format!(
                r#"{{"kind":"workspace.renamed","workspace":1,"name":"{}"}}"#,
                "n".repeat(n)
            )
        };
        assert!(serde_json::from_str::<Event>(&name(MAX_NAME)).is_ok());
        assert!(serde_json::from_str::<Event>(&name(MAX_NAME + 1)).is_err());
        let file = |n: usize| {
            format!(
                r#"{{"kind":"download.started","download":1,"name":"{}"}}"#,
                "f".repeat(n)
            )
        };
        assert!(serde_json::from_str::<Event>(&file(MAX_FILE_NAME)).is_ok());
        assert!(serde_json::from_str::<Event>(&file(MAX_FILE_NAME + 1)).is_err());
    }

    #[test]
    fn long_addresses_are_left_out_and_long_titles_cut() {
        let base = "https://example.org/";
        let at = format!("{base}{}", "a".repeat(MAX_URL - base.len()));
        let location = Location::of(&at, "t");
        assert_eq!(location.url.as_deref(), Some(at.as_str()));
        let past = format!("{at}a");
        let location = Location::of(&past, &"t".repeat(MAX_PAGE_TITLE + 5));
        assert_eq!(location.url, None);
        assert_eq!(location.origin.as_deref(), Some("https://example.org"));
        assert_eq!(
            location.title.map(|t| t.chars().count()),
            Some(MAX_PAGE_TITLE)
        );
    }
}
