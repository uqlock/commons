//! The plugin manifest (`plugin.json`): what a plugin is, what it may do and what it
//! adds to the browser.
//!
//! The manifest is the first thing the browser reads from a package that may come from
//! anyone, and the install card is drawn from it, so it is parsed as hostile input:
//! bounded in size, refused whole at the first problem (which the error names), with
//! unknown, duplicate and `null` fields refused rather than ignored, and text that could
//! mislead the reader refused rather than cleaned.
//!
//! Some checks need the browser's catalogs, which live in crates this one cannot depend
//! on: the capability catalog, the event kinds, the menu contexts, the grammar of menus'
//! `when` predicates and the hotkey rules. The caller passes them as a [`Vocabulary`],
//! so a manifest is checked with the same code that checks contributions at run time,
//! and a manifest that this browser cannot fully check is refused.

use crate::host::{check_host, check_https_url};
use crate::names::PRODUCT_ID_LABELS;
use crate::path::{FileKind, PackagePath};
use crate::pattern::MatchPattern;
use crate::text::{check_plain, escape, quote};
use crate::version::Version;
use std::collections::HashSet;
use std::fmt;
use std::ops::RangeInclusive;

/// Largest manifest, in bytes.
pub const MAX_MANIFEST: usize = 64 * 1024;
/// The one manifest format this crate reads.
pub const MANIFEST_VERSION: u32 = 1;
/// Plugin API versions (`api`) the browser supports.
pub const API_VERSIONS: RangeInclusive<u32> = 1..=1;
/// Shortest and longest plugin id, in bytes.
pub const ID_LEN: RangeInclusive<usize> = 3..=64;
/// Longest plugin name, in characters.
pub const MAX_NAME: usize = 48;
/// Longest description, in characters.
pub const MAX_DESCRIPTION: usize = 280;
/// Longest publisher name, in characters.
pub const MAX_PUBLISHER_NAME: usize = 64;
/// Memory limit of a plugin's logic, in MiB.
pub const MEMORY_MIB: RangeInclusive<u32> = 1..=64;
/// Memory limit of a plugin's logic when the manifest names none, in MiB.
pub const DEFAULT_MEMORY_MIB: u32 = 16;
/// Most capabilities, required and optional together.
pub const MAX_CAPABILITIES: usize = 64;
/// Longest capability name other than `net:<host>`, in bytes.
pub const MAX_CAPABILITY_NAME: usize = 64;
/// Most sites in a scope.
pub const MAX_SITES: usize = 64;
/// Store quota a manifest may declare, in MiB.
pub const QUOTA_MIB: RangeInclusive<u32> = 1..=16;
/// Store quota when the manifest names none, in MiB.
pub const DEFAULT_QUOTA_MIB: u32 = 1;
/// Most event subscriptions.
pub const MAX_EVENTS: usize = 128;
/// Most pieces of the interface a plugin replaces; more than the browser's catalog
/// has, so the catalog decides.
pub const MAX_REPLACES: usize = 32;
/// Longest id of a command, widget or data source, in bytes.
pub const MAX_CONTRIBUTION_ID: usize = 32;
/// Longest command or menu entry title, in characters.
pub const MAX_TITLE: usize = 64;
/// Most commands.
pub const MAX_COMMANDS: usize = 64;
/// Most widgets.
pub const MAX_WIDGETS: usize = 32;
/// Most data sources (the per-plugin budget of declarative data sources).
pub const MAX_DATA_SOURCES: usize = 8;
/// Most themes in `contributes.themes`.
pub const MAX_THEMES: usize = 8;
/// Most context menu entries.
pub const MAX_MENUS: usize = 64;
/// Most filter lists in `contributes.filter_lists`.
pub const MAX_FILTER_LISTS: usize = 8;
/// Most request rule files in `contributes.rule_resources`.
pub const MAX_RULE_RESOURCES: usize = 8;
/// Most entries in `contributes.content_scripts`.
pub const MAX_CONTENT_SCRIPTS: usize = 16;
/// Most style sheets, and most scripts, in one content script entry.
pub const MAX_CONTENT_FILES: usize = 8;
/// Most hotkey suggestions.
pub const MAX_HOTKEYS: usize = 64;
/// Longest `when` predicate, in bytes (the predicate grammar's own limit).
pub const MAX_PREDICATE: usize = 512;
/// Longest hotkey text, in bytes.
pub const MAX_CHORD: usize = 64;

/// Context fields a menu entry may receive when the user chooses it. They are page
/// data, delivered only for that one choice.
pub const MENU_FIELDS: &[&str] = &[
    // The right-clicked link's address.
    "link.url",
    // The selected text.
    "selection.text",
    // The page's address.
    "page.url",
    // The tab's identifier.
    "tab.id",
    // The right-clicked image's address.
    "image.url",
];

/// The capabilities whose sites `scopes` lists, each under its own name.
const AUTOMATION: &str = "automation";
const PAGE_RULES: &str = "page.rules";
const PAGE_REDIRECT: &str = "page.redirect";
/// The capability filter lists need.
const SHIELD_LISTS: &str = "shield.lists";
/// The capabilities content scripts need: style sheets, isolated-world scripts, and
/// scripts in the page's own world.
const PAGE_STYLES: &str = "page.styles";
const PAGE_SCRIPTS: &str = "page.scripts";
const PAGE_SCRIPTS_MAIN: &str = "page.scripts.main";
/// The capability an address-bar keyword or prefix needs.
const OMNIBOX_KEYWORD: &str = "omnibox.keyword";
/// The capability that receives all typed address-bar input (ADR 0075). It needs a
/// keyword or prefix as well, so the plugin is reachable without it.
const OMNIBOX_SUGGEST: &str = "omnibox.suggest";
/// Longest address-bar keyword.
pub const MAX_KEYWORD: usize = 32;
/// The characters an address-bar prefix may be (ADR 0075). Left out: characters that
/// start addresses, paths or the browser's own modes (`/`, `.`, `:`, `?`, `@`).
pub const OMNIBOX_PREFIXES: &[char] = &['!', '=', '>', '#', ';', '~'];
/// Prefix of capabilities that allow HTTPS to one host.
const NET_PREFIX: &str = "net:";
/// The capability for hosts the user enters in the plugin's settings. It is in the
/// catalog like any other name, not a host.
const NET_USER: &str = "net:user";
/// Ids starting with this are the browser's own contributions (`browser.*` shield
/// sections, and any id that could be read as one).
const FIRST_PARTY_ID_PREFIX: &str = "browser";

/// The browser's catalogs and run-time validators, which a manifest is checked
/// against. The browser implements it with the code that checks contributions at run
/// time; tools that check packages use the same implementation.
pub trait Vocabulary {
    /// Whether `name` is a capability of the catalog. `net:<host>` names never reach
    /// this; `net:user` does.
    fn is_capability(&self, name: &str) -> bool;
    /// Whether `capability` (one [`Vocabulary::is_capability`] accepts) gives the plugin
    /// browsing data in any form, which rules out the plain `local` store.
    fn reveals_browsing_data(&self, capability: &str) -> bool;
    /// Whether `kind` is an event kind of the catalog.
    fn is_event_kind(&self, kind: &str) -> bool;
    /// Whether plugins may add entries to the context menus of `context`.
    fn is_menu_context(&self, context: &str) -> bool;
    /// Checks a menu entry's `when` predicate; the error says why it is refused.
    fn check_when(&self, predicate: &str) -> Result<(), String>;
    /// Checks a suggested hotkey: well formed, in the browser's own spelling, and a
    /// chord plugins may bind; the error says why it is refused.
    fn check_hotkey(&self, chord: &str) -> Result<(), String>;
    /// Whether `name` is a piece of the interface plugins may replace (ADR 0032).
    fn is_piece(&self, name: &str) -> bool;
}

/// Why a manifest is refused: the first field that failed and what is wrong with it.
/// Untrusted text in the message is escaped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestError {
    field: String,
    problem: String,
}

impl ManifestError {
    fn new(field: impl Into<String>, problem: impl Into<String>) -> Self {
        ManifestError {
            field: field.into(),
            problem: problem.into(),
        }
    }

    /// The path of the field that failed (`contributes.menus[2].when`), or an empty
    /// string when the manifest as a whole failed.
    pub fn field(&self) -> &str {
        &self.field
    }
}

impl fmt::Display for ManifestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.field.is_empty() {
            write!(f, "{}", self.problem)
        } else {
            write!(f, "{}: {}", self.field, self.problem)
        }
    }
}

impl std::error::Error for ManifestError {}

/// A manifest that passed every check. Only [`parse`] creates one.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Manifest {
    /// Lowercase reverse-DNS id; the plugin's identity together with its publisher key.
    pub id: String,
    /// Plain text, 1 to [`MAX_NAME`] characters.
    pub name: String,
    /// Ordered as semver orders versions; updates must be strictly higher.
    pub version: Version,
    /// Plugin API version, within [`API_VERSIONS`].
    pub api: u32,
    /// Plain text, 1 to [`MAX_DESCRIPTION`] characters.
    pub description: String,
    /// Who publishes the plugin, self-declared.
    pub publisher: Publisher,
    /// An `https` URL, shown and never fetched.
    pub homepage: Option<String>,
    /// The PNG icon in the package.
    pub icon: PackagePath,
    /// Without logic the plugin is declarative only and never loads in a plugin host.
    pub logic: Option<Logic>,
    /// Capabilities accepted at install, or the install is cancelled.
    pub required: Vec<Capability>,
    /// Capabilities the plugin asks for later, during a gesture.
    pub optional: Vec<Capability>,
    /// The sites `automation` may run on; present exactly when `automation` is listed.
    pub automation_sites: Option<Sites>,
    /// The sites whose pages the plugin's request rules apply on; present exactly when
    /// `page.rules` is listed.
    pub rules_sites: Option<Sites>,
    /// The sites whose pages its rules may redirect to another site from; present
    /// exactly when `page.redirect` is listed, and never every site.
    pub redirect_sites: Option<Sites>,
    /// Where the plugin's store is kept.
    pub storage: Storage,
    /// The event kinds the plugin subscribes to.
    pub events: Vec<EventSubscription>,
    /// The pieces of the interface the plugin draws instead of the browser, each once,
    /// as the manifest lists them. Only those the user accepts are replaced.
    pub replaces: Vec<String>,
    /// What the plugin adds to the browser.
    pub contributes: Contributions,
    /// Where updates are announced, for plugins not installed from a marketplace.
    pub release_url: Option<String>,
}

impl Manifest {
    /// Every file the manifest names, each once: the icon, the logic module, widget and
    /// data source files, menu entry icons and the settings schema. Each must be in the
    /// package, with the extension of the kind expected there.
    pub fn files(&self) -> Vec<&PackagePath> {
        let mut files = vec![&self.icon];
        files.extend(self.logic.iter().map(|logic| &logic.module));
        let contributes = &self.contributes;
        files.extend(contributes.widgets.iter().map(|widget| &widget.file));
        files.extend(contributes.data_sources.iter().map(|source| &source.file));
        files.extend(
            contributes
                .menus
                .iter()
                .filter_map(|menu| menu.icon.as_ref()),
        );
        files.extend(contributes.settings.iter().map(|settings| &settings.schema));
        files.extend(contributes.themes.iter().map(|theme| &theme.file));
        files.extend(contributes.filter_lists.iter().map(|list| &list.file));
        files.extend(contributes.rule_resources.iter().map(|rules| &rules.file));
        for script in &contributes.content_scripts {
            files.extend(script.css.iter().chain(&script.js));
        }
        let mut seen = HashSet::new();
        files.retain(|path| seen.insert(*path));
        files
    }

    /// Whether the package only contributes themes: no logic, capability, event,
    /// replaced piece or other contribution. Such a package changes how the browser
    /// looks and can neither run code nor read anything, which its install card says.
    pub fn is_theme_only(&self) -> bool {
        let c = &self.contributes;
        !c.themes.is_empty()
            && self.logic.is_none()
            && self.required.is_empty()
            && self.optional.is_empty()
            && self.events.is_empty()
            && self.replaces.is_empty()
            && c.commands.is_empty()
            && c.widgets.is_empty()
            && c.data_sources.is_empty()
            && c.menus.is_empty()
            && c.hotkeys.is_empty()
            && c.settings.is_none()
            && c.filter_lists.is_empty()
            && c.rule_resources.is_empty()
            && c.content_scripts.is_empty()
            && c.omnibox.is_none()
    }
}

/// Who publishes the plugin, as the publisher states it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Publisher {
    /// Plain text, 1 to [`MAX_PUBLISHER_NAME`] characters.
    pub name: String,
    /// An `https` URL, shown and never fetched.
    pub url: Option<String>,
}

/// The plugin's logic module and its memory limit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Logic {
    /// The module in the package: a `.wasm` WebAssembly module, or a `.js` module built
    /// by the JavaScript SDK (ADR 0030). Its extension decides which plugin host runs it.
    pub module: PackagePath,
    /// Memory limit in MiB, within [`MEMORY_MIB`].
    pub memory_mib: u32,
}

/// A capability the manifest lists.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Capability {
    /// `net:<host>`: HTTPS to that host (stored without a `:443` port).
    Net(String),
    /// Any other capability of the catalog, by name.
    Named(String),
}

impl fmt::Display for Capability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Capability::Net(host) => write!(f, "{NET_PREFIX}{host}"),
            Capability::Named(name) => f.write_str(name),
        }
    }
}

/// The sites of a site scope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Sites {
    /// `["*"]`: every site.
    All,
    /// Listed sites, at least one.
    Listed(Vec<Site>),
}

/// One site of a scope.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Site {
    /// Exactly this host.
    Host(String),
    /// `*.<host>`: every host under this one, not the host itself.
    Under(String),
}

/// Where the plugin's store is kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageMode {
    /// In memory, gone when the browser exits.
    Session,
    /// In the profile, unencrypted; only for plugins that receive no browsing data.
    Local,
    /// In the profile, sealed under a vault keyring.
    Sealed,
}

/// The plugin's store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Storage {
    /// Where the store is kept.
    pub mode: StorageMode,
    /// Quota in MiB, within [`QUOTA_MIB`].
    pub quota_mib: u32,
}

/// An event kind the plugin subscribes to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventSubscription {
    /// An event kind of the browser's catalog.
    pub kind: String,
    /// Whether the event loads the plugin's logic when it is not loaded.
    pub wake: bool,
}

/// What the plugin adds to the browser.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Contributions {
    /// Commands that menus, hotkeys and controls run.
    pub commands: Vec<CommandContribution>,
    /// Widgets, each described in a JSON file.
    pub widgets: Vec<FileContribution>,
    /// Declarative data sources, each described in a JSON file.
    pub data_sources: Vec<FileContribution>,
    /// Context menu entries.
    pub menus: Vec<MenuContribution>,
    /// Suggested hotkeys.
    pub hotkeys: Vec<HotkeyContribution>,
    /// The settings schema, if the plugin has settings.
    pub settings: Option<SettingsContribution>,
    /// Themes (`theme.json` files, ADR 0029), checked by the theme parser when the
    /// package is installed.
    pub themes: Vec<FileContribution>,
    /// Filter lists (`.txt`, Adblock syntax) the user may turn on, each off until then.
    pub filter_lists: Vec<ListContribution>,
    /// Request rule files (`.json`, ADR 0035), each on or off as `enabled` says until
    /// the user switches it.
    pub rule_resources: Vec<ListContribution>,
    /// Style sheets and scripts for the pages their match patterns name, in Chrome's
    /// `content_scripts` shape (ADR 0035).
    pub content_scripts: Vec<ContentScript>,
    /// The address-bar keyword or prefix whose following text goes to the plugin, as
    /// Chrome's `omnibox.keyword`.
    pub omnibox: Option<OmniboxContribution>,
}

/// An address-bar keyword or prefix: typing the keyword and a space, or input starting
/// with the prefix, puts the address bar in the plugin's
/// keyword mode (widgets, section 3.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OmniboxContribution {
    /// 1 to [`MAX_KEYWORD`] characters: lowercase ASCII letters and digits, and `-`
    /// between them; never a `.`, so that it cannot shadow a host name.
    pub keyword: Option<String>,
    /// One of [`OMNIBOX_PREFIXES`]: input starting with it goes to the plugin without
    /// it, and needs no space after it (ADR 0075). At least one of `keyword` and
    /// `prefix` is set.
    pub prefix: Option<char>,
}

/// Style sheets and scripts for the pages that match, as Chrome's `content_scripts`
/// entries name them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContentScript {
    /// The pages it applies to, at least one pattern.
    pub matches: Vec<MatchPattern>,
    /// Pages it never applies to, though they match.
    pub exclude_matches: Vec<MatchPattern>,
    /// `.css` files, added to matching pages (`page.styles`).
    pub css: Vec<PackagePath>,
    /// `.js` files, run in matching pages (`page.scripts`).
    pub js: Vec<PackagePath>,
    /// When its scripts run.
    pub run_at: RunAt,
    /// The world its scripts run in.
    pub world: World,
    /// Whether it applies to frames inside the page too, not only to the top document.
    pub all_frames: bool,
}

impl ContentScript {
    /// Whether it applies to a document at `url`: a pattern of `matches` matches it and
    /// none of `exclude_matches` does.
    pub fn applies_to(&self, url: &str) -> bool {
        self.matches.iter().any(|p| p.matches(url))
            && !self.exclude_matches.iter().any(|p| p.matches(url))
    }
}

/// When a content script's scripts run, as Chrome's `run_at` says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunAt {
    /// Before the page's own scripts (`document_start`).
    DocumentStart,
    /// Once the document is parsed (`document_end`).
    DocumentEnd,
    /// Once it has loaded or soon after (`document_idle`, the default).
    DocumentIdle,
}

/// The JavaScript world a content script's scripts run in, as Chrome's `world` says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum World {
    /// A world of the plugin's own, sharing only the DOM with the page (`ISOLATED`, the
    /// default).
    Isolated,
    /// The page's own world (`MAIN`).
    Main,
}

/// A filter list or a request rule file the user switches on and off.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListContribution {
    /// `[a-z0-9_-]`, 1 to [`MAX_CONTRIBUTION_ID`] bytes, unique in its list.
    pub id: String,
    /// Plain text, 1 to [`MAX_TITLE`] characters, shown beside its switch.
    pub title: String,
    /// The file in the package.
    pub file: PackagePath,
    /// Whether it is on before the user switches it; filter lists are always off.
    pub enabled: bool,
}

/// A command menus, hotkeys and controls can run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandContribution {
    /// `[a-z0-9_-]`, 1 to [`MAX_CONTRIBUTION_ID`] bytes, unique among the commands.
    pub id: String,
    /// Plain text, 1 to [`MAX_TITLE`] characters.
    pub title: String,
}

/// A contribution described in a file of its own (a widget or a data source).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileContribution {
    /// `[a-z0-9_-]`, 1 to [`MAX_CONTRIBUTION_ID`] bytes, unique in its list.
    pub id: String,
    /// The JSON file that describes it.
    pub file: PackagePath,
}

/// A context menu entry that runs one of the plugin's commands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MenuContribution {
    /// A menu context plugins may add entries to.
    pub context: String,
    /// The id of one of the plugin's commands.
    pub command: String,
    /// Plain text, 1 to [`MAX_TITLE`] characters.
    pub title: String,
    /// A PNG in the package.
    pub icon: Option<PackagePath>,
    /// The predicate deciding when the entry is shown.
    pub when: String,
    /// Fields of [`MENU_FIELDS`] the command receives when the entry is chosen.
    pub receives: Vec<String>,
}

/// A hotkey the plugin suggests for one of its commands; inactive until the user
/// confirms it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HotkeyContribution {
    /// The id of one of the plugin's commands.
    pub command: String,
    /// The chord, written as the browser writes it (`Ctrl+Alt+W`).
    pub suggested: String,
}

/// The plugin's settings schema.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SettingsContribution {
    /// The JSON schema file in the package.
    pub schema: PackagePath,
    /// Schema version, from 1; raised when the schema changes.
    pub version: u32,
}

/// The JSON as written, before any check other than its shape. Every struct refuses
/// unknown fields; derived struct deserialization refuses duplicate fields; optional
/// fields refuse an explicit `null`.
mod raw {
    use serde::{Deserialize, Deserializer};

    /// Deserializes a present field into `Some`, refusing `null`. Absent fields take
    /// `None` through `#[serde(default)]`.
    fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
        d: D,
    ) -> Result<Option<T>, D::Error> {
        T::deserialize(d).map(Some)
    }

    /// Only the format version, read first so that a manifest of another format is
    /// refused for its version rather than for fields this crate does not know.
    #[derive(Deserialize)]
    pub struct Probe {
        pub manifest_version: u32,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Manifest {
        #[expect(dead_code, reason = "checked through `Probe` before this is parsed")]
        pub manifest_version: u32,
        pub id: String,
        pub name: String,
        pub version: String,
        pub api: u32,
        pub description: String,
        pub publisher: Publisher,
        #[serde(default, deserialize_with = "present")]
        pub homepage: Option<String>,
        pub icon: String,
        #[serde(default, deserialize_with = "present")]
        pub logic: Option<Logic>,
        #[serde(default)]
        pub capabilities: Capabilities,
        #[serde(default)]
        pub scopes: Scopes,
        #[serde(default, deserialize_with = "present")]
        pub storage: Option<Storage>,
        #[serde(default)]
        pub events: Vec<Event>,
        #[serde(default)]
        pub replaces: Vec<String>,
        #[serde(default)]
        pub contributes: Contributes,
        #[serde(default, deserialize_with = "present")]
        pub update: Option<Update>,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Publisher {
        pub name: String,
        #[serde(default, deserialize_with = "present")]
        pub url: Option<String>,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Logic {
        pub module: String,
        #[serde(default, deserialize_with = "present")]
        pub memory_mib: Option<u32>,
    }

    #[derive(Deserialize, Default)]
    #[serde(deny_unknown_fields)]
    pub struct Capabilities {
        #[serde(default)]
        pub required: Vec<String>,
        #[serde(default)]
        pub optional: Vec<String>,
    }

    #[derive(Deserialize, Default)]
    #[serde(deny_unknown_fields)]
    pub struct Scopes {
        #[serde(default, deserialize_with = "present")]
        pub automation: Option<SiteScope>,
        #[serde(default, rename = "page.rules", deserialize_with = "present")]
        pub page_rules: Option<SiteScope>,
        #[serde(default, rename = "page.redirect", deserialize_with = "present")]
        pub page_redirect: Option<SiteScope>,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct SiteScope {
        pub sites: Vec<String>,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Storage {
        pub mode: StorageMode,
        #[serde(default, deserialize_with = "present")]
        pub quota_mib: Option<u32>,
    }

    #[derive(Deserialize, Clone, Copy)]
    #[serde(rename_all = "lowercase")]
    pub enum StorageMode {
        Session,
        Local,
        Sealed,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Event {
        pub kind: String,
        pub wake: bool,
    }

    #[derive(Deserialize, Default)]
    #[serde(deny_unknown_fields)]
    pub struct Contributes {
        #[serde(default)]
        pub commands: Vec<Command>,
        #[serde(default)]
        pub widgets: Vec<FileRef>,
        #[serde(default)]
        pub data_sources: Vec<FileRef>,
        #[serde(default)]
        pub menus: Vec<Menu>,
        #[serde(default)]
        pub hotkeys: Vec<Hotkey>,
        #[serde(default, deserialize_with = "present")]
        pub settings: Option<Settings>,
        #[serde(default)]
        pub themes: Vec<FileRef>,
        #[serde(default)]
        pub filter_lists: Vec<ListRef>,
        #[serde(default)]
        pub rule_resources: Vec<RulesRef>,
        #[serde(default)]
        pub content_scripts: Vec<ContentScript>,
        #[serde(default, deserialize_with = "present")]
        pub omnibox: Option<Omnibox>,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Omnibox {
        pub keyword: Option<String>,
        pub prefix: Option<String>,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct ContentScript {
        pub matches: Vec<String>,
        #[serde(default)]
        pub exclude_matches: Vec<String>,
        #[serde(default)]
        pub css: Vec<String>,
        #[serde(default)]
        pub js: Vec<String>,
        #[serde(default)]
        pub run_at: Option<String>,
        #[serde(default)]
        pub world: Option<String>,
        #[serde(default)]
        pub all_frames: bool,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct ListRef {
        pub id: String,
        pub title: String,
        pub file: String,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct RulesRef {
        pub id: String,
        pub title: String,
        pub file: String,
        pub enabled: bool,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Command {
        pub id: String,
        pub title: String,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct FileRef {
        pub id: String,
        pub file: String,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Menu {
        pub context: String,
        pub command: String,
        pub title: String,
        #[serde(default, deserialize_with = "present")]
        pub icon: Option<String>,
        pub when: String,
        #[serde(default)]
        pub receives: Vec<String>,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Hotkey {
        pub command: String,
        pub suggested: String,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Settings {
        pub schema: String,
        pub version: u32,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Update {
        pub release_url: String,
    }
}

/// Parses and checks a manifest. Fails with the first problem found, in the order the
/// fields are documented: size, JSON shape (objects written as arrays, unknown,
/// duplicate, missing, `null` and mistyped fields), format version, then each field's own rules and the rules between
/// fields.
pub fn parse(bytes: &[u8], vocabulary: &dyn Vocabulary) -> Result<Manifest, ManifestError> {
    if bytes.len() > MAX_MANIFEST {
        return Err(ManifestError::new(
            "",
            format!("the manifest is larger than {MAX_MANIFEST} bytes"),
        ));
    }
    let tree: serde_json::Value = serde_json::from_slice(bytes).map_err(json_error)?;
    check_arrays(&tree, false)?;
    let probe: raw::Probe = serde_json::from_slice(bytes).map_err(json_error)?;
    if probe.manifest_version != MANIFEST_VERSION {
        return Err(ManifestError::new(
            "manifest_version",
            format!(
                "is {}; this browser reads manifest version {MANIFEST_VERSION}",
                probe.manifest_version
            ),
        ));
    }
    let manifest: raw::Manifest = serde_json::from_slice(bytes).map_err(json_error)?;
    Checker { vocabulary }.manifest(manifest)
}

/// Reads only a manifest's `id` and `version`, each checked by its own rule, for tools
/// that name a package file (`<id>-<version>`) before the whole manifest is checked.
/// It is not a check of the manifest: [`parse`] is.
pub fn identity(bytes: &[u8]) -> Result<(String, Version), ManifestError> {
    if bytes.len() > MAX_MANIFEST {
        return Err(ManifestError::new(
            "",
            format!("the manifest is larger than {MAX_MANIFEST} bytes"),
        ));
    }
    let tree: serde_json::Value = serde_json::from_slice(bytes).map_err(json_error)?;
    let text = |field: &str| match tree.get(field) {
        Some(serde_json::Value::String(text)) => Ok(text.clone()),
        Some(_) => Err(ManifestError::new(field, "is not a string")),
        None => Err(ManifestError::new(field, "is missing")),
    };
    let id = text("id")?;
    at("id", check_id(&id))?;
    let version = at("version", Version::parse(&text("version")?))?;
    Ok((id, version))
}

/// Fields whose values are JSON arrays; every other value that is an array is refused.
const LIST_FIELDS: &[&str] = &[
    "required",
    "optional",
    "sites",
    "events",
    "replaces",
    "commands",
    "widgets",
    "data_sources",
    "menus",
    "hotkeys",
    "themes",
    "receives",
    "filter_lists",
    "rule_resources",
    "content_scripts",
    "matches",
    "exclude_matches",
    "css",
    "js",
];

/// Refuses arrays anywhere but as the value of one of [`LIST_FIELDS`], and arrays
/// directly inside arrays. Serde's derived structs also read a sequence of their
/// fields in declaration order, where unknown and duplicate fields cannot be detected;
/// without this check every object of the manifest would have a second, positional
/// encoding that other tools reading manifests would not share. `list` says whether
/// `value` is the value of a list field. The depth is bounded by `serde_json`'s
/// recursion limit.
fn check_arrays(value: &serde_json::Value, list: bool) -> Result<(), ManifestError> {
    match value {
        serde_json::Value::Object(map) => {
            for (key, value) in map {
                check_arrays(value, LIST_FIELDS.contains(&key.as_str()))?;
            }
        }
        serde_json::Value::Array(items) => {
            if !list {
                return Err(ManifestError::new(
                    "",
                    "not a valid manifest: an array where an object or value is expected",
                ));
            }
            for item in items {
                check_arrays(item, false)?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// A JSON or shape error, with untrusted text in serde's message (field names, string
/// values) escaped.
fn json_error(error: serde_json::Error) -> ManifestError {
    ManifestError::new(
        "",
        format!("not a valid manifest: {}", escape(&error.to_string(), 300)),
    )
}

/// An id of a command, widget or data source: 1 to [`MAX_CONTRIBUTION_ID`] bytes of
/// `[a-z0-9_-]`.
fn check_contribution_id(id: &str) -> Result<(), String> {
    if id.is_empty() || id.len() > MAX_CONTRIBUTION_ID {
        return Err(format!("is not 1 to {MAX_CONTRIBUTION_ID} bytes long"));
    }
    if !id
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
    {
        return Err("has characters other than a-z, 0-9, _ and -".to_string());
    }
    Ok(())
}

/// The plugin id: lowercase reverse-DNS, at least two labels of `[a-z0-9-]`, none
/// starting or ending with `-`, and not reserved for the browser.
pub fn check_id(id: &str) -> Result<(), String> {
    if !ID_LEN.contains(&id.len()) {
        return Err(format!(
            "is not {} to {} bytes long",
            ID_LEN.start(),
            ID_LEN.end()
        ));
    }
    let labels: Vec<&str> = id.split('.').collect();
    if labels.len() < 2 {
        return Err("is not a reverse-DNS name of at least two labels".to_string());
    }
    for label in &labels {
        if label.is_empty() {
            return Err("has an empty label".to_string());
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err("has characters other than lowercase a-z, 0-9, - and .".to_string());
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err("has a label that starts or ends with -".to_string());
        }
    }
    if id.starts_with(FIRST_PARTY_ID_PREFIX)
        || labels
            .iter()
            .any(|l| PRODUCT_ID_LABELS.iter().any(|p| l.starts_with(p)))
    {
        return Err("is reserved for the browser's own plugins".to_string());
    }
    Ok(())
}

/// Text that is checked by a catalog: printable ASCII only, at most `max` bytes. The
/// catalogs' own grammars are ASCII; anything else is refused before they see it.
fn check_ascii(text: &str, max: usize) -> Result<(), String> {
    if text.len() > max {
        return Err(format!("is longer than {max} bytes"));
    }
    if !text.bytes().all(|b| (b' '..=b'~').contains(&b)) {
        return Err("has characters other than printable ASCII".to_string());
    }
    Ok(())
}

struct Checker<'a> {
    vocabulary: &'a dyn Vocabulary,
}

/// The logic module's path: one `.wasm` or one `.js` file of the package (ADR 0030).
fn logic_module(path: &str) -> Result<PackagePath, String> {
    PackagePath::parse(path, FileKind::Wasm)
        .or_else(|_| PackagePath::parse(path, FileKind::Js))
        .map_err(|e| match crate::path::extension(path) {
            Ok(extension) if extension != "wasm" && extension != "js" => {
                "is neither a .wasm nor a .js module".to_string()
            }
            _ => e,
        })
}

/// `result` with its error, if any, attributed to `field`.
fn at<T>(field: &str, result: Result<T, String>) -> Result<T, ManifestError> {
    result.map_err(|problem| ManifestError::new(field, problem))
}

/// Refuses a list longer than `max`.
fn at_most<T>(field: &str, list: &[T], max: usize) -> Result<(), ManifestError> {
    if list.len() > max {
        return Err(ManifestError::new(
            field,
            format!("has more than {max} entries"),
        ));
    }
    Ok(())
}

impl Checker<'_> {
    fn manifest(&self, raw: raw::Manifest) -> Result<Manifest, ManifestError> {
        at("id", check_id(&raw.id))?;
        at("name", check_plain(&raw.name, 1, MAX_NAME))?;
        let version = at("version", Version::parse(&raw.version))?;
        if !API_VERSIONS.contains(&raw.api) {
            return Err(ManifestError::new(
                "api",
                format!(
                    "is {}; this browser supports {} to {}",
                    raw.api,
                    API_VERSIONS.start(),
                    API_VERSIONS.end()
                ),
            ));
        }
        at(
            "description",
            check_plain(&raw.description, 1, MAX_DESCRIPTION),
        )?;
        at(
            "publisher.name",
            check_plain(&raw.publisher.name, 1, MAX_PUBLISHER_NAME),
        )?;
        if let Some(url) = &raw.publisher.url {
            at("publisher.url", check_https_url(url, true))?;
        }
        if let Some(url) = &raw.homepage {
            at("homepage", check_https_url(url, true))?;
        }
        let icon = at("icon", PackagePath::parse(&raw.icon, FileKind::Png))?;
        let logic = match raw.logic {
            None => None,
            Some(logic) => {
                let module = at("logic.module", logic_module(&logic.module))?;
                let memory_mib = logic.memory_mib.unwrap_or(DEFAULT_MEMORY_MIB);
                if !MEMORY_MIB.contains(&memory_mib) {
                    return Err(ManifestError::new(
                        "logic.memory_mib",
                        format!("is not {} to {}", MEMORY_MIB.start(), MEMORY_MIB.end()),
                    ));
                }
                Some(Logic { module, memory_mib })
            }
        };
        let (required, optional) = self.capabilities(&raw.capabilities)?;
        let listed = |name: &str| {
            required
                .iter()
                .chain(&optional)
                .any(|c| matches!(c, Capability::Named(n) if n == name))
        };
        let automation_sites = match &raw.scopes.automation {
            Some(scope) => {
                if !listed(AUTOMATION) {
                    return Err(ManifestError::new(
                        "scopes.automation",
                        "is set, but automation is not among the capabilities",
                    ));
                }
                Some(sites("scopes.automation.sites", &scope.sites)?)
            }
            None if listed(AUTOMATION) => {
                return Err(ManifestError::new(
                    "scopes.automation",
                    "is missing: the automation capability needs the sites it may run on",
                ));
            }
            None => None,
        };
        let rules_sites = scope(
            PAGE_RULES,
            raw.scopes.page_rules.as_ref(),
            listed(PAGE_RULES),
        )?;
        let redirect_sites = scope(
            PAGE_REDIRECT,
            raw.scopes.page_redirect.as_ref(),
            listed(PAGE_REDIRECT),
        )?;
        if redirect_sites == Some(Sites::All) {
            return Err(ManifestError::new(
                "scopes.page.redirect.sites",
                "lists \"*\": redirects to another site are allowed only from listed sites",
            ));
        }
        if listed(PAGE_REDIRECT) && !listed(PAGE_RULES) {
            return Err(ManifestError::new(
                "capabilities",
                "list page.redirect without page.rules: redirects are request rules",
            ));
        }
        let events = self.events(&raw.events, logic.is_some())?;
        let replaces = self.replaces(&raw.replaces, logic.is_some())?;
        let contributes = self.contributions(&raw.contributes)?;
        for (field, present, capability) in [
            (
                "contributes.filter_lists",
                !contributes.filter_lists.is_empty(),
                SHIELD_LISTS,
            ),
            (
                "contributes.rule_resources",
                !contributes.rule_resources.is_empty(),
                PAGE_RULES,
            ),
            (
                "contributes.content_scripts",
                contributes
                    .content_scripts
                    .iter()
                    .any(|c| !c.css.is_empty()),
                PAGE_STYLES,
            ),
            (
                "contributes.content_scripts",
                contributes.content_scripts.iter().any(|c| !c.js.is_empty()),
                PAGE_SCRIPTS,
            ),
            (
                "contributes.content_scripts",
                contributes
                    .content_scripts
                    .iter()
                    .any(|c| c.world == World::Main),
                PAGE_SCRIPTS_MAIN,
            ),
            (
                "contributes.omnibox",
                contributes.omnibox.is_some(),
                OMNIBOX_KEYWORD,
            ),
        ] {
            if present && !listed(capability) {
                return Err(ManifestError::new(
                    field,
                    format!("needs {capability}, which is not among the capabilities"),
                ));
            }
            if !present && listed(capability) {
                return Err(ManifestError::new(
                    field,
                    format!("has nothing that needs {capability}, which is among the capabilities"),
                ));
            }
            // Their switches and grants are kept with the plugins the hosts run.
            if present && logic.is_none() {
                return Err(ManifestError::new(
                    field,
                    "is set, but the plugin has no logic: lists, rules and content scripts \
                     need a logic module in this version",
                ));
            }
        }
        if listed(OMNIBOX_SUGGEST) && contributes.omnibox.is_none() {
            return Err(ManifestError::new(
                "contributes.omnibox",
                "is missing: omnibox.suggest needs a keyword or prefix that reaches the \
                 plugin without it",
            ));
        }
        let storage = self.storage(raw.storage.as_ref(), &required, &optional, &contributes)?;
        let release_url = match raw.update {
            Some(update) => {
                at(
                    "update.release_url",
                    check_https_url(&update.release_url, false),
                )?;
                Some(update.release_url)
            }
            None => None,
        };
        Ok(Manifest {
            id: raw.id,
            name: raw.name,
            version,
            api: raw.api,
            description: raw.description,
            publisher: Publisher {
                name: raw.publisher.name,
                url: raw.publisher.url,
            },
            homepage: raw.homepage,
            icon,
            logic,
            required,
            optional,
            automation_sites,
            rules_sites,
            redirect_sites,
            storage,
            events,
            replaces,
            contributes,
            release_url,
        })
    }

    fn capabilities(
        &self,
        raw: &raw::Capabilities,
    ) -> Result<(Vec<Capability>, Vec<Capability>), ManifestError> {
        if raw.required.len() + raw.optional.len() > MAX_CAPABILITIES {
            return Err(ManifestError::new(
                "capabilities",
                format!("lists more than {MAX_CAPABILITIES} capabilities"),
            ));
        }
        let mut seen = HashSet::new();
        let mut lists = [Vec::new(), Vec::new()];
        for (list, (which, names)) in lists
            .iter_mut()
            .zip([("required", &raw.required), ("optional", &raw.optional)])
        {
            for (i, name) in names.iter().enumerate() {
                let field = format!("capabilities.{which}[{i}]");
                let capability = self.capability(&field, name)?;
                if !seen.insert(capability.clone()) {
                    return Err(ManifestError::new(
                        field,
                        format!("lists {capability} a second time"),
                    ));
                }
                list.push(capability);
            }
        }
        let [required, optional] = lists;
        Ok((required, optional))
    }

    fn capability(&self, field: &str, name: &str) -> Result<Capability, ManifestError> {
        if let Some(rest) = name.strip_prefix(NET_PREFIX)
            && name != NET_USER
        {
            let host = match rest.split_once(':') {
                None => rest,
                Some((host, "443")) => host,
                Some(_) => return Err(ManifestError::new(field, "has a port other than 443")),
            };
            at(field, check_host(host))?;
            return Ok(Capability::Net(host.to_string()));
        }
        let known = name.len() <= MAX_CAPABILITY_NAME
            && name.bytes().all(|b| {
                b.is_ascii_lowercase()
                    || b.is_ascii_digit()
                    || matches!(b, b'.' | b'_' | b':' | b'-')
            })
            && self.vocabulary.is_capability(name);
        if !known {
            return Err(ManifestError::new(
                field,
                format!("{} is not a capability this browser knows", quote(name)),
            ));
        }
        Ok(Capability::Named(name.to_string()))
    }

    fn events(
        &self,
        raw: &[raw::Event],
        has_logic: bool,
    ) -> Result<Vec<EventSubscription>, ManifestError> {
        if !raw.is_empty() && !has_logic {
            return Err(ManifestError::new(
                "events",
                "needs logic: events are delivered to the plugin's module",
            ));
        }
        at_most("events", raw, MAX_EVENTS)?;
        let mut seen = HashSet::new();
        let mut events = Vec::new();
        for (i, event) in raw.iter().enumerate() {
            let field = format!("events[{i}].kind");
            let known = check_ascii(&event.kind, MAX_CAPABILITY_NAME).is_ok()
                && self.vocabulary.is_event_kind(&event.kind);
            if !known {
                return Err(ManifestError::new(
                    field,
                    format!(
                        "{} is not an event kind this browser knows",
                        quote(&event.kind)
                    ),
                ));
            }
            if !seen.insert(event.kind.as_str()) {
                return Err(ManifestError::new(
                    field,
                    "subscribes to that kind a second time",
                ));
            }
            events.push(EventSubscription {
                kind: event.kind.clone(),
                wake: event.wake,
            });
        }
        Ok(events)
    }

    /// The pieces of the interface the plugin replaces: each a piece of the browser's
    /// catalog, listed once. Replacing a piece needs logic: a piece shows the browser's
    /// data and the user's actions on it reach the plugin's module.
    fn replaces(&self, raw: &[String], has_logic: bool) -> Result<Vec<String>, ManifestError> {
        if !raw.is_empty() && !has_logic {
            return Err(ManifestError::new(
                "replaces",
                "needs logic: a replaced piece shows the browser's data and its actions reach the plugin's module",
            ));
        }
        at_most("replaces", raw, MAX_REPLACES)?;
        let mut pieces: Vec<String> = Vec::new();
        for (i, name) in raw.iter().enumerate() {
            let field = format!("replaces[{i}]");
            let known =
                check_ascii(name, MAX_CAPABILITY_NAME).is_ok() && self.vocabulary.is_piece(name);
            if !known {
                return Err(ManifestError::new(
                    field,
                    format!(
                        "{} is not a piece of the interface this browser lets plugins replace",
                        quote(name)
                    ),
                ));
            }
            if pieces.contains(name) {
                return Err(ManifestError::new(
                    field,
                    format!("lists {} a second time", quote(name)),
                ));
            }
            pieces.push(name.clone());
        }
        Ok(pieces)
    }

    fn contributions(&self, raw: &raw::Contributes) -> Result<Contributions, ManifestError> {
        // A JSON file has one type, so each is named once across all contributions.
        let mut json_files = HashSet::new();
        let mut claim_json = |field: &str, path: &PackagePath| {
            if json_files.insert(path.clone()) {
                Ok(())
            } else {
                Err(ManifestError::new(
                    field,
                    "names a file another contribution already names",
                ))
            }
        };

        at_most("contributes.commands", &raw.commands, MAX_COMMANDS)?;
        let mut commands = Vec::new();
        let mut command_ids = HashSet::new();
        for (i, command) in raw.commands.iter().enumerate() {
            let field = format!("contributes.commands[{i}]");
            at(&format!("{field}.id"), check_contribution_id(&command.id))?;
            if !command_ids.insert(command.id.as_str()) {
                return Err(ManifestError::new(
                    format!("{field}.id"),
                    "is used by another command",
                ));
            }
            at(
                &format!("{field}.title"),
                check_plain(&command.title, 1, MAX_TITLE),
            )?;
            commands.push(CommandContribution {
                id: command.id.clone(),
                title: command.title.clone(),
            });
        }

        let mut file_contributions = |list: &str,
                                      raw: &[raw::FileRef],
                                      max: usize|
         -> Result<Vec<FileContribution>, ManifestError> {
            at_most(&format!("contributes.{list}"), raw, max)?;
            let mut ids = HashSet::new();
            let mut out = Vec::new();
            for (i, entry) in raw.iter().enumerate() {
                let field = format!("contributes.{list}[{i}]");
                at(&format!("{field}.id"), check_contribution_id(&entry.id))?;
                if !ids.insert(entry.id.as_str()) {
                    return Err(ManifestError::new(
                        format!("{field}.id"),
                        "is used by another entry of the list",
                    ));
                }
                let file = at(
                    &format!("{field}.file"),
                    PackagePath::parse(&entry.file, FileKind::Json),
                )?;
                claim_json(&format!("{field}.file"), &file)?;
                out.push(FileContribution {
                    id: entry.id.clone(),
                    file,
                });
            }
            Ok(out)
        };
        let widgets = file_contributions("widgets", &raw.widgets, MAX_WIDGETS)?;
        let data_sources = file_contributions("data_sources", &raw.data_sources, MAX_DATA_SOURCES)?;
        let themes = file_contributions("themes", &raw.themes, MAX_THEMES)?;

        let mut list_contributions = |list: &str,
                                      raw: &[(&str, &str, &str, bool)],
                                      kind: FileKind,
                                      max: usize|
         -> Result<Vec<ListContribution>, ManifestError> {
            at_most(&format!("contributes.{list}"), raw, max)?;
            let mut ids = HashSet::new();
            let mut out = Vec::new();
            for (i, (id, title, file, enabled)) in raw.iter().enumerate() {
                let field = format!("contributes.{list}[{i}]");
                at(&format!("{field}.id"), check_contribution_id(id))?;
                if !ids.insert(*id) {
                    return Err(ManifestError::new(
                        format!("{field}.id"),
                        "is used by another entry of the list",
                    ));
                }
                at(&format!("{field}.title"), check_plain(title, 1, MAX_TITLE))?;
                let file = at(&format!("{field}.file"), PackagePath::parse(file, kind))?;
                if kind == FileKind::Json {
                    claim_json(&format!("{field}.file"), &file)?;
                } else if out.iter().any(|l: &ListContribution| l.file == file) {
                    return Err(ManifestError::new(
                        format!("{field}.file"),
                        "names a file another entry of the list already names",
                    ));
                }
                out.push(ListContribution {
                    id: id.to_string(),
                    title: title.to_string(),
                    file,
                    enabled: *enabled,
                });
            }
            Ok(out)
        };
        let lists: Vec<_> = raw
            .filter_lists
            .iter()
            .map(|l| (l.id.as_str(), l.title.as_str(), l.file.as_str(), false))
            .collect();
        let filter_lists =
            list_contributions("filter_lists", &lists, FileKind::Txt, MAX_FILTER_LISTS)?;
        let rules: Vec<_> = raw
            .rule_resources
            .iter()
            .map(|r| (r.id.as_str(), r.title.as_str(), r.file.as_str(), r.enabled))
            .collect();
        let rule_resources =
            list_contributions("rule_resources", &rules, FileKind::Json, MAX_RULE_RESOURCES)?;

        let content_scripts = content_scripts(&raw.content_scripts)?;
        let omnibox = match &raw.omnibox {
            Some(omnibox) => {
                let keyword = match &omnibox.keyword {
                    Some(keyword) => {
                        Some(at("contributes.omnibox.keyword", check_keyword(keyword))?)
                    }
                    None => None,
                };
                let prefix = match &omnibox.prefix {
                    Some(prefix) => Some(at("contributes.omnibox.prefix", check_prefix(prefix))?),
                    None => None,
                };
                if keyword.is_none() && prefix.is_none() {
                    return Err(ManifestError::new(
                        "contributes.omnibox",
                        "names neither a keyword nor a prefix",
                    ));
                }
                Some(OmniboxContribution { keyword, prefix })
            }
            None => None,
        };

        at_most("contributes.menus", &raw.menus, MAX_MENUS)?;
        let mut menus = Vec::new();
        let mut entries = HashSet::new();
        for (i, menu) in raw.menus.iter().enumerate() {
            let field = format!("contributes.menus[{i}]");
            let context_known = check_ascii(&menu.context, MAX_CAPABILITY_NAME).is_ok()
                && self.vocabulary.is_menu_context(&menu.context);
            if !context_known {
                return Err(ManifestError::new(
                    format!("{field}.context"),
                    format!(
                        "{} is not a menu context plugins can add to",
                        quote(&menu.context)
                    ),
                ));
            }
            if !command_ids.contains(menu.command.as_str()) {
                return Err(ManifestError::new(
                    format!("{field}.command"),
                    format!(
                        "{} is not one of the plugin's commands",
                        quote(&menu.command)
                    ),
                ));
            }
            if !entries.insert((menu.context.as_str(), menu.command.as_str())) {
                return Err(ManifestError::new(
                    field,
                    "adds the same command to the same context a second time",
                ));
            }
            at(
                &format!("{field}.title"),
                check_plain(&menu.title, 1, MAX_TITLE),
            )?;
            let icon = match &menu.icon {
                Some(icon) => Some(at(
                    &format!("{field}.icon"),
                    PackagePath::parse(icon, FileKind::Png),
                )?),
                None => None,
            };
            at(
                &format!("{field}.when"),
                check_ascii(&menu.when, MAX_PREDICATE),
            )?;
            at(
                &format!("{field}.when"),
                self.vocabulary
                    .check_when(&menu.when)
                    .map_err(|e| escape(&e, 200)),
            )?;
            let mut received = HashSet::new();
            for (j, name) in menu.receives.iter().enumerate() {
                let field = format!("{field}.receives[{j}]");
                if !MENU_FIELDS.contains(&name.as_str()) {
                    return Err(ManifestError::new(
                        field,
                        format!("{} is not a field menu entries can receive", quote(name)),
                    ));
                }
                if !received.insert(name.as_str()) {
                    return Err(ManifestError::new(field, "lists that field a second time"));
                }
            }
            menus.push(MenuContribution {
                context: menu.context.clone(),
                command: menu.command.clone(),
                title: menu.title.clone(),
                icon,
                when: menu.when.clone(),
                receives: menu.receives.clone(),
            });
        }

        at_most("contributes.hotkeys", &raw.hotkeys, MAX_HOTKEYS)?;
        let mut hotkeys = Vec::new();
        let mut bound = HashSet::new();
        let mut chords = HashSet::new();
        for (i, hotkey) in raw.hotkeys.iter().enumerate() {
            let field = format!("contributes.hotkeys[{i}]");
            if !command_ids.contains(hotkey.command.as_str()) {
                return Err(ManifestError::new(
                    format!("{field}.command"),
                    format!(
                        "{} is not one of the plugin's commands",
                        quote(&hotkey.command)
                    ),
                ));
            }
            if !bound.insert(hotkey.command.as_str()) {
                return Err(ManifestError::new(
                    format!("{field}.command"),
                    "already has a suggested hotkey",
                ));
            }
            at(
                &format!("{field}.suggested"),
                check_ascii(&hotkey.suggested, MAX_CHORD),
            )?;
            at(
                &format!("{field}.suggested"),
                self.vocabulary
                    .check_hotkey(&hotkey.suggested)
                    .map_err(|e| escape(&e, 200)),
            )?;
            if !chords.insert(hotkey.suggested.as_str()) {
                return Err(ManifestError::new(
                    format!("{field}.suggested"),
                    "is suggested for another command too",
                ));
            }
            hotkeys.push(HotkeyContribution {
                command: hotkey.command.clone(),
                suggested: hotkey.suggested.clone(),
            });
        }

        let settings = match &raw.settings {
            Some(settings) => {
                let schema = at(
                    "contributes.settings.schema",
                    PackagePath::parse(&settings.schema, FileKind::Json),
                )?;
                claim_json("contributes.settings.schema", &schema)?;
                if settings.version == 0 {
                    return Err(ManifestError::new(
                        "contributes.settings.version",
                        "is 0; schema versions start at 1",
                    ));
                }
                Some(SettingsContribution {
                    schema,
                    version: settings.version,
                })
            }
            None => None,
        };

        Ok(Contributions {
            commands,
            widgets,
            data_sources,
            menus,
            hotkeys,
            settings,
            themes,
            filter_lists,
            rule_resources,
            content_scripts,
            omnibox,
        })
    }

    fn storage(
        &self,
        raw: Option<&raw::Storage>,
        required: &[Capability],
        optional: &[Capability],
        contributes: &Contributions,
    ) -> Result<Storage, ManifestError> {
        let Some(raw) = raw else {
            return Ok(Storage {
                mode: StorageMode::Session,
                quota_mib: DEFAULT_QUOTA_MIB,
            });
        };
        let mode = match raw.mode {
            raw::StorageMode::Session => StorageMode::Session,
            raw::StorageMode::Local => StorageMode::Local,
            raw::StorageMode::Sealed => StorageMode::Sealed,
        };
        if mode == StorageMode::Local {
            let revealing = required.iter().chain(optional).find(|c| match c {
                // Live address-bar input is every search and typed address: refused
                // here whatever the catalog in use says, so tools without the
                // browser's catalog refuse it too.
                Capability::Named(name) => {
                    name == OMNIBOX_SUGGEST || self.vocabulary.reveals_browsing_data(name)
                }
                Capability::Net(_) => false,
            });
            if let Some(capability) = revealing {
                return Err(ManifestError::new(
                    "storage.mode",
                    format!(
                        "is local, which plugins with {capability} cannot use: it gives \
                         browsing data, which is kept only in memory or sealed"
                    ),
                ));
            }
            if contributes.menus.iter().any(|m| !m.receives.is_empty()) {
                return Err(ManifestError::new(
                    "storage.mode",
                    "is local, which plugins with menu entries that receive page data \
                     cannot use",
                ));
            }
        }
        let quota_mib = raw.quota_mib.unwrap_or(DEFAULT_QUOTA_MIB);
        if !QUOTA_MIB.contains(&quota_mib) {
            return Err(ManifestError::new(
                "storage.quota_mib",
                format!("is not {} to {}", QUOTA_MIB.start(), QUOTA_MIB.end()),
            ));
        }
        Ok(Storage { mode, quota_mib })
    }
}

/// The sites of `capability`'s scope (`scopes.<capability>`), which must be there
/// exactly when the capability is `listed`.
fn scope(
    capability: &str,
    raw: Option<&raw::SiteScope>,
    listed: bool,
) -> Result<Option<Sites>, ManifestError> {
    let field = format!("scopes.{capability}");
    match raw {
        Some(_) if !listed => Err(ManifestError::new(
            field,
            format!("is set, but {capability} is not among the capabilities"),
        )),
        Some(scope) => Ok(Some(sites(&format!("{field}.sites"), &scope.sites)?)),
        None if listed => Err(ManifestError::new(
            field,
            format!("is missing: the {capability} capability needs the sites it applies on"),
        )),
        None => Ok(None),
    }
}

/// A site scope: `["*"]` alone, or 1 to [`MAX_SITES`] distinct hosts and `*.` suffixes.
/// The content script entries of `raw`, checked.
/// Checks an address-bar keyword: what the user types before a space, so letters and
/// digits only, with `-` between them (no `.`, `:` or `/`, as for search engine
/// keywords, so that it never shadows a host name, a scheme or a path); capitals and
/// other scripts are refused rather than folded, so that the keyword shown is the one
/// typed.
fn check_prefix(prefix: &str) -> Result<char, String> {
    let mut chars = prefix.chars();
    match (chars.next(), chars.next()) {
        (Some(c), None) if OMNIBOX_PREFIXES.contains(&c) => Ok(c),
        _ => Err(format!(
            "is not one of the characters {}",
            OMNIBOX_PREFIXES
                .iter()
                .map(|c| format!("{c:?}"))
                .collect::<Vec<_>>()
                .join(", ")
        )),
    }
}

fn check_keyword(keyword: &str) -> Result<String, String> {
    if keyword.is_empty() || keyword.len() > MAX_KEYWORD {
        return Err(format!("is not 1 to {MAX_KEYWORD} characters"));
    }
    let bytes = keyword.as_bytes();
    let plain = |b: &u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    if !bytes.iter().all(|b| plain(b) || *b == b'-')
        || !bytes.first().is_some_and(plain)
        || !bytes.last().is_some_and(plain)
    {
        return Err("is not lowercase ASCII letters and digits with - between them".to_string());
    }
    Ok(keyword.to_string())
}

fn content_scripts(raw: &[raw::ContentScript]) -> Result<Vec<ContentScript>, ManifestError> {
    at_most("contributes.content_scripts", raw, MAX_CONTENT_SCRIPTS)?;
    let patterns = |field: &str, raw: &[String]| -> Result<Vec<MatchPattern>, ManifestError> {
        at_most(field, raw, MAX_SITES)?;
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for (i, text) in raw.iter().enumerate() {
            let field = format!("{field}[{i}]");
            let pattern = at(&field, MatchPattern::parse(text))?;
            if !seen.insert(pattern.clone()) {
                return Err(ManifestError::new(
                    field,
                    "lists that pattern a second time",
                ));
            }
            out.push(pattern);
        }
        Ok(out)
    };
    let files = |field: &str, raw: &[String], kind: FileKind| {
        at_most(field, raw, MAX_CONTENT_FILES)?;
        let mut out: Vec<PackagePath> = Vec::new();
        for (i, file) in raw.iter().enumerate() {
            let field = format!("{field}[{i}]");
            let path = at(&field, PackagePath::parse(file, kind))?;
            if out.contains(&path) {
                return Err(ManifestError::new(field, "names that file a second time"));
            }
            out.push(path);
        }
        Ok::<_, ManifestError>(out)
    };
    let mut out = Vec::new();
    for (i, entry) in raw.iter().enumerate() {
        let field = format!("contributes.content_scripts[{i}]");
        let matches = patterns(&format!("{field}.matches"), &entry.matches)?;
        if matches.is_empty() {
            return Err(ManifestError::new(
                format!("{field}.matches"),
                "is empty: name the pages it applies to",
            ));
        }
        let exclude_matches =
            patterns(&format!("{field}.exclude_matches"), &entry.exclude_matches)?;
        let css = files(&format!("{field}.css"), &entry.css, FileKind::Css)?;
        let js = files(&format!("{field}.js"), &entry.js, FileKind::Js)?;
        if css.is_empty() && js.is_empty() {
            return Err(ManifestError::new(field, "has neither css nor js"));
        }
        let run_at = match entry.run_at.as_deref() {
            None | Some("document_idle") => RunAt::DocumentIdle,
            Some("document_start") => RunAt::DocumentStart,
            Some("document_end") => RunAt::DocumentEnd,
            Some(other) => {
                return Err(ManifestError::new(
                    format!("{field}.run_at"),
                    format!(
                        "is {}: document_start, document_end or document_idle",
                        quote(other)
                    ),
                ));
            }
        };
        let world = match entry.world.as_deref() {
            None | Some("ISOLATED") => World::Isolated,
            Some("MAIN") => World::Main,
            Some(other) => {
                return Err(ManifestError::new(
                    format!("{field}.world"),
                    format!("is {}: ISOLATED or MAIN", quote(other)),
                ));
            }
        };
        if js.is_empty() && (entry.run_at.is_some() || entry.world.is_some()) {
            return Err(ManifestError::new(
                field,
                "sets run_at or world without js: style sheets are added as the document starts",
            ));
        }
        out.push(ContentScript {
            matches,
            exclude_matches,
            css,
            js,
            run_at,
            world,
            all_frames: entry.all_frames,
        });
    }
    Ok(out)
}

fn sites(field: &str, raw: &[String]) -> Result<Sites, ManifestError> {
    if raw.is_empty() {
        return Err(ManifestError::new(field, "is empty"));
    }
    at_most(field, raw, MAX_SITES)?;
    if raw.iter().any(|s| s == "*") {
        if raw.len() != 1 {
            return Err(ManifestError::new(
                field,
                "lists \"*\" (all sites) together with other sites",
            ));
        }
        return Ok(Sites::All);
    }
    let mut seen = HashSet::new();
    let mut sites = Vec::new();
    for (i, site) in raw.iter().enumerate() {
        let field = format!("{field}[{i}]");
        let parsed = match site.strip_prefix("*.") {
            Some(host) => Site::Under(host.to_string()),
            None => Site::Host(site.clone()),
        };
        let (Site::Host(host) | Site::Under(host)) = &parsed;
        at(&field, check_host(host))?;
        if !seen.insert(parsed.clone()) {
            return Err(ManifestError::new(field, "lists that site a second time"));
        }
        sites.push(parsed);
    }
    Ok(Sites::Listed(sites))
}

#[cfg(test)]
mod tests;
