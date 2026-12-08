# Changelog

The formats and types of `package`, `ipc` and `theme`, by tag. A change here changes
what the browser accepts, so its consumers move to a new tag together.

## [Unreleased]

### Added

- `package`: marketplace media (`media`): `media.json` beside a marketplace's index,
  signed by the marketplace's key under its own domain, with each listed package's
  cover image and up to six captioned screenshots. Each entry names the package's id,
  version and SHA-256; images are files beside the package (in the tree, or assets of
  the same GitHub release) at derived addresses, pinned by type, dimensions, size and
  SHA-256. Only PNG, JPEG and WebP are accepted, read from their own headers, without
  animation; a cover is exactly 16:9, 960 to 3840 pixels wide, at most 1 MiB; a
  screenshot is landscape up to 21:9, at most 2 MiB. The index format does not change,
  so readers of index formats 1 and 2 are unaffected.

## [0.3.0] - 2026-12-08

### Added

- `package::media`: a marketplace's covers and screenshots, in `media.json` beside the
  index and signed with the marketplace's key under their own domain
  (`plugin marketplace media v1\0`). Each entry names a package by id, version and
  SHA-256, and pins every image by type, width, height, size and SHA-256. Images are
  PNG, JPEG or WebP, checked from their bytes (no SVG, no animation); a cover is 16:9,
  960 to 3840 pixels wide and at most 1 MiB, and up to six screenshots of at most
  2 MiB each carry a plain-text caption. The index formats are unchanged: a reader that
  does not know `media.json` never fetches it.

## [0.2.0] - 2026-12-07

### Added

- `ipc`: `omnibox_input` deliveries name how the input reached the plugin (`mode`:
  `keyword`, `prefix` or `live`); a delivery without it decodes as `keyword`
  (ADR 0075).
- `ipc`: suggestion rows take a `score` from 0 to 100 (50 when absent), and an `icon`
  that is either a name from the browser's icon set or the path of a PNG in the
  plugin's package (`RowIcon`) (ADR 0075).
- `package`: a manifest's `contributes.omnibox` may name a `prefix`, one of
  `! = > # ; ~`, instead of or next to its keyword; the capability `omnibox.suggest`
  needs a keyword or prefix as well and is refused with the `local` store (ADR 0075).
- `package`: marketplace index format 2, whose `packages` says whether the packages are
  in the tree or attached to GitHub releases of the marketplace's repository;
  `package_url` derives a package's address for either, and `redirect_target` checks a
  redirect of a package download (ADR 0076). Format 1 is still read, as packages in the
  tree, and an index with its packages in the tree is still written in it.
- `package`: release manifests for the `beta` and `nightly` channels.

### Changed

- `package`: `OmniboxContribution::keyword` is optional, since a contribution may name
  only a prefix.
- `package`: `releases::check_fresh` takes the channel the copy follows and refuses a
  manifest of another channel, as it refuses one of another architecture.

## [0.1.0] - 2026-12-07

The formats of uqlock/browser at the time the shared crates moved to a repository of
their own.
