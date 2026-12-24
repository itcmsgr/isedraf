<!--
SPDX-License-Identifier: MPL-2.0
SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS
-->
# The ISEDRAF logo

Status: IMPLEMENTED

Implements: D-88

`docs/assets/isedraf.png` (1920 x 819, PNG; sha256 `6f30b688be30015548c68565fc0ac110c30cb6946239e06859d68b6effc4f104`).

## What it says

The two lines under the name spell out the acronym: **Integrity · State · Evidence · Delta** /
**Reporting · Analysis · Facts**. The product's description stays "Linux Host Assurance, State
Delta & Evidence Engine"; the README shows both, each in its own role.

## Provenance

- **Responsible for the asset:** Antonios Voulvoulis / ITCMS.GR. Naming who is responsible for the
  asset does not by itself establish full copyright ownership of it.
- **How it was made:** generated with AI (ChatGPT), using the penguin of the NFTBan project as a
  visual reference.
- **Relation to Tux:** the penguin follows the style of Tux, the Linux mascot. Whether the NFTBan
  reference, and so this image, derives from Tux has **not been legally assessed**. Until it is, the
  acknowledgement Tux's author asks for is given below, conservatively.

## Report renditions

`lib/isedraf/report/assets/` holds the renditions for the HTML report (RUX-11), made from
`docs/assets/isedraf.png` by `scripts/assets/logo_renditions.py` (Python standard library only,
run on the lab build host): area averaging with premultiplied alpha, transparent background kept,
8-bit RGBA, each under 64 KiB. Heights keep the 1920:819 aspect by rounding, never by stretching
or cropping. Checksums are in `lib/isedraf/report/assets/SHA256SUMS`; `--check` rebuilds and compares.

| File | Size (px) | Bytes | Aspect error |
| --- | --- | --- | --- |
| `isedraf-header-1x.png` | 192 x 82 | 14987 | +0.122% |
| `isedraf-header-2x.png` | 384 x 164 | 57901 | +0.122% |
| `isedraf-sidebar-1x.png` | 160 x 68 | 10894 | -0.366% |
| `isedraf-sidebar-2x.png` | 320 x 136 | 39845 | -0.366% |

The HTML report embeds the two 2x files (owner decision 2026-12-22): the sidebar one in the menu, the
header one on the printed cover. `lib/isedraf/report/logo.py` checks each image before it is embedded.

## The README banner and the report pictures

`docs/assets/isedraf-banner.svg` is the banner of the README: drawn for ISEDRAF in the colours of the
HTML report, with the 2x header rendition of the logo inside it on a white card, so that the dark
letters stay readable in dark mode. It loads no font and no other file, and holds no script.

`docs/assets/gallery/` holds screens of HTML reports that ISEDRAF rendered for a synthetic demonstration
host. The host, its accounts and its addresses are invented. `gallery.json` beside them records the
version, the report and the hash of each picture. `scripts/docs/report_gallery.py` takes them and checks them.

## Licence

Offered under the Mozilla Public License 2.0, for the rights that can be licensed (owner decision
2026-11-20); see `REUSE.toml` and `LICENSE`.

## Acknowledgement: Tux

Tux was created by Larry Ewing (lewing@isc.tamu.edu) with The GIMP. His stated terms: "Permission to
use and/or modify this image is granted provided you acknowledge me lewing@isc.tamu.edu and The GIMP
if someone asks." Source: Larry Ewing, "Linux 2.0 Penguins", isc.tamu.edu/~lewing/linux/, as quoted
by the Wikipedia article "Tux (mascot)" (checked 2026-11-20; the original page no longer answers).
