# Third-party notices

ShieldClean bundles two separate, unmodified third-party programs in
`tools\`. They run as subprocesses and are never linked into ShieldClean.

## ClamAV 1.5.5 — GPL-2.0

- Copyright Cisco Systems, Inc. and ClamAV contributors.
- Licence: GNU General Public License v2.0. The full licence text ships
  inside `tools\clamav\` (COPYING) in the installer.
- Source code: https://github.com/Cisco-Talos/clamav (tag `clamav-1.5.5`)
  and https://www.clamav.net/downloads
- **GPL obligations, plainly:** ClamAV is free software under the GPL.
  Anyone who receives the ShieldClean installer may copy, modify and
  redistribute ClamAV under the GPL, and is entitled to its complete
  corresponding source code from the links above. ShieldClean does not
  modify ClamAV and does not link against it; it only starts
  `clamscan.exe` / `freshclam.exe` as separate programs. If you
  redistribute ShieldClean with ClamAV bundled, keep this notice and the
  ClamAV licence files, and do not impose restrictions on ClamAV itself.
  ClamAV signature databases downloaded by freshclam are subject to
  Cisco Talos' database terms.

## YARA 4.6.0 — BSD-3-Clause

- Copyright VirusTotal / YARA contributors.
- Licence: BSD 3-Clause. The full licence text ships inside
  `tools\yara\` in the installer.
- Source code: https://github.com/VirusTotal/yara (tag `v4.6.0`)
- Redistribution must retain the copyright notice, licence conditions
  and disclaimer, and must not use the YARA/VirusTotal names to endorse
  ShieldClean.

## Hash feeds (not bundled)

MalwareBazaar / URLhaus data is downloaded at runtime from abuse.ch
using your own free Auth-Key (env `ABUSECH_AUTH_KEY`, never stored).
Check abuse.ch terms for your use (personal vs commercial).
