<p align="center">
  <img src="assets/app-icon/hicolor/256x256/apps/ai.storyteller.pdfcraft.png" width="128" height="128" alt="PDF Master icon">
</p>

<h1 align="center">PDF Master</h1>

<p align="center">
  <b>A fast, native PDF reader and editor built in Rust, with secure Supabase Access Key activation.</b><br>
  Read, organize, combine, split, edit, annotate, sign, and protect PDFs on macOS, Windows, and Linux.
</p>

<p align="center">
  <img alt="Written in Rust" src="https://img.shields.io/badge/written%20in-Rust-8a011e?style=flat-square">
  <img alt="License: MIT OR Apache-2.0" src="https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-b70228?style=flat-square">
  <img alt="Platform: macOS Apple Silicon" src="https://img.shields.io/badge/macOS-Apple%20Silicon-b70228?style=flat-square">
</p>

---

## Features

- **Viewing & Navigation:** Single-page, continuous, and two-page layouts; smooth zoom; bookmarks, thumbnails, layers, attachments, and full-text search.
- **Organize & Combine:** Reorder, rotate, extract, insert, delete, split, and combine multiple PDFs or images.
- **Edit & Annotate:** Edit text and images, add comments, highlights, stamps, headers/footers, watermarks, redaction, and OCR.
- **Forms & Signing:** Fill & Sign, prepare interactive forms, digital signatures, and PDF password protection.
- **Export & Optimize:** Convert PDFs to images/Word/RTF/text, reduce file size, and run preflight/accessibility checks.
- **Supabase Access Key Activation:**
  - Single-device (`1 key = 1 device`) key verification via a Supabase Edge Function.
  - Plain-text keys are never stored in PostgreSQL (only SHA-256 hashes with strict RLS).
  - Successful activations are remembered securely in the macOS Keychain (HMAC-SHA256 signed & device-bound).
  - Full admin CLI in [`supabase/admin/manage_keys.py`](supabase/admin/manage_keys.py) to create, list, inspect, activate, deactivate, and revoke keys.

---

## Building on macOS (Apple Silicon)

```bash
CARGO_INCREMENTAL=0 cargo build -p pdfcraft
```

To assemble `PDF Master.app`:
```bash
APP="target/PDF Master.app"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp target/debug/pdfcraft "$APP/Contents/MacOS/PDF Master"
chmod +x "$APP/Contents/MacOS/PDF Master"
sed -e 's/@VERSION@/0.23.1/g' -e 's/@SHORT_VERSION@/0.23.1/g' -e 's/@BUILD_SHA@/local/g' packaging/macos/Info.plist.in > "$APP/Contents/Info.plist"
cp packaging/macos/Credits.rtf "$APP/Contents/Resources/Credits.rtf"
[ -f assets/app-icon/PdfCraft.icns ] && cp assets/app-icon/PdfCraft.icns "$APP/Contents/Resources/PdfCraft.icns"
codesign --force --sign - --timestamp=none "$APP"
open "$APP"
```

---

## Supabase Access Key Backend

See [`supabase/README.md`](supabase/README.md) for full setup and admin instructions:
- Database schema & RLS: [`supabase/migrations/001_access_keys.sql`](supabase/migrations/001_access_keys.sql)
- Verification Edge Function: [`supabase/functions/verify-access-key/index.ts`](supabase/functions/verify-access-key/index.ts)
- Admin CLI: [`supabase/admin/manage_keys.py`](supabase/admin/manage_keys.py)

---

## Attribution & Licenses

PDF Master is based on the open-source PdfCraft project (dual-licensed under **MIT OR Apache-2.0**).

- Full MIT license: [`LICENSE-MIT`](LICENSE-MIT)
- Full Apache-2.0 license: [`LICENSE-APACHE`](LICENSE-APACHE)
- Third-party notices and asset attributions: [`NOTICE`](NOTICE) and [`ATTRIBUTION.md`](ATTRIBUTION.md)

Inside the desktop application, all required license notices are also available under **Help → Attribution & Licenses…**.
