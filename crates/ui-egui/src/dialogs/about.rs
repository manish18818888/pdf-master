//! Help ▸ About: the framework's hosted About dialog over PDF Master's info and attribution.

use craft::ui::patterns::form_dialogs::{AboutInfo, AboutTab, HostedAbout};

use crate::PdfCraftApp;

/// What the About tab shows: PDF Master's name, summary, version and open-source attribution.
fn info() -> AboutInfo {
    AboutInfo::new(
        "PDF Master",
        tl!("A local PDF viewer and editor written in Rust. Based on PdfCraft (MIT OR Apache-2.0). See Help ▸ Attribution & Licenses for full third-party notices."),
        pdfcraft_engine::build_info::version(),
    )
    .built_with("Based on PdfCraft (MIT OR Apache-2.0) · Rendering: hayro · UI: egui · Icons: Lucide (ISC) · Fonts: Inter, JetBrains Mono, Dancing Script (OFL)")
}

impl PdfCraftApp {
    /// Opens the About window on `tab` (Help ▸ About, `help.about`).
    pub(crate) fn open_about(&mut self, tab: AboutTab) {
        crate::dialogs::host::open(self, HostedAbout::new(info(), crate::credits_data::credits()).tab(tab));
    }

    /// Opens the link the user activated in the About window, the way the `help.*` link commands do.
    pub(crate) fn about_pass(&mut self, _ctx: &egui::Context) {
        let Some(url) = self.dialogs.get_mut::<HostedAbout>().and_then(HostedAbout::take_link) else {
            return;
        };
        self.open_url(&url);
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn about_info_uses_pdf_master_name_and_preserves_attribution() {
        let info = super::info();
        assert_eq!(info.app_name, craft::ui::runtime::env::Label::Static("PDF Master"));
        assert!(info.links.is_empty(), "About dialog should not display unnecessary upstream branding links");
    }
}
