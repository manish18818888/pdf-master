//! Help ▸ Attribution & Licenses: preserves all required MIT, Apache-2.0 and third-party
//! license notices without displaying unnecessary upstream branding.

use crate::PdfCraftApp;

const LICENSE_MIT: &str = include_str!("../../../../LICENSE-MIT");
const LICENSE_APACHE: &str = include_str!("../../../../LICENSE-APACHE");
const NOTICE_TEXT: &str = include_str!("../../../../NOTICE");

impl PdfCraftApp {
    /// Opens the Attribution & Licenses dialog (`help.attribution`).
    pub(crate) fn open_attribution(&mut self) {
        self.attribution_open = true;
    }

    /// Shows the Attribution & Licenses dialog when open.
    pub(crate) fn show_attribution(&mut self, ui: &mut egui::Ui) {
        if !self.attribution_open {
            return;
        }
        let mut open = self.attribution_open;
        let ctx = ui.ctx();
        if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
            open = false;
        }
        egui::Window::new(tl!("Attribution & Licenses"))
            .open(&mut open)
            .collapsible(false)
            .resizable(true)
            .default_size([620.0, 500.0])
            .min_size([400.0, 320.0])
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.heading("PDF Master — Attribution & Licenses");
                ui.add_space(4.0);
                ui.label("PDF Master is built on the open-source PdfCraft project (dual-licensed under MIT OR Apache-2.0) and third-party open-source components.");
                ui.add_space(8.0);
                ui.separator();
                egui::ScrollArea::vertical().auto_shrink([false, false]).max_height(ui.available_height() - 40.0).show(ui, |ui| {
                    ui.add_space(6.0);
                    ui.strong("MIT License");
                    ui.add_space(4.0);
                    ui.add(egui::Label::new(egui::RichText::new(LICENSE_MIT).monospace().small()).wrap());

                    ui.add_space(12.0);
                    ui.separator();
                    ui.add_space(6.0);
                    ui.strong("Third-Party Notices & Attributions (NOTICE)");
                    ui.add_space(4.0);
                    ui.add(egui::Label::new(egui::RichText::new(NOTICE_TEXT).monospace().small()).wrap());

                    ui.add_space(12.0);
                    ui.separator();
                    ui.add_space(6.0);
                    egui::CollapsingHeader::new("Apache License, Version 2.0 (full text)").default_open(false).show(ui, |ui| {
                        ui.add(egui::Label::new(egui::RichText::new(LICENSE_APACHE).monospace().small()).wrap());
                    });
                    ui.add_space(8.0);
                });
                ui.separator();
                ui.add_space(6.0);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button(tl!("Close")).clicked() {
                        self.attribution_open = false;
                    }
                });
            });
        if !open {
            self.attribution_open = false;
        }
    }
}
