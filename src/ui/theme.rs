use crate::reports;
use eframe::egui::{
    self, Align2, Button, Color32 as C, CornerRadius, FontFamily, FontId, Frame, Margin, Response,
    RichText, Sense, Stroke, TextStyle, Ui, pos2, vec2,
};
use std::sync::Arc;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Mode {
    #[default]
    Dark,
    Light,
    Contrast,
}

#[derive(Clone, Copy)]
pub struct Palette {
    pub bg: C,
    pub rail: C,
    pub surface: C,
    pub card: C,
    pub raised: C,
    pub border: C,
    pub text: C,
    pub muted: C,
    pub accent: C,
    pub accent_text: C,
    pub accent2: C,
    pub term: C,
    pub good: C,
    pub warn: C,
    pub bad: C,
    pub dark: bool,
}

pub const DARK: Palette = Palette {
    bg: C::from_rgb(17, 17, 19),
    rail: C::from_rgb(12, 12, 14),
    surface: C::from_rgb(21, 21, 24),
    card: C::from_rgb(27, 27, 31),
    raised: C::from_rgb(38, 38, 44),
    border: C::from_rgb(50, 50, 58),
    text: C::from_rgb(244, 244, 246),
    muted: C::from_rgb(152, 152, 164),
    accent: C::from_rgb(255, 64, 64),
    accent_text: C::WHITE,
    accent2: C::from_rgb(94, 205, 214),
    term: C::from_rgb(10, 10, 12),
    good: C::from_rgb(72, 214, 140),
    warn: C::from_rgb(255, 186, 76),
    bad: C::from_rgb(255, 112, 132),
    dark: true,
};

pub const LIGHT: Palette = Palette {
    bg: C::from_rgb(244, 244, 246),
    rail: C::from_rgb(250, 250, 251),
    surface: C::WHITE,
    card: C::WHITE,
    raised: C::from_rgb(236, 236, 240),
    border: C::from_rgb(214, 214, 222),
    text: C::from_rgb(22, 22, 28),
    muted: C::from_rgb(98, 98, 112),
    accent: C::from_rgb(214, 36, 42),
    accent_text: C::WHITE,
    accent2: C::from_rgb(0, 130, 140),
    term: C::from_rgb(20, 20, 23),
    good: C::from_rgb(11, 132, 78),
    warn: C::from_rgb(170, 92, 0),
    bad: C::from_rgb(190, 30, 70),
    dark: false,
};

pub const CONTRAST: Palette = Palette {
    bg: C::BLACK,
    rail: C::BLACK,
    surface: C::BLACK,
    card: C::from_gray(12),
    raised: C::from_gray(36),
    border: C::WHITE,
    text: C::WHITE,
    muted: C::from_gray(210),
    accent: C::from_rgb(255, 221, 0),
    accent_text: C::BLACK,
    accent2: C::from_rgb(0, 230, 255),
    term: C::BLACK,
    good: C::from_rgb(0, 255, 140),
    warn: C::from_rgb(255, 200, 0),
    bad: C::from_rgb(255, 110, 110),
    dark: true,
};

impl Mode {
    pub fn palette(self) -> Palette {
        match self {
            Self::Dark => DARK,
            Self::Light => LIGHT,
            Self::Contrast => CONTRAST,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Self::Dark => "Ciemny",
            Self::Light => "Jasny",
            Self::Contrast => "Wysoki kontrast",
        }
    }
}

impl Palette {}

pub fn bold(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name("Bold".into()))
}

pub fn configure(ctx: &egui::Context, mode: Mode) {
    let mut defs = egui::FontDefinitions::empty();
    for (name, data) in [
        ("Lato", reports::REGULAR),
        ("Bold", reports::BOLD),
        (
            "Mono",
            include_bytes!("../../assets/jetbrainsmono-regular.ttf").as_slice(),
        ),
        ("Unicode", reports::fallback_ttf()),
    ] {
        defs.font_data
            .insert(name.into(), Arc::new(egui::FontData::from_static(data)));
    }
    for (family, name) in [
        (FontFamily::Proportional, "Lato"),
        (FontFamily::Monospace, "Mono"),
        (FontFamily::Name("Bold".into()), "Bold"),
    ] {
        defs.families
            .insert(family, vec![name.into(), "Unicode".into()]);
    }
    ctx.set_fonts(defs);
    let p = mode.palette();
    ctx.set_theme(if p.dark {
        egui::ThemePreference::Dark
    } else {
        egui::ThemePreference::Light
    });
    for side in [egui::Theme::Light, egui::Theme::Dark] {
        ctx.style_mut_of(side, |s| {
            s.text_styles = [
                (TextStyle::Small, FontId::proportional(12.)),
                (TextStyle::Body, FontId::proportional(14.)),
                (TextStyle::Monospace, FontId::monospace(13.)),
                (TextStyle::Button, bold(14.)),
                (TextStyle::Heading, bold(24.)),
            ]
            .into();
            s.spacing.item_spacing = vec2(10., 8.);
            s.spacing.button_padding = vec2(14., 7.);
            s.spacing.interact_size = vec2(34., 32.);
            s.spacing.combo_width = 260.;
            let mut v = if p.dark {
                egui::Visuals::dark()
            } else {
                egui::Visuals::light()
            };
            v.panel_fill = p.bg;
            v.window_fill = p.surface;
            v.window_stroke = Stroke::new(1., p.border);
            v.window_corner_radius = CornerRadius::same(14);
            v.menu_corner_radius = CornerRadius::same(10);
            v.extreme_bg_color = p.raised;
            v.faint_bg_color = p.card;
            v.override_text_color = Some(p.text);
            v.hyperlink_color = p.accent;
            v.selection.bg_fill = p.accent.gamma_multiply(if p.dark { 0.45 } else { 0.25 });
            v.selection.stroke = Stroke::new(1., p.accent);
            for (w, fill, stroke) in [
                (&mut v.widgets.noninteractive, p.card, p.border),
                (&mut v.widgets.inactive, p.raised, p.border),
                (&mut v.widgets.hovered, p.raised, p.accent),
                (&mut v.widgets.active, p.raised, p.accent),
                (&mut v.widgets.open, p.raised, p.accent),
            ] {
                w.bg_fill = fill;
                w.weak_bg_fill = fill;
                w.bg_stroke = Stroke::new(1., stroke);
                w.corner_radius = CornerRadius::same(9);
                w.fg_stroke = Stroke::new(1.2, p.text);
            }
            v.widgets.noninteractive.bg_stroke = Stroke::new(1., p.border);
            v.widgets.noninteractive.fg_stroke = Stroke::new(1., p.muted);
            s.visuals = v;
        });
    }
}

pub const BUTTON_H: f32 = 34.;

/// Wysokość jednowierszowego pola tekstowego. egui 0.38 wyrównuje podpowiedź (hint)
/// do środka tylko wtedy, gdy pole ma jawny `min_size`; bez niego podpowiedź
/// przykleja się do górnej krawędzi pola o wysokości `interact_size`.
pub const FIELD_H: f32 = 32.;

pub fn card(p: &Palette) -> Frame {
    Frame::new()
        .fill(p.card)
        .stroke(Stroke::new(1., p.border))
        .corner_radius(14)
        .inner_margin(Margin::same(18))
}

pub fn heading(p: &Palette, ui: &mut Ui, text: &str) -> Response {
    ui.add(egui::Label::new(RichText::new(text).font(bold(16.)).color(p.text)).truncate())
}

pub fn primary<'a>(p: &Palette, label: &'a str) -> Button<'a> {
    Button::new(RichText::new(label).color(p.accent_text).font(bold(14.)))
        .fill(p.accent)
        .stroke(Stroke::NONE)
        .corner_radius(BUTTON_H / 2.)
        .min_size(vec2(96., BUTTON_H))
}

pub fn ghost<'a>(p: &Palette, label: &'a str) -> Button<'a> {
    Button::new(RichText::new(label).color(p.text).size(14.))
        .fill(C::TRANSPARENT)
        .stroke(Stroke::new(1.2, p.border))
        .corner_radius(BUTTON_H / 2.)
        .min_size(vec2(0., BUTTON_H))
}

pub fn caption(p: &Palette, ui: &mut Ui, text: &str) {
    ui.label(
        RichText::new(text.to_uppercase())
            .font(bold(11.5))
            .color(p.muted),
    );
}

pub fn pill(ui: &mut Ui, text: &str, fg: C, bg: C) -> Response {
    let font = bold(12.);
    let galley = ui.painter().layout_no_wrap(text.into(), font, fg);
    let size = vec2(galley.size().x + 20., 24.);
    let (rect, response) = ui.allocate_exact_size(size, Sense::hover());
    ui.painter().rect_filled(rect, size.y / 2., bg);
    ui.painter()
        .galley(rect.center() - galley.size() / 2., galley, fg);
    response
}

pub fn toggle(p: &Palette, ui: &mut Ui, on: &mut bool) -> Response {
    let size = vec2(38., 22.);
    let (rect, mut response) = ui.allocate_exact_size(size, Sense::click());
    let enabled = ui.is_enabled();
    if response.clicked() && enabled {
        *on = !*on;
        response.mark_changed();
    }
    let t = ui.ctx().animate_bool_responsive(response.id, *on);
    let track = if *on { p.accent } else { p.raised };
    let track = if enabled {
        track
    } else {
        track.gamma_multiply(0.5)
    };
    ui.painter().rect(
        rect,
        11.,
        track,
        Stroke::new(1., if *on { p.accent } else { p.border }),
        egui::StrokeKind::Inside,
    );
    let x = egui::lerp(rect.left() + 11.0..=rect.right() - 11., t);
    ui.painter().circle_filled(
        pos2(x, rect.center().y),
        8.,
        if enabled { C::WHITE } else { p.muted },
    );
    if enabled {
        response.on_hover_cursor(egui::CursorIcon::PointingHand)
    } else {
        response
    }
}

pub fn switch_row(p: &Palette, ui: &mut Ui, on: &mut bool, label: &str) -> Response {
    ui.horizontal(|ui| {
        let r = toggle(p, ui, on);
        let text =
            ui.add(egui::Label::new(RichText::new(label).color(p.text)).sense(Sense::click()));
        if text.clicked() && ui.is_enabled() {
            *on = !*on;
        }
        r | text
    })
    .inner
}

pub fn segmented<T: PartialEq + Copy>(
    p: &Palette,
    ui: &mut Ui,
    value: &mut T,
    options: &[(T, &str)],
    width: f32,
) -> bool {
    let h = 34.;
    let (rect, base) = ui.allocate_exact_size(vec2(width, h), Sense::hover());
    ui.painter().rect(
        rect,
        h / 2.,
        p.raised,
        Stroke::new(1., p.border),
        egui::StrokeKind::Inside,
    );
    let w = (width - 6.) / options.len() as f32;
    let mut changed = false;
    for (i, (v, label)) in options.iter().enumerate() {
        let cell = egui::Rect::from_min_size(
            pos2(rect.left() + 3. + w * i as f32, rect.top() + 3.),
            vec2(w, h - 6.),
        );
        let response = ui
            .interact(cell, base.id.with(("seg", i)), Sense::click())
            .on_hover_cursor(egui::CursorIcon::PointingHand);
        let on = *value == *v;
        if on {
            ui.painter().rect_filled(cell, (h - 6.) / 2., p.accent);
        } else if response.hovered() {
            ui.painter().rect_filled(cell, (h - 6.) / 2., p.card);
        }
        let font = if on {
            bold(13.)
        } else {
            FontId::proportional(13.)
        };
        let color = if on { p.accent_text } else { p.text };
        let galley = ui
            .painter()
            .layout_no_wrap((*label).to_owned(), font, color);
        let clip = ui.painter().with_clip_rect(cell.shrink(2.));
        clip.galley(cell.center() - galley.size() / 2., galley, color);
        if response.clicked() && !on && ui.is_enabled() {
            *value = *v;
            changed = true;
        }
    }
    changed
}

pub fn stat(p: &Palette, ui: &mut Ui, value: &str, label: &str, color: C, width: f32) {
    Frame::new()
        .fill(p.raised)
        .corner_radius(12)
        .inner_margin(Margin::symmetric(14, 10))
        .show(ui, |ui| {
            ui.set_width(width - 28.);
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 2.;
                ui.label(RichText::new(value).font(bold(22.)).color(color));
                ui.add(egui::Label::new(RichText::new(label).size(12.).color(p.muted)).truncate());
            });
        });
}

/// Tło z delikatną siatką kropek, rysowane jedną teksturą powtarzaną po całym obszarze.
pub fn backdrop(ui: &Ui, rect: egui::Rect, p: &Palette) {
    if !p.dark || p.bg == C::BLACK {
        return;
    }
    const CELL: usize = 28;
    let id = egui::Id::unique("nexora-dots");
    let texture: Option<egui::TextureHandle> = ui.ctx().data(|d| d.get_temp(id));
    let texture = texture.unwrap_or_else(|| {
        let mut img = egui::ColorImage::filled([CELL, CELL], C::TRANSPARENT);
        let c = CELL as f32 / 2.;
        for y in 0..CELL {
            for x in 0..CELL {
                let d = ((x as f32 + 0.5 - c).powi(2) + (y as f32 + 0.5 - c).powi(2)).sqrt();
                let a = (1.6 - d).clamp(0., 1.);
                if a > 0. {
                    img[(x, y)] = C::from_white_alpha((a * 255.) as u8);
                }
            }
        }
        let options = egui::TextureOptions {
            wrap_mode: egui::TextureWrapMode::Repeat,
            ..egui::TextureOptions::NEAREST
        };
        let handle = ui.ctx().load_texture("nexora-dots", img, options);
        ui.ctx().data_mut(|d| d.insert_temp(id, handle.clone()));
        handle
    });
    let uv = egui::Rect::from_min_max(
        pos2(0., 0.),
        pos2(rect.width() / CELL as f32, rect.height() / CELL as f32),
    );
    ui.painter()
        .image(texture.id(), rect, uv, C::from_white_alpha(22));
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Icon {
    Scan,
    Map,
    Reviews,
    Settings,
    Help,
    Search,
}

pub fn paint_icon(painter: &egui::Painter, icon: Icon, c: egui::Pos2, size: f32, color: C) {
    let r = size / 2.;
    let line = Stroke::new(1.8, color);
    match icon {
        Icon::Scan => {
            painter.circle_stroke(c, r, line);
            painter.circle_stroke(c, r * 0.55, line);
            painter.circle_filled(c, r * 0.18, color);
            painter.line_segment([c, c + vec2(r * 0.72, -r * 0.72)], line);
        }
        Icon::Map => {
            let a = c + vec2(0., -r * 0.7);
            let b = c + vec2(-r * 0.75, r * 0.6);
            let d = c + vec2(r * 0.75, r * 0.6);
            painter.line_segment([a, b], line);
            painter.line_segment([a, d], line);
            painter.line_segment([b, d], line);
            for q in [a, b, d] {
                painter.circle_filled(q, r * 0.27, color);
            }
        }
        Icon::Reviews => {
            painter.circle_stroke(c, r * 0.92, line);
            painter.line_segment([c, c + vec2(0., -r * 0.55)], line);
            painter.line_segment([c, c + vec2(r * 0.42, r * 0.2)], line);
        }
        Icon::Settings => {
            for k in 0..8 {
                let a = k as f32 * std::f32::consts::TAU / 8.;
                let v = vec2(a.cos(), a.sin());
                painter.line_segment([c + v * r * 0.6, c + v * r], Stroke::new(3., color));
            }
            painter.circle_stroke(c, r * 0.62, line);
            painter.circle_stroke(c, r * 0.25, line);
        }
        Icon::Help => {
            painter.circle_stroke(c, r * 0.92, line);
            painter.text(c, Align2::CENTER_CENTER, "?", bold(size * 0.62), color);
        }
        Icon::Search => {
            let o = c + vec2(-r * 0.15, -r * 0.15);
            painter.circle_stroke(o, r * 0.58, line);
            painter.line_segment(
                [o + vec2(r * 0.42, r * 0.42), c + vec2(r * 0.85, r * 0.85)],
                line,
            );
        }
    }
}

pub fn icon_button(
    p: &Palette,
    ui: &mut Ui,
    icon: Icon,
    label: &str,
    on: bool,
    wide: bool,
) -> Response {
    let size = if wide {
        vec2(188., 44.)
    } else {
        vec2(48., 44.)
    };
    let (rect, response) = ui.allocate_exact_size(size, Sense::click());
    let hovered = response.hovered();
    if on {
        ui.painter()
            .rect_filled(rect, 11., p.accent.gamma_multiply(0.22));
        ui.painter().rect_filled(
            egui::Rect::from_min_size(rect.left_top() + vec2(0., 10.), vec2(3., 24.)),
            2.,
            p.accent,
        );
    } else if hovered {
        ui.painter()
            .rect_filled(rect, 11., p.muted.gamma_multiply(0.12));
    }
    let fg = if on || hovered { p.text } else { p.muted };
    let x = if wide {
        rect.left() + 24.
    } else {
        rect.center().x
    };
    paint_icon(
        ui.painter(),
        icon,
        pos2(x, rect.center().y),
        18.,
        if on { p.accent } else { fg },
    );
    if wide {
        ui.painter().text(
            pos2(rect.left() + 48., rect.center().y),
            Align2::LEFT_CENTER,
            label,
            if on {
                bold(14.5)
            } else {
                FontId::proportional(14.5)
            },
            fg,
        );
    }
    let response = response.on_hover_cursor(egui::CursorIcon::PointingHand);
    if wide {
        response
    } else {
        response.on_hover_text(label)
    }
}

/// Znak Nexora Scan (jak ikona .exe): biały sześciokąt z plusem na czarnym kwadracie.
pub fn paint_mark(painter: &egui::Painter, rect: egui::Rect, face: C, cut: C) {
    // W interfejsie bez czarnego kafelka ikony: sam sześciokąt w kolorze tekstu z plusem
    // wyciętym w kolorze tła. Wektorowo, więc ostry przy każdym skalowaniu.
    let c = rect.center();
    let r = rect.width().min(rect.height()) / 2.;
    let h = r * 3f32.sqrt() / 2.;
    // Lekko zaokrąglone narożniki: wierzchołki skrócone o 6% promienia.
    let corners = [
        vec2(-r, 0.),
        vec2(-r / 2., -h),
        vec2(r / 2., -h),
        vec2(r, 0.),
        vec2(r / 2., h),
        vec2(-r / 2., h),
    ];
    let mut points = Vec::with_capacity(12);
    for i in 0..6 {
        let (a, prev, next) = (corners[i], corners[(i + 5) % 6], corners[(i + 1) % 6]);
        points.push(c + a + (prev - a) * 0.06);
        points.push(c + a + (next - a) * 0.06);
    }
    painter.add(egui::Shape::convex_polygon(points, face, Stroke::NONE));
    let (arm, bar) = (r * 1.04, r * 0.3);
    let round = bar * 0.25;
    painter.rect_filled(egui::Rect::from_center_size(c, vec2(bar, arm)), round, cut);
    painter.rect_filled(egui::Rect::from_center_size(c, vec2(arm, bar)), round, cut);
}

/// Napis w pasku bocznym: rozstrzelone „NEXORA”, pod nim małe, szeroko rozstrzelone „SCAN”.
pub fn wordmark(ui: &mut Ui, p: &Palette) {
    use egui::text::{LayoutJob, TextFormat};
    let mut job = LayoutJob::default();
    for (text, font, color, spacing) in [
        ("NEXORA\n", bold(17.), p.text, 2.4),
        ("SCAN", bold(9.5), p.accent, 8.6),
    ] {
        job.append(
            text,
            0.,
            TextFormat {
                font_id: font,
                color,
                extra_letter_spacing: spacing,
                valign: egui::Align::Center,
                ..Default::default()
            },
        );
    }
    ui.label(job);
}

/// Kursor „rączki” nad każdym aktywnym, klikalnym elementem (przyciski,
/// pola wyboru, listy, nagłówki), o ile widżet nie ustawił własnego kursora.
pub fn pointer_on_clickable(ctx: &egui::Context) {
    if ctx.output(|o| o.cursor_icon) != egui::CursorIcon::Default {
        return;
    }
    let hovered = ctx.interaction_snapshot(|i| i.hovered.clone());
    let clickable = ctx.viewport(|v| {
        hovered.iter().any(|id| {
            v.this_pass
                .widgets
                .get(*id)
                .is_some_and(|w| w.enabled && w.sense.senses_click())
        })
    });
    if clickable {
        ctx.set_cursor_icon(egui::CursorIcon::PointingHand);
    }
}

#[cfg(test)]
mod cursor_tests {
    use super::*;

    fn cursor_over(widget: impl Fn(&mut Ui) -> Response) -> egui::CursorIcon {
        let ctx = egui::Context::default();
        let mut at = egui::Rect::NOTHING;
        let mut icon = egui::CursorIcon::Default;
        for frame in 0..4 {
            let mut input = egui::RawInput::default();
            if frame > 0 {
                input.events.push(egui::Event::PointerMoved(at.center()));
            }
            let mut out = ctx.run_ui(input, |ui| {
                at = widget(ui).rect;
                pointer_on_clickable(ui.ctx());
            });
            out.textures_delta.clear();
            icon = out.platform_output.cursor_icon;
        }
        icon
    }

    #[test]
    fn clickable_widgets_show_a_pointing_hand() {
        let p = DARK;
        assert_eq!(
            cursor_over(|ui| ui.add(ghost(&p, "Pełny skan TCP"))),
            egui::CursorIcon::PointingHand
        );
        assert_eq!(
            cursor_over(|ui| ui.checkbox(&mut true, "Nowy")),
            egui::CursorIcon::PointingHand
        );
        assert_eq!(
            cursor_over(|ui| ui.add_enabled(false, ghost(&p, "Wyłączony"))),
            egui::CursorIcon::Default
        );
        assert_ne!(
            cursor_over(|ui| ui.label("Tekst")),
            egui::CursorIcon::PointingHand
        );
    }
}
