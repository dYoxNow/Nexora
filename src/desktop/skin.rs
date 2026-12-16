use super::icons::{I, icon};
use crate::{reports, storage::settings::Settings};
use eframe::egui::{
    self, Align, Color32 as C, Context, FontData, FontDefinitions, FontFamily, FontId, Frame,
    Margin, Painter, Pos2, Response, RichText, Role, Sense, Stroke, StrokeKind, TextStyle, Ui,
    WidgetInfo, pos2, vec2,
};
use std::sync::Arc;
pub type Lang = for<'a> fn(&'a str, &'a str) -> &'a str;
pub fn language(en: bool) -> Lang {
    if en { |_, b| b } else { |a, _| a }
}
#[derive(Clone, Copy)]
pub struct Colors {
    pub bg: C,
    pub paper: C,
    pub ink: C,
    pub dim: C,
    pub line: C,
    pub accent: C,
    pub tint: C,
    pub hover: C,
    pub blue: C,
    pub hot: C,
    pub ok: C,
    pub mint: C,
    pub note: C,
    pub cream: C,
    pub bad: C,
    pub rose: C,
    pub strong: C,
}
fn rgb(h: u32) -> C {
    C::from_rgb((h >> 16) as u8, (h >> 8) as u8, h as u8)
}
pub fn theme(dark: bool) -> Colors {
    if dark {
        Colors {
            bg: rgb(0x0d1523),
            paper: rgb(0x141f32),
            ink: rgb(0xf1f6ff),
            dim: rgb(0xb2c1d9),
            line: rgb(0x30405a),
            accent: rgb(0x95bdff),
            tint: rgb(0x1b3664),
            hover: rgb(0x21314b),
            blue: rgb(0x285cd7),
            hot: rgb(0x1e4dc1),
            ok: rgb(0x72ddbe),
            mint: rgb(0x133d3d),
            note: rgb(0xffcb79),
            cream: rgb(0x45351e),
            bad: rgb(0xffa19f),
            rose: rgb(0x482832),
            strong: rgb(0x788da9),
        }
    } else {
        Colors {
            bg: rgb(0xf4f7fc),
            paper: C::WHITE,
            ink: rgb(0x15233f),
            dim: rgb(0x50617d),
            line: rgb(0xdce4f0),
            accent: rgb(0x194fc3),
            tint: rgb(0xe9f1ff),
            hover: rgb(0xf0f4fb),
            blue: rgb(0x215bdf),
            hot: rgb(0x1549bd),
            ok: rgb(0x08644e),
            mint: rgb(0xe0f6ee),
            note: rgb(0x855312),
            cream: rgb(0xfff3db),
            bad: rgb(0xa32a3a),
            rose: rgb(0xffeaed),
            strong: rgb(0x748299),
        }
    }
}
pub fn colors(ui: &Ui) -> Colors {
    theme(ui.visuals().dark_mode)
}
pub fn bold(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name("LatoBold".into()))
}
pub fn font(size: f32) -> FontId {
    FontId::proportional(size)
}
pub fn fonts(ctx: &Context) {
    let mut defs = FontDefinitions::empty();
    defs.font_data.insert(
        "Lato".into(),
        Arc::new(FontData::from_static(reports::REGULAR)),
    );
    defs.font_data.insert(
        "LatoBold".into(),
        Arc::new(FontData::from_static(reports::BOLD)),
    );
    defs.font_data.insert(
        "Unifont".into(),
        Arc::new(FontData::from_static(reports::fallback_ttf())),
    );
    for family in [FontFamily::Proportional, FontFamily::Monospace] {
        defs.families
            .insert(family, vec!["Lato".into(), "Unifont".into()]);
    }
    defs.families.insert(
        FontFamily::Name("LatoBold".into()),
        vec!["LatoBold".into(), "Lato".into(), "Unifont".into()],
    );
    ctx.set_fonts(defs);
}
pub const ZOOM_LEVELS: [u16; 9] = [80, 90, 100, 125, 150, 175, 200, 225, 250];
/// Keep the entire work area reachable even in a small resized window.
/// The requested zoom is retained. The native monitor scale is independent.
pub fn fit_scale(ctx: &Context, requested: u16) {
    let win = ctx.content_rect().size() * ctx.zoom_factor();
    if win.x < 100. || win.y < 100. {
        return;
    }
    let cap = (win.x / 426.).min(win.y / 270.).max(0.8);
    let scale = (f32::from(requested.clamp(80, 250)) / 100.).min(cap);
    if (ctx.zoom_factor() - scale).abs() > 0.002 {
        ctx.set_zoom_factor(scale);
    }
}
pub fn styling(ctx: &Context, prefs: &Settings) {
    let theme_pref = match prefs.theme.as_str() {
        "dark" => egui::ThemePreference::Dark,
        "light" => egui::ThemePreference::Light,
        _ => egui::ThemePreference::System,
    };
    ctx.set_theme(theme_pref);
    ctx.options_mut(|o| o.zoom_with_keyboard = false);
    fit_scale(ctx, prefs.zoom_pct);
    for side in [egui::Theme::Light, egui::Theme::Dark] {
        let dark = side == egui::Theme::Dark;
        let c = theme(dark);
        ctx.style_mut_of(side, |s| {
            s.text_styles = [
                (TextStyle::Small, font(12.)),
                (TextStyle::Body, font(14.5)),
                (TextStyle::Button, bold(14.)),
                (TextStyle::Heading, bold(22.)),
                (TextStyle::Monospace, font(14.)),
            ]
            .into();
            s.spacing.item_spacing = vec2(8., 8.);
            s.spacing.button_padding = vec2(12., 7.);
            s.spacing.interact_size = vec2(34., 31.);
            s.spacing.window_margin = Margin::same(18);
            s.spacing.icon_width = 18.;
            s.spacing.icon_width_inner = 10.;
            s.spacing.combo_width = 120.;
            s.spacing.combo_height = 320.;
            s.spacing.scroll.floating_width = 5.;
            // Keep the entire value selectable even when the thumb expands.
            s.spacing.scroll.floating_allocated_width = 10.;
            s.spacing.scroll.bar_width = 10.;
            s.spacing.scroll.dormant_handle_opacity = 0.56;
            s.animation_time = if prefs.reduce_motion { 0. } else { 0.16 };
            s.scroll_animation = if prefs.reduce_motion {
                egui::style::ScrollAnimation::none()
            } else {
                egui::style::ScrollAnimation {
                    duration: (0.12..=0.2).into(),
                    ..Default::default()
                }
            };
            let v = &mut s.visuals;
            v.dark_mode = dark;
            v.panel_fill = c.bg;
            v.window_fill = c.paper;
            v.window_stroke = Stroke::new(1.0_f32, c.line);
            v.menu_corner_radius = 10.into();
            v.window_corner_radius = 14.into();
            v.window_shadow = egui::epaint::Shadow {
                offset: [0, 8],
                blur: 24,
                spread: 1,
                color: C::from_black_alpha(if dark { 95 } else { 26 }),
            };
            v.popup_shadow = egui::epaint::Shadow {
                offset: [0, 5],
                blur: 18,
                spread: 0,
                color: C::from_black_alpha(if dark { 95 } else { 30 }),
            };
            v.extreme_bg_color = c.paper;
            v.faint_bg_color = c.bg;
            v.hyperlink_color = c.accent;
            v.weak_text_color = Some(c.dim);
            v.warn_fg_color = c.note;
            v.error_fg_color = c.bad;
            v.selection.bg_fill = c.tint;
            v.selection.stroke = Stroke::new(1.70_f32, c.accent);
            v.text_cursor.stroke = Stroke::new(1.80_f32, c.accent);
            v.disabled_alpha = 0.55;
            let w = &mut v.widgets;
            for (widget, bg, outline, fg) in [
                (&mut w.noninteractive, c.paper, c.line, c.ink),
                (&mut w.inactive, c.hover, c.strong, c.ink),
                (&mut w.hovered, c.tint, c.accent, c.accent),
                (&mut w.active, c.tint, c.accent, c.accent),
                (&mut w.open, c.tint, c.accent, c.accent),
            ] {
                widget.weak_bg_fill = bg;
                widget.bg_fill = bg;
                widget.bg_stroke = Stroke::new(1.0_f32, outline);
                widget.corner_radius = 9.into();
                widget.fg_stroke = Stroke::new(1.70_f32, fg);
                widget.expansion = 0.;
            }
        });
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    Neutral,
    Blue,
    Good,
    Note,
    Bad,
}
pub fn pair(c: Colors, t: Tone) -> (C, C) {
    match t {
        Tone::Neutral => (c.dim, c.hover),
        Tone::Blue => (c.accent, c.tint),
        Tone::Good => (c.ok, c.mint),
        Tone::Note => (c.note, c.cream),
        Tone::Bad => (c.bad, c.rose),
    }
}
pub fn panel(ui: &Ui, pad: i8) -> Frame {
    let c = colors(ui);
    Frame::new()
        .inner_margin(Margin::same(pad))
        .fill(c.paper)
        .corner_radius(14)
        .stroke(Stroke::new(1.0_f32, c.line))
        .shadow(egui::epaint::Shadow {
            offset: [0, 2],
            blur: 5,
            spread: 0,
            color: C::from_black_alpha(if ui.visuals().dark_mode { 22 } else { 6 }),
        })
}
pub fn surface(ui: &mut Ui, pad: i8, body: impl FnOnce(&mut Ui)) {
    let w = ui.available_width();
    panel(ui, pad).show(ui, |ui| {
        ui.set_width((w - 2. * (f32::from(pad) + 1.)).max(0.));
        body(ui)
    });
}
pub fn label(ui: &mut Ui, s: impl Into<String>, size: f32, strong: bool, color: C) -> Response {
    ui.label(
        RichText::new(s)
            .font(if strong { bold(size) } else { font(size) })
            .color(color),
    )
}
pub fn heading(ui: &mut Ui, s: impl Into<String>) -> Response {
    label(ui, s, 19., true, colors(ui).ink)
}
pub fn overline(ui: &mut Ui, s: impl Into<String>) -> Response {
    label(ui, s, 12., true, colors(ui).dim)
}
pub fn hint(ui: &mut Ui, s: impl Into<String>) -> Response {
    label(ui, s, 13., false, colors(ui).dim)
}
pub fn error(ui: &mut Ui, s: impl Into<String>) -> Response {
    label(ui, s, 13., true, colors(ui).bad)
}
pub fn gap(ui: &mut Ui, h: f32) {
    ui.add_space(h)
}
pub fn rule(ui: &mut Ui) {
    let (r, _) = ui.allocate_exact_size(vec2(ui.available_width(), 1.), Sense::hover());
    ui.painter()
        .hline(r.x_range(), r.top(), Stroke::new(1.0_f32, colors(ui).line));
}
pub fn text(p: &Painter, at: Pos2, s: &str, f: FontId, color: C, limit: f32) {
    if limit <= 1. || s.is_empty() {
        return;
    }
    let mut job =
        egui::text::LayoutJob::simple_singleline(s.replace(['\r', '\n', '\t'], " "), f, color);
    job.wrap = egui::text::TextWrapping::truncate_at_width(limit);
    let galley = p.layout_job(job);
    p.galley(at - vec2(0., galley.size().y * 0.5), galley, color);
}
pub fn width(ui: &Ui, s: &str, f: FontId) -> f32 {
    ui.painter()
        .layout_no_wrap(s.to_owned(), f, C::WHITE)
        .size()
        .x
}
/// Name a control without replacing any associated label, current value,
/// selection or role supplied by the actual widget. Keep keyboard focus in
/// view, including in scrollable dialogs on small or magnified displays.
pub fn control(r: &Response, title: &str) {
    control_id(r, title, title)
}
pub fn control_id(r: &Response, title: &str, key: &str) {
    r.ctx.accesskit_node_builder(r.id, |node| {
        if node.label().is_none_or(str::is_empty) && node.labelled_by().is_empty() {
            node.set_label(title);
        }
    });
    if r.gained_focus() && !r.interact_rect.contains_rect(r.rect.shrink(0.5)) {
        r.scroll_to_me_animation(None, egui::style::ScrollAnimation::none());
    }
    super::probe::widget(r, key);
}
pub fn focus(r: &Response, c: Colors) {
    if r.has_focus() {
        r.ctx
            .layer_painter(r.layer_id)
            .with_clip_rect(r.interact_rect.expand(3.))
            .rect_stroke(
                r.rect.expand(2.),
                11,
                Stroke::new(2.0_f32, c.accent),
                StrokeKind::Outside,
            );
    }
}
pub fn named(r: &Response, s: &str) {
    r.widget_info(|| WidgetInfo::labeled(Role::Button, r.enabled(), s));
    control(r, s);
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Style {
    Primary,
    Quiet,
    Normal,
    Active,
    Link,
    Danger,
    Subtle,
}
pub fn small_width(ui: &Ui, name: &str) -> f32 {
    (width(ui, name, bold(13.)) + 16. + 7. + 9. * 2.).ceil()
}
fn action(
    ui: &mut Ui,
    ico: Option<I>,
    name: &str,
    style: Style,
    square: bool,
    small: bool,
) -> Response {
    let c = colors(ui);
    let high = if small { 30. } else { 37. };
    let size = if small { 16. } else { 18. };
    let f = bold(if small { 13. } else { 14. });
    let icon_space = if ico.is_some() { size + 7. } else { 0. };
    let pad = if style == Style::Link {
        3.
    } else if small {
        9.
    } else {
        13.
    };
    let w = if square {
        high
    } else if small && ico.is_some() && style != Style::Link {
        small_width(ui, name)
    } else {
        (width(ui, name, f.clone()) + icon_space + pad * 2.).ceil()
    };
    let (r, res) = ui.allocate_exact_size(vec2(w, high), Sense::click());
    if style == Style::Active {
        res.widget_info(|| WidgetInfo::selected(Role::Button, res.enabled(), true, name));
        control(&res, name);
    } else {
        named(&res, name);
    }
    if ui.is_rect_visible(r) {
        let hovered = res.hovered() || res.has_focus();
        let pressed = res.is_pointer_button_down_on();
        let (bg, fg, stroke) = match style {
            Style::Primary => (
                if hovered { c.hot } else { c.blue },
                C::WHITE,
                if ui.visuals().dark_mode {
                    c.accent
                } else {
                    C::TRANSPARENT
                },
            ),
            Style::Normal => (
                if hovered { c.hover } else { c.paper },
                if hovered { c.accent } else { c.ink },
                if hovered { c.strong } else { c.line },
            ),
            Style::Danger => (
                if hovered { c.rose } else { C::TRANSPARENT },
                c.bad,
                if hovered { c.bad } else { c.line },
            ),
            Style::Quiet => (
                if hovered { c.hover } else { C::TRANSPARENT },
                if hovered { c.accent } else { c.dim },
                C::TRANSPARENT,
            ),
            Style::Subtle => (
                if hovered { c.tint } else { c.hover },
                c.ink,
                C::TRANSPARENT,
            ),
            Style::Active => (c.tint, c.accent, c.accent),
            Style::Link => (C::TRANSPARENT, c.accent, C::TRANSPARENT),
        };
        let draw = if pressed { r.shrink(1.) } else { r };
        let p = ui.painter();
        p.rect(
            draw,
            if small { 8 } else { 10 },
            bg,
            Stroke::new(1.0_f32, stroke),
            StrokeKind::Inside,
        );
        if let Some(i) = ico {
            icon(
                p,
                i,
                if square {
                    r.center()
                } else {
                    pos2(r.left() + pad + size / 2., r.center().y)
                },
                size,
                fg,
            )
        }
        if !square {
            text(
                p,
                pos2(r.left() + pad + icon_space, r.center().y),
                name,
                f,
                fg,
                r.width() - pad - icon_space,
            );
            if style == Style::Link && hovered {
                p.hline(r.x_range(), r.bottom() - 5., Stroke::new(1.0_f32, fg));
            }
        }
        focus(&res, c);
    }
    let res = res.on_hover_cursor(egui::CursorIcon::PointingHand);
    if square { res.on_hover_text(name) } else { res }
}
pub fn btn(ui: &mut Ui, i: I, s: &str) -> Response {
    action(ui, Some(i), s, Style::Normal, false, false)
}
pub fn main_button(ui: &mut Ui, i: I, s: &str) -> Response {
    action(ui, Some(i), s, Style::Primary, false, false)
}
pub fn tool(ui: &mut Ui, i: I, s: &str) -> Response {
    action(ui, Some(i), s, Style::Quiet, true, false)
}
pub fn tiny(ui: &mut Ui, i: I, s: &str) -> Response {
    action(ui, Some(i), s, Style::Quiet, true, true)
}
pub fn small(ui: &mut Ui, i: I, s: &str) -> Response {
    action(ui, Some(i), s, Style::Normal, false, true)
}
pub fn link(ui: &mut Ui, s: &str) -> Response {
    action(ui, None, s, Style::Link, false, true)
}
pub fn flat(ui: &mut Ui, s: &str) -> Response {
    action(ui, None, s, Style::Quiet, false, false)
}
pub fn danger(ui: &mut Ui, i: I, s: &str) -> Response {
    action(ui, Some(i), s, Style::Danger, false, false)
}
pub fn tab(ui: &mut Ui, selected: bool, s: &str) -> Response {
    action(
        ui,
        None,
        s,
        if selected {
            Style::Active
        } else {
            Style::Quiet
        },
        false,
        true,
    )
}
pub fn chip(ui: &mut Ui, selected: bool, i: I, s: &str) -> Response {
    action(
        ui,
        Some(i),
        s,
        if selected {
            Style::Active
        } else {
            Style::Subtle
        },
        false,
        true,
    )
}
pub fn badge(ui: &mut Ui, t: Tone, s: &str) -> Response {
    let c = colors(ui);
    let (ink, bg) = pair(c, t);
    let f = bold(12.5);
    let w = (width(ui, s, f.clone()) + 19.).ceil();
    let (r, res) = ui.allocate_exact_size(vec2(w, 24.), Sense::hover());
    ui.painter().rect_filled(r, 8, bg);
    text(
        ui.painter(),
        r.left_center() + vec2(9., 0.),
        s,
        f,
        ink,
        r.width() - 12.,
    );
    res.widget_info(|| WidgetInfo::labeled(Role::Label, true, s));
    res
}
pub fn message(ui: &mut Ui, t: Tone, s: &str) {
    let (ink, bg) = pair(colors(ui), t);
    Frame::new()
        .fill(bg)
        .inner_margin(Margin::symmetric(12, 9))
        .corner_radius(10)
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal_top(|ui| {
                let (r, _) = ui.allocate_exact_size(vec2(18., 18.), Sense::hover());
                icon(
                    ui.painter(),
                    match t {
                        Tone::Note | Tone::Bad => I::Warn,
                        Tone::Good => I::Check,
                        _ => I::Info,
                    },
                    r.center(),
                    18.,
                    ink,
                );
                ui.add(egui::Label::new(RichText::new(s).font(font(14.)).color(ink)).wrap());
            });
        });
}
pub fn input(ui: &mut Ui, title: &str, v: &mut String, tip: &str) -> Response {
    edit_line(ui, title, v, tip, false)
}
pub(super) fn edit_line(
    ui: &mut Ui,
    title: &str,
    v: &mut dyn egui::TextBuffer,
    tip: &str,
    secret: bool,
) -> Response {
    ui.vertical(|ui| {
        ui.spacing_mut().item_spacing.y = 4.;
        let l = label(ui, title, 13.4, true, colors(ui).ink);
        let e = egui::TextEdit::singleline(v)
            .hint_text(tip)
            .password(secret)
            .margin(Margin::symmetric(10, 9))
            .desired_width(f32::INFINITY)
            .char_limit(if secret { usize::MAX } else { 8192 });
        let r = ui.add(e).labelled_by(l.id);
        if secret && let Some(mut state) = egui::TextEdit::load_state(ui.ctx(), r.id) {
            state.clear_undoer();
            state.store(ui.ctx(), r.id);
        }
        control(&r, title);
        r
    })
    .inner
}
pub fn field_line(ui: &mut Ui, title: &str, v: &mut String) -> Response {
    input(ui, title, v, "")
}
pub fn search(ui: &mut Ui, term: &mut String, tip: &str, w: f32) -> Response {
    let c = colors(ui);
    let mut frame = Frame::new()
        .fill(c.paper)
        .inner_margin(Margin::symmetric(10, 6))
        .corner_radius(10)
        .stroke(Stroke::new(1.0_f32, c.strong))
        .begin(ui);
    let r = frame
        .content_ui
        .horizontal(|ui| {
            let (r, _) = ui.allocate_exact_size(vec2(18., 22.), Sense::hover());
            icon(ui.painter(), I::Search, r.center(), 18., c.dim);
            let resp = ui.add(
                egui::TextEdit::singleline(term)
                    .hint_text(tip)
                    .frame(Frame::NONE)
                    .align(egui::Align2::LEFT_CENTER)
                    .char_limit(4096)
                    .desired_width((w - 54.).max(42.)),
            );
            control(&resp, tip);
            resp
        })
        .inner;
    if r.has_focus() {
        frame.frame.stroke = Stroke::new(1.80_f32, c.accent)
    }
    frame.end(ui);
    r
}
pub fn check(ui: &mut Ui, v: &mut bool, name: &str) -> Response {
    let r = ui.checkbox(v, name);
    control(&r, name);
    focus(&r, colors(ui));
    r
}
pub fn end_row(ui: &mut Ui, f: impl FnOnce(&mut Ui)) {
    ui.with_layout(egui::Layout::right_to_left(Align::Center), f);
}
pub fn hr(ui: &mut Ui) {
    gap(ui, 2.);
    rule(ui);
    gap(ui, 2.)
}
pub fn row(ui: &mut Ui, h: f32, s: &str, selected: bool) -> Response {
    let c = colors(ui);
    let (r, res) = ui.allocate_exact_size(vec2(ui.available_width(), h), Sense::click());
    named(&res, s);
    let fill = if selected {
        c.tint
    } else if res.hovered() {
        c.hover
    } else {
        C::TRANSPARENT
    };
    if ui.is_rect_visible(r) {
        ui.painter().rect_filled(r, 9, fill);
        focus(&res, c);
    }
    res.on_hover_cursor(egui::CursorIcon::PointingHand)
}
pub fn key_value(ui: &mut Ui, key: &str, v: &str) {
    let c = colors(ui);
    let w = ui.available_width();
    ui.horizontal_top(|ui| {
        let key_width = (w * 0.34).min(192.);
        ui.vertical(|ui| {
            ui.set_width(key_width);
            label(ui, key, 13.5, false, c.dim);
        });
        ui.add(
            egui::Label::new(
                RichText::new(if v.is_empty() { "—" } else { v })
                    .font(font(14.))
                    .color(c.ink),
            )
            .wrap()
            .selectable(true),
        );
    });
}
pub fn wrap(ui: &mut Ui, s: impl Into<String>) -> Response {
    ui.add(egui::Label::new(RichText::new(s).font(font(14.)).color(colors(ui).ink)).wrap())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn luminance(c: C) -> f64 {
        assert_eq!(c.a(), 255);
        let x = |v: u8| {
            let s = v as f64 / 255.;
            if s <= 0.04045 {
                s / 12.92
            } else {
                ((s + 0.055) / 1.055).powf(2.4)
            }
        };
        0.2126 * x(c.r()) + 0.7152 * x(c.g()) + 0.0722 * x(c.b())
    }
    fn check_pair(ink: C, paper: C, required: f64) -> f64 {
        let a = luminance(ink);
        let b = luminance(paper);
        let ratio = (a.max(b) + 0.05) / (a.min(b) + 0.05);
        assert!(
            ratio >= required,
            "{ink:?} / {paper:?} = {ratio} < {required}"
        );
        ratio
    }
    #[test]
    fn text_and_selection_meet_aa_contrast() {
        for dark in [false, true] {
            let c = theme(dark);
            let mut min_text = 21f64;
            let mut min_ui = 21f64;
            for bg in [c.bg, c.paper, c.hover, c.tint, c.mint, c.cream, c.rose] {
                for fg in [c.ink, c.dim, c.accent, c.bad, c.ok, c.note] {
                    min_text = min_text.min(check_pair(fg, bg, 4.5));
                }
                min_ui = min_ui.min(check_pair(c.accent, bg, 3.));
            }
            for bg in [c.bg, c.paper, c.hover, c.tint] {
                min_ui = min_ui.min(check_pair(c.strong, bg, 3.));
            }
            for bg in [c.blue, c.hot] {
                min_text = min_text.min(check_pair(C::WHITE, bg, 4.5));
            }
            min_ui = min_ui.min(check_pair(c.paper, c.accent, 3.));
            println!("dark={dark}, text_min={min_text:.5}, ui_min={min_ui:.5}");
        }
    }
}
