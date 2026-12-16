//! Report centre. The index, screen and paper tabs keep separate selection
//! and scroll state. Each open edition owns the bytes of its signed-off revision.
use super::*;
use reports::{
    Document, Kind, Paper,
    archive::{self, Edition, OpenReport, Options},
};
mod author;
mod preview;
mod reader;

#[derive(Default, Clone, PartialEq, Eq)]
struct Filters {
    term: String,
    kind: String,
    site: String,
    author: String,
    status: String,
    revision: String,
    first: String,
    last: String,
    expanded: bool,
    oldest: bool,
}
impl Filters {
    fn bounded(&self) -> bool {
        self != &Self {
            expanded: self.expanded,
            oldest: self.oldest,
            ..Default::default()
        }
    }
    fn dates(&self) -> bool {
        (self.first.is_empty() || catalog::date(&self.first).is_some())
            && (self.last.is_empty() || catalog::date(&self.last).is_some())
            && (self.first.is_empty() || self.last.is_empty() || self.first <= self.last)
    }
    fn accepts(&self, r: &ReportRef, idx: &Index, q: &str) -> bool {
        let ok = |s: &str, target: &str| s.is_empty() || s == target;
        if !ok(&self.status, if r.approved { "approved" } else { "draft" })
            || !ok(&self.kind, &r.kind)
            || !ok(&self.site, &r.site)
            || !ok(&self.author, &r.author)
            || !ok(&self.revision, &r.revision.to_string())
        {
            return false;
        }
        let when = day(r.at);
        (self.first.is_empty() || when >= self.first)
            && (self.last.is_empty() || when <= self.last)
            && idx.matches(&r.id, q)
    }
}
#[derive(Default)]
struct Shelf {
    filter: Filters,
    cache: Option<(u64, Filters)>,
    sites: Vec<String>,
    authors: Vec<String>,
    revisions: Vec<String>,
    kinds: BTreeSet<String>,
    rows: Vec<usize>,
    approved: usize,
}
impl Shelf {
    fn collect(&mut self, p: &Project) {
        if self
            .cache
            .as_ref()
            .is_some_and(|(rev, _)| *rev == p.revision)
        {
            return;
        }
        let mut sites = BTreeSet::new();
        let mut authors = BTreeSet::new();
        let mut revisions = BTreeSet::new();
        self.kinds.clear();
        self.approved = 0;
        for r in &p.reports {
            sites.insert(r.site.clone());
            authors.insert(r.author.clone());
            revisions.insert(r.revision);
            self.kinds.insert(r.kind.clone());
            self.approved += usize::from(r.approved);
        }
        self.sites = sites.into_iter().collect();
        self.authors = authors.into_iter().collect();
        self.revisions = revisions.into_iter().map(|n| n.to_string()).collect()
    }
    fn refresh(&mut self, p: &Project, idx: &Index) {
        if self
            .cache
            .as_ref()
            .is_some_and(|(rev, f)| *rev == p.revision && f == &self.filter)
        {
            return;
        }
        let q = self.filter.term.trim().to_lowercase();
        self.rows = if !self.filter.dates() {
            vec![]
        } else {
            p.reports
                .iter()
                .enumerate()
                .filter(|(_, r)| self.filter.accepts(r, idx, &q))
                .map(|(i, _)| i)
                .collect()
        };
        self.rows.sort_by_key(|i| {
            let r = &p.reports[*i];
            (r.at, r.revision, *i)
        });
        if !self.filter.oldest {
            self.rows.reverse()
        }
        self.cache = Some((p.revision, self.filter.clone()));
    }
}
#[derive(Default)]
pub(super) struct State {
    shelf: Shelf,
    focus: bool,
    book: Option<Arc<OpenReport>>,
    reader: reader::State,
    preview: preview::State,
    print: bool,
}
impl State {
    pub(super) fn focus(&mut self) {
        self.focus = true;
    }
    pub(super) fn close(&mut self) -> bool {
        let open = self.book.take().is_some();
        self.reader = Default::default();
        self.preview = Default::default();
        self.print = false;
        self.focus = false;
        open
    }
    pub(super) fn active(&self, id: Id) -> bool {
        self.book.as_ref().is_some_and(|b| b.meta.id == id)
    }
}
pub(super) fn kind_title(k: Kind, en: bool) -> &'static str {
    if !en {
        return k.title();
    }
    match k {
        Kind::Summary => "Executive summary",
        Kind::Investor => "Investor overview",
        Kind::Technical => "IT/OT technical report",
        Kind::Inventory => "Asset inventory",
        Kind::Map => "Topology and relationships",
        Kind::Services => "Services and sessions",
        Kind::Config => "Configuration review",
        Kind::Risk => "Risk register",
        Kind::Ksc => "KSC supporting documentation",
        Kind::Changes => "Changes",
        Kind::Acceptance => "Acceptance protocol",
        Kind::Plan => "Corrective action plan",
        Kind::Lifecycle => "Asset lifecycle",
        Kind::Portfolio => "Site portfolio",
        Kind::Standard => "Baseline conformance",
        Kind::Router => "Router security",
        Kind::Wan => "WAN exits",
        Kind::Requirements => "Requirements and evidence matrix",
    }
}
fn kind(code: &str) -> Option<Kind> {
    Kind::ALL.into_iter().find(|k| k.code() == code)
}
fn number(r: &ReportRef) -> String {
    format!("{}   /   R{:02}", r.number, r.revision)
}
fn approval(r: &ReportRef, en: bool) -> &'static str {
    let t = language(en);
    if r.approved {
        t("Zatwierdzony", "Approved")
    } else {
        t("Roboczy", "Draft")
    }
}
fn sheet_name(p: Paper, en: bool) -> &'static str {
    let t = language(en);
    match p {
        Paper::Portrait => t("A4 pion", "A4 portrait"),
        Paper::Landscape => t("A4 poziom", "A4 landscape"),
        Paper::A3 => t("A3 poziom", "A3 landscape"),
    }
}
fn option(ui: &mut Ui, caption: &str, items: &[String], value: &mut String, width: f32) {
    let title = if value.is_empty() {
        caption.to_owned()
    } else {
        value.clone()
    };
    let b = egui::ComboBox::from_id_salt(caption)
        .width(width)
        .truncate()
        .selected_text(&title)
        .show_ui(ui, |ui| {
            forms::select(ui, caption, value, String::new(), caption);
            for item in items {
                forms::select(ui, caption, value, item.clone(), item);
            }
        })
        .response;
    control(&b, caption);
    b.on_hover_text(format!("{caption}  /  {title}"));
}
impl App {
    pub(super) fn report_center(&mut self, ui: &mut Ui) {
        if let Some(book) = self.library.book.clone() {
            if self.data().reports.iter().any(|r| {
                r.id == book.meta.id && r.model == book.meta.model && r.pdf == book.meta.pdf
            }) {
                self.read_edition(ui, &book);
                return;
            }
            self.library.close();
        }
        self.report_shelf(ui);
    }
    pub(super) fn open_report(&mut self, id: Id) {
        let p = self.data();
        let t = self.tr();
        self.work(
            Job::Report,
            t("Sprawdzanie rewizji", "Validating revision"),
            true,
            move |work| {
                work.check()?;
                let report = OpenReport::read(&p, id)?;
                work.check()?;
                Ok(Arc::new(report))
            },
            |app, report| app.show_report(report),
        );
    }
    fn show_report(&mut self, report: Arc<OpenReport>) {
        self.go(Page::Reports);
        self.library.close();
        self.library.reader = reader::State::for_book(&report);
        self.library.book = Some(report);
    }
    pub(super) fn report_key(&mut self, ctx: &Context) {
        if self.view != Page::Reports || !self.drawers.is_empty() {
            return;
        }
        if let Some(book) = self.library.book.clone() {
            if ctx.input_mut(|i| i.consume_key(egui::Modifiers::COMMAND, K::P)) {
                self.print_report(book.clone())
            } else if self.library.print {
                self.library.preview.keys(ctx, book.edition.pages.len())
            }
        }
    }
    fn report_shelf(&mut self, ui: &mut Ui) {
        let t = self.tr();
        let en = self.en();
        let p = self.data();
        let c = colors(ui);
        let margin = if ui.available_width() > 760. { 22 } else { 11 };
        ScrollArea::vertical()
            .id_salt(("reports", p.id))
            .auto_shrink([false, false])
            .show(ui, |ui| {
                Frame::new()
                    .inner_margin(Margin::same(margin))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.spacing_mut().item_spacing.y = 13.;
                        ui.horizontal_wrapped(|ui| {
                            label(ui, t("Raporty", "Reports"), 27., true, c.ink);
                            badge(ui, Tone::Blue, &p.reports.len().to_string());
                            if ui.available_size_before_wrap().x > 375. {
                                gap(ui, ui.available_size_before_wrap().x - 375.);
                            }
                            if small(ui, I::Building, t("Dane organizacji", "Organisation")).clicked() {
                                self.edit_details()
                            }
                            if p.snapshots.is_empty() {
                                if main_button(ui, I::Play, t("Rozpocznij audyt", "Start audit")).clicked() {
                                    self.start_audit(false)
                                }
                            } else if main_button(ui, I::Add, t("Utwórz raport", "New report")).clicked() {
                                self.new_report(None)
                            }
                        });
                        if p.reports.is_empty() {
                            surface(ui, 24, |ui| {
                                heading(ui, t("Brak zapisanych raportów", "No archived reports"));
                                wrap(
                                    ui,
                                    if p.snapshots.is_empty() {
                                        t(
                                            "Zacznij od audytu. Po zakończeniu pomiaru znajdziesz tu raporty profilu i ich późniejsze rewizje.",
                                            "Run an audit. Its profile reports and subsequent revisions will appear here.",
                                        )
                                    } else {
                                        t(
                                            "Wybierz migawkę i rodzaj dokumentu. Oryginał PDF i jego dane będą dostępne w projekcie offline.",
                                            "Choose a snapshot and template. The PDF and its data will be stored offline with this project.",
                                        )
                                    },
                                );
                            });
                            return;
                        }
                        let mut action = None;
                        let mut export = None;
                        surface(ui, 15, |ui| {
                            let shelf = &mut self.library.shelf;
                            shelf.collect(&p);
                            let f = &mut shelf.filter;
                            ui.horizontal_wrapped(|ui| {
                                ui.spacing_mut().item_spacing.x = 7.;
                                let w = (ui.available_width() * 0.32).clamp(170., 345.);
                                let b = search(ui, &mut f.term, t("Tytuł, numer, obiekt lub autor", "Title, number, site or author"), w);
                                if std::mem::take(&mut self.library.focus) {
                                    b.request_focus()
                                }
                                let caption = t("Typ dokumentu", "Document type");
                                let title = kind(&f.kind).map_or(caption, |k| kind_title(k, en));
                                let b = egui::ComboBox::from_id_salt(caption)
                                    .width(212.)
                                    .truncate()
                                    .selected_text(title)
                                    .show_ui(ui, |ui| {
                                        forms::select(
                                            ui,
                                            caption,
                                            &mut f.kind,
                                            String::new(),
                                            caption,
                                        );
                                        for k in Kind::ALL
                                            .into_iter()
                                            .filter(|k| shelf.kinds.contains(k.code()))
                                        {
                                            forms::select(
                                                ui,
                                                caption,
                                                &mut f.kind,
                                                k.code().to_owned(),
                                                kind_title(k, en),
                                            );
                                        }
                                    })
                                    .response;
                                control(&b, caption);
                                b.on_hover_text(title);
                                let status = t("Status", "Status");
                                let approved = t("Zatwierdzony", "Approved");
                                let draft = t("Roboczy", "Draft");
                                forms::pick(
                                    ui,
                                    status,
                                    &mut f.status,
                                    [("approved", approved), ("draft", draft)].into_iter(),
                                    Some(status),
                                    128.,
                                );
                                if chip(
                                    ui,
                                    f.expanded || f.bounded(),
                                    I::Filter,
                                    t("Filtry", "Filters"),
                                )
                                .clicked()
                                {
                                    f.expanded = !f.expanded
                                }
                                if f.bounded() && tiny(ui, I::Close, t("Resetuj filtry", "Reset filters")).clicked()
                                {
                                    *f = Filters::default()
                                }
                            });
                            if f.expanded {
                                ui.horizontal_wrapped(|ui| {
                                    option(ui, t("Obiekt", "Site"), &shelf.sites, &mut f.site, 185.);
                                    option(
                                        ui,
                                        t("Autor", "Author"),
                                        &shelf.authors,
                                        &mut f.author,
                                        205.,
                                    );
                                    option(
                                        ui,
                                        t("Rewizja", "Revision"),
                                        &shelf.revisions,
                                        &mut f.revision,
                                        114.,
                                    );
                                });
                                let cols = if ui.available_width() > 410. { 2 } else { 1 };
                                if cols == 2 {
                                    ui.columns(2, |cols| {
                                        forms::date_box(
                                            &mut cols[0],
                                            t("Data od", "From date"),
                                            &mut f.first,
                                            en,
                                        );
                                        forms::date_box(
                                            &mut cols[1],
                                            t("Data do", "To date"),
                                            &mut f.last,
                                            en,
                                        );
                                    })
                                } else {
                                    forms::date_box(ui, t("Data od", "From date"), &mut f.first, en);
                                    forms::date_box(ui, t("Data do", "To date"), &mut f.last, en);
                                }
                                if !f.dates() {
                                    error(ui, t(
                                        "Sprawdź zakres i format dat RRRR-MM-DD.",
                                        "Check the date range and YYYY-MM-DD format.",
                                    ));
                                }
                            }
                            ui.horizontal_wrapped(|ui| {
                                if small(
                                    ui,
                                    if f.oldest { I::Up } else { I::Down },
                                    if f.oldest {
                                        t("Od najstarszych", "Oldest first")
                                    } else {
                                        t("Od najnowszych", "Newest first")
                                    },
                                )
                                .clicked()
                                {
                                    f.oldest = !f.oldest
                                }
                                if ui.available_width() > 270. {
                                    hint(ui, t("Data dotyczy migawki źródłowej.", "Date refers to the source snapshot."));
                                }
                            });
                            shelf.refresh(&p, &self.idx);
                            let wide = ui.available_width() > 765.;
                            let compact = ui.available_width() < 496.;
                            // Compute once, before the first row can expand the parent layout.
                            let paper_width =
                                small_width(ui, "PDF") + ui.spacing().item_spacing.x + 2.;
                            let row_width = (ui.available_width() - paper_width).floor();
                            ui.horizontal_wrapped(|ui| {
                                overline(
                                    ui,
                                    format!(
                                        "{}    {} / {}",
                                        t("DOKUMENTY", "DOCUMENTS"),
                                        shelf.rows.len(),
                                        p.reports.len()
                                    ),
                                );
                                hint(
                                    ui,
                                    format!(
                                        "{}   {}    •    {}   {}",
                                        t("Zatwierdzone", "Approved"),
                                        shelf.approved,
                                        t("Robocze", "Drafts"),
                                        p.reports.len() - shelf.approved
                                    ),
                                );
                                if p.demo {
                                    badge(ui, Tone::Note, "DEMO");
                                }
                            });
                            if shelf.rows.is_empty() {
                                message(ui, Tone::Neutral, t(
                                    "Brak dokumentów dla wybranych filtrów.",
                                    "No documents match these filters.",
                                ));
                                return;
                            }
                            let h = (ui.ctx().content_rect().height() - ui.cursor().min.y - 81.)
                                .clamp(187., 1550.);
                            ui.spacing_mut().item_spacing.y = 3.;
                            ScrollArea::vertical()
                                .id_salt(("archive-list", p.id))
                                .auto_shrink([false, true])
                                .max_height(h)
                                .show_rows(ui, 76., shelf.rows.len(), |ui, range| {
                                    for ix in range {
                                        let r = &p.reports[shelf.rows[ix]];
                                        ui.push_id(r.id, |ui| {
                                            ui.horizontal(|ui| {
                                                let doc = number(r);
                                                let name = kind(&r.kind)
                                                    .map_or(&*r.title, |k| kind_title(k, en));
                                                let tag = approval(r, en);
                                                let w = row_width;
                                                let b = ui
                                                    .allocate_ui_with_layout(
                                                        vec2(w, 76.),
                                                        Layout::top_down(Align::Min),
                                                        |ui| row(ui, 76., name, false),
                                                    )
                                                    .inner;
                                                let rect = b.rect;
                                                let pen = ui.painter();
                                                let x = if compact { 5. } else { 57. };
                                                if !compact {
                                                    let box_ = Rect::from_center_size(
                                                        rect.left_center() + vec2(26., 0.),
                                                        vec2(39., 44.),
                                                    );
                                                    pen.rect_filled(box_, 8, c.tint);
                                                    text(
                                                        pen,
                                                        box_.left_center() + vec2(5., 0.),
                                                        &r.kind,
                                                        bold(10.3),
                                                        c.accent,
                                                        31.,
                                                    );
                                                }
                                                let at = rect.min + vec2(x, 25.);
                                                let w = rect.width() - x - 8.;
                                                let mark =
                                                    (width(ui, tag, bold(12.)) + 18.).min(w * 0.36);
                                                let cap =
                                                    if wide { w * 0.55 } else { w - mark - 8. };
                                                text(pen, at, name, bold(15.), c.ink, cap);
                                                let sub = if wide {
                                                    format!("{doc}    •    {}", day(r.at))
                                                } else {
                                                    format!("{doc}    •    {}    •    {}", day(r.at), r.site)
                                                };
                                                text(
                                                    pen,
                                                    at + vec2(0., 24.),
                                                    &sub,
                                                    font(13.),
                                                    c.dim,
                                                    if wide { cap } else { w },
                                                );
                                                if wide {
                                                    let limit = w - cap - mark - 23.;
                                                    text(
                                                        pen,
                                                        at + vec2(cap + 8., 0.),
                                                        &r.site,
                                                        bold(14.),
                                                        c.ink,
                                                        limit,
                                                    );
                                                    text(
                                                        pen,
                                                        at + vec2(cap + 8., 24.),
                                                        &r.author,
                                                        font(13.),
                                                        c.dim,
                                                        limit,
                                                    );
                                                }
                                                let (fg, bg) = pair(
                                                    c,
                                                    if r.approved {
                                                        Tone::Good
                                                    } else {
                                                        Tone::Neutral
                                                    },
                                                );
                                                let chip = Rect::from_center_size(
                                                    rect.right_center()
                                                        - vec2(
                                                            mark / 2. + 7.,
                                                            if wide { 0. } else { 13. },
                                                        ),
                                                    vec2(mark, 25.),
                                                );
                                                pen.rect_filled(chip, 7, bg);
                                                text(
                                                    pen,
                                                    chip.left_center() + vec2(9., 0.),
                                                    tag,
                                                    bold(12.),
                                                    fg,
                                                    mark - 15.,
                                                );
                                                pen.hline(
                                                    rect.x_range(),
                                                    rect.bottom() - 0.5,
                                                    Stroke::new(1.0_f32, c.line),
                                                );
                                                b.ctx.accesskit_node_builder(b.id, |node| {
                                                    node.set_label(format!("{name}  /  {doc}  /  {tag}"))
                                                });
                                                if b.on_hover_text(format!(
                                                    "{}\n{doc}\n{}    /    {}\n{}",
                                                    r.title,
                                                    r.site,
                                                    r.author,
                                                    iso(r.at)
                                                ))
                                                .clicked()
                                                {
                                                    action = Some(r.id)
                                                }
                                                {
                                                    let b = small(ui, I::Export, "PDF");
                                                    let caption = t("Zapisz oryginał", "Save original");
                                                    b.ctx.accesskit_node_builder(b.id, |node| {
                                                        node.set_label(format!("{caption} PDF  /  {name}  /  {doc}"))
                                                    });
                                                    if b.on_hover_text(caption).clicked() {
                                                        export = Some(r.id)
                                                    }
                                                }
                                            })
                                        });
                                    }
                                });
                        });
                        if let Some(id) = action {
                            self.open_report(id)
                        }
                        if let Some(id) = export {
                            self.save_original(id)
                        }
                    });
            });
    }
}
