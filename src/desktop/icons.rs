//! Original single-stroke pictograms on a 24-point grid.
use eframe::egui::{self, Color32 as C, Painter, Pos2, Rect, Shape, Stroke, pos2, vec2};
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum I {
    Home,
    Map,
    Assets,
    Audit,
    Report,
    Source,
    Plug,
    Settings,
    Sheet,
    Stack,
    Router,
    Globe,
    Add,
    Close,
    Check,
    Left,
    Right,
    Down,
    Up,
    More,
    Search,
    Folder,
    New,
    Import,
    Export,
    Save,
    Clock,
    Refresh,
    Info,
    Warn,
    Lock,
    Key,
    Shield,
    Moon,
    Sun,
    Desktop,
    Task,
    Filter,
    Columns,
    Edit,
    History,
    Back,
    Undo,
    Pin,
    Expand,
    Fit,
    ZoomIn,
    ZoomOut,
    Play,
    Stop,
    Menu,
    Panel,
    Link,
    Eye,
    Copy,
    Calendar,
    Live,
    Clip,
    File,
    Photo,
    Print,
    Metric,
    Trend,
    External,
    Database,
    Flag,
    Building,
    Layers,
    Bookmark,
    Drag,
    Split,
    Trash,
    Minus,
}
const BLUE: C = C::from_rgb(35, 91, 224);
pub fn logo(p: &Painter, rect: Rect) {
    let s = rect.width() / 32.;
    let pt = |x: f32, y: f32| rect.min + vec2(x * s, y * s);
    let path = |a: &[(f32, f32)], ink| {
        p.add(Shape::convex_polygon(
            a.iter().map(|(x, y)| pt(*x, *y)).collect(),
            ink,
            Stroke::NONE,
        ));
    };
    p.rect_filled(rect, (9. * s) as u8, BLUE);
    path(
        &[(6., 9.), (11., 6.), (11., 23.), (6., 26.)],
        C::from_rgb(192, 225, 255),
    );
    path(
        &[(21., 9.), (26., 6.), (26., 23.), (21., 26.)],
        C::from_rgb(128, 217, 253),
    );
    path(&[(6., 9.), (11., 6.), (26., 23.), (21., 26.)], C::WHITE);
}
#[path = "../../native/mark.rs"]
mod mark;
pub fn app_icon() -> egui::IconData {
    egui::IconData {
        rgba: mark::rgba(64),
        width: 64,
        height: 64,
    }
}
pub fn icon(p: &Painter, i: I, center: Pos2, size: f32, color: C) {
    let scale = size / 24.;
    let zero = center - vec2(size * 0.5, size * 0.5);
    let pt = |x: f32, y: f32| pos2(zero.x + scale * x, zero.y + scale * y);
    let pen = Stroke::new((1.85 * scale).max(1.15), color);
    let line = |x, y, u, v| {
        p.line_segment([pt(x, y), pt(u, v)], pen);
    };
    let path = |a: &[(i32, i32)]| {
        p.add(Shape::line(
            a.iter().map(|&(x, y)| pt(x as f32, y as f32)).collect(),
            pen,
        ));
    };
    let boxy = |x, y, w: f32, h: f32, r: f32| {
        p.rect_stroke(
            Rect::from_min_size(pt(x, y), vec2(w * scale, h * scale)),
            (r * scale).round() as u8,
            pen,
            egui::StrokeKind::Middle,
        );
    };
    let ring = |x, y, r: f32| {
        p.circle_stroke(pt(x, y), r * scale, pen);
    };
    let dot = |x, y| {
        p.circle_filled(pt(x, y), 1.62 * scale, color);
    };
    let plus = |x, y, d| {
        line(x - d, y, x + d, y);
        line(x, y - d, x, y + d);
    };
    use I::*;
    match i {
        Home => {
            for (x, y) in [(3., 3.), (14., 3.), (3., 14.), (14., 14.)] {
                boxy(x, y, 7., 7., 1.5)
            }
        }
        Map => {
            path(&[
                (3, 6),
                (9, 3),
                (15, 6),
                (21, 3),
                (21, 18),
                (15, 21),
                (9, 18),
                (3, 21),
                (3, 6),
            ]);
            line(9., 3., 9., 18.);
            line(15., 6., 15., 21.)
        }
        Assets => {
            boxy(2., 3., 20., 13., 2.);
            path(&[(8, 21), (16, 21)]);
            line(12., 16., 12., 21.)
        }
        Desktop => {
            boxy(2., 4., 20., 14., 2.);
            line(7., 21., 17., 21.)
        }
        Audit => {
            boxy(4., 4., 16., 18., 2.);
            p.rect_filled(Rect::from_two_pos(pt(8., 1.), pt(16., 6.)), 2, color);
            path(&[(8, 13), (11, 16), (16, 10)])
        }
        Report | File | New => {
            path(&[(5, 2), (14, 2), (20, 8), (20, 22), (5, 22), (5, 2)]);
            path(&[(14, 2), (14, 8), (20, 8)]);
            if i == New {
                plus(12.5, 15., 3.5)
            } else if i == Report {
                for a in [9., 12.5, 16.] {
                    line(a, 19., a, 17. - (a - 9.) * 0.8)
                }
            } else {
                line(8., 13., 17., 13.);
                line(8., 17., 14., 17.)
            }
        }
        Sheet | Columns => {
            boxy(2.5, 4., 19., 16., 2.);
            line(9., 4., 9., 20.);
            line(15., 4., 15., 20.);
            if i == Sheet {
                line(3., 9., 21., 9.);
                line(3., 14.5, 21., 14.5)
            }
        }
        Source => {
            boxy(2., 3., 20., 7., 1.5);
            boxy(2., 14., 20., 7., 1.5);
            dot(6.5, 6.6);
            dot(6.5, 17.4);
            line(10., 6.5, 18., 6.5);
            line(10., 17.5, 18., 17.5)
        }
        Plug => {
            path(&[(6, 8), (6, 13), (10, 17), (14, 17), (18, 13), (18, 8)]);
            line(3., 8., 21., 8.);
            line(9., 2., 9., 8.);
            line(15., 2., 15., 8.);
            line(12., 17., 12., 22.)
        }
        Settings => {
            ring(12., 12., 7.5);
            ring(12., 12., 3.);
            for k in 0..8 {
                let a = k as f32 * std::f32::consts::FRAC_PI_4;
                let d = vec2(a.cos(), a.sin()) * scale;
                p.line_segment(
                    [center + d * 7., center + d * 10.4],
                    Stroke::new(2.8 * scale, color),
                );
            }
        }
        Globe => {
            ring(12., 12., 9.);
            line(3., 12., 21., 12.);
            p.add(Shape::line(
                (0..=24)
                    .map(|k| {
                        let a = k as f32 * std::f32::consts::TAU / 24.;
                        pt(12. + a.cos() * 4., 12. + a.sin() * 9.)
                    })
                    .collect(),
                pen,
            ));
        }
        Router => {
            boxy(2., 13., 20., 7., 2.);
            dot(6., 16.5);
            dot(11., 16.5);
            line(18., 13., 18., 3.);
            line(6., 13., 6., 3.)
        }
        Stack | Layers => {
            path(&[(2, 7), (12, 2), (22, 7), (12, 12), (2, 7)]);
            for h in [12, 17] {
                path(&[(2, h), (12, h + 5), (22, h)])
            }
        }
        Add => plus(12., 12., 8.),
        Minus => line(4., 12., 20., 12.),
        Close => {
            line(5., 5., 19., 19.);
            line(5., 19., 19., 5.)
        }
        Check => path(&[(4, 12), (10, 18), (20, 6)]),
        Left => path(&[(15, 5), (8, 12), (15, 19)]),
        Right => path(&[(9, 5), (16, 12), (9, 19)]),
        Down => path(&[(5, 9), (12, 16), (19, 9)]),
        Up => path(&[(5, 15), (12, 8), (19, 15)]),
        More => {
            dot(5., 12.);
            dot(12., 12.);
            dot(19., 12.)
        }
        Search | ZoomIn | ZoomOut => {
            ring(10.3, 10.3, 7.2);
            line(15.6, 15.6, 21., 21.);
            if i == ZoomIn {
                plus(10.3, 10.3, 4.)
            } else if i == ZoomOut {
                line(6.3, 10.3, 14.3, 10.3)
            }
        }
        Folder => {
            path(&[(2, 5), (9, 5), (12, 8), (22, 8), (22, 20), (2, 20), (2, 5)]);
            line(2., 11., 22., 11.)
        }
        Import | Export => {
            path(&[(3, 15), (3, 20), (21, 20), (21, 15)]);
            line(12., 3., 12., 15.);
            if i == Import {
                path(&[(7, 10), (12, 15), (17, 10)])
            } else {
                path(&[(7, 8), (12, 3), (17, 8)])
            }
        }
        Save => {
            path(&[(3, 3), (16, 3), (21, 8), (21, 21), (3, 21), (3, 3)]);
            boxy(7., 13., 10., 8., 1.);
            path(&[(8, 3), (8, 8), (15, 8), (15, 3)])
        }
        Clock | History => {
            ring(12., 12., 9.);
            path(&[(12, 6), (12, 12), (16, 14)]);
            if i == History {
                path(&[(2, 4), (2, 9), (7, 9)])
            }
        }
        Refresh => {
            path(&[(2, 4), (2, 10), (8, 10)]);
            path(&[(22, 20), (22, 14), (16, 14)]);
            for a in [0., std::f32::consts::PI] {
                p.add(Shape::line(
                    (2..13)
                        .map(|k| {
                            let b = a + k as f32 * 0.235;
                            pt(12. - 9. * b.cos(), 12. - 9. * b.sin())
                        })
                        .collect(),
                    pen,
                ));
            }
        }
        Info => {
            ring(12., 12., 9.5);
            dot(12., 8.);
            line(12., 11., 12., 17.)
        }
        Warn => {
            path(&[(12, 3), (22, 20), (2, 20), (12, 3)]);
            dot(12., 16.8);
            line(12., 9., 12., 14.)
        }
        Lock => {
            boxy(4., 10., 16., 12., 2.);
            boxy(7., 2., 10., 8., 4.);
            line(12., 14., 12., 18.)
        }
        Key => {
            ring(8., 8., 5.);
            line(11.5, 11.5, 21., 21.);
            line(15., 15., 18., 12.);
            line(18., 18., 21., 15.)
        }
        Shield => {
            path(&[
                (12, 2),
                (20, 5),
                (20, 13),
                (18, 17),
                (12, 22),
                (6, 17),
                (4, 13),
                (4, 5),
                (12, 2),
            ]);
            path(&[(8, 11), (11, 14), (16, 9)])
        }
        Moon => path(&[
            (9, 3),
            (6, 5),
            (4, 8),
            (3, 12),
            (4, 16),
            (7, 19),
            (11, 21),
            (16, 20),
            (19, 18),
            (21, 14),
            (16, 15),
            (12, 13),
            (9, 9),
            (9, 3),
        ]),
        Sun => {
            ring(12., 12., 5.);
            for k in 0..8 {
                let a = k as f32 * std::f32::consts::FRAC_PI_4;
                let v = vec2(a.cos(), a.sin()) * scale;
                p.line_segment([center + v * 7.5, center + v * 10.8], pen);
            }
        }
        Task => {
            for y in [6, 12, 18] {
                path(&[(2, y), (4, y + 2), (8, y - 2)]);
                line(11., y as f32, 22., y as f32)
            }
        }
        Filter => {
            for (x, y) in [(8., 5.), (16., 12.), (10., 19.)] {
                line(2., y, x - 2., y);
                line(x + 2., y, 22., y);
                ring(x, y, 2.2)
            }
        }
        Edit => {
            path(&[(3, 21), (4, 16), (17, 3), (21, 7), (8, 20), (3, 21)]);
            line(14., 6., 18., 10.)
        }
        Back => {
            path(&[(10, 5), (3, 12), (10, 19)]);
            line(3., 12., 21., 12.)
        }
        Undo => {
            path(&[(9, 3), (3, 9), (9, 15)]);
            path(&[
                (3, 9),
                (16, 9),
                (20, 11),
                (21, 15),
                (19, 19),
                (16, 20),
                (10, 20),
            ])
        }
        Pin => {
            path(&[(9, 6), (16, 13), (17, 9), (21, 6), (18, 3), (15, 6), (9, 6)]);
            line(12., 10., 3., 19.);
            line(7., 10., 13., 16.)
        }
        Expand | Fit => {
            for (x, u) in [(3, 6), (21, -6)] {
                for (y, v) in [(3, 6), (21, -6)] {
                    path(&[(x, y + v), (x, y), (x + u, y)])
                }
            }
            if i == Fit {
                dot(12., 12.)
            }
        }
        Play => {
            p.add(Shape::convex_polygon(
                vec![pt(6., 3.5), pt(20.5, 12.), pt(6., 20.5)],
                color,
                Stroke::NONE,
            ));
        }
        Stop => {
            p.rect_filled(Rect::from_two_pos(pt(5., 5.), pt(19., 19.)), 2, color);
        }
        Menu => {
            for y in [5., 12., 19.] {
                line(3., y, 21., y)
            }
        }
        Panel => {
            boxy(2.5, 3.5, 19., 17., 2.);
            line(9., 3.5, 9., 20.5)
        }
        Link => {
            path(&[(10, 8), (14, 4), (18, 3), (21, 6), (20, 10), (16, 14)]);
            path(&[(14, 16), (10, 20), (6, 21), (3, 18), (4, 14), (8, 10)]);
            line(8., 16., 16., 8.)
        }
        Eye => {
            path(&[
                (2, 12),
                (6, 7),
                (12, 5),
                (18, 7),
                (22, 12),
                (18, 17),
                (12, 19),
                (6, 17),
                (2, 12),
            ]);
            ring(12., 12., 3.)
        }
        Copy => {
            boxy(8., 8., 13., 13., 2.);
            path(&[(5, 16), (3, 16), (3, 3), (16, 3), (16, 5)])
        }
        Calendar => {
            boxy(3., 5., 18., 16., 2.);
            line(3., 10., 21., 10.);
            line(8., 2., 8., 8.);
            line(16., 2., 16., 8.);
            dot(9., 15.)
        }
        Live => path(&[(1, 12), (6, 12), (9, 4), (14, 20), (17, 12), (23, 12)]),
        Clip => path(&[
            (8, 12),
            (16, 4),
            (20, 4),
            (21, 8),
            (9, 20),
            (5, 20),
            (2, 17),
            (2, 13),
            (12, 3),
        ]),
        Photo => {
            boxy(3., 3., 18., 18., 2.);
            ring(9., 9., 2.);
            path(&[(3, 19), (10, 13), (13, 16), (18, 10), (21, 14)])
        }
        Print => {
            boxy(3., 8., 18., 9., 2.);
            boxy(6., 2., 12., 6., 1.);
            boxy(6., 14., 12., 8., 1.);
            dot(17., 11.)
        }
        Metric => {
            line(5., 21., 5., 14.);
            line(12., 21., 12., 4.);
            line(19., 21., 19., 8.)
        }
        Trend => {
            path(&[(3, 18), (10, 11), (14, 15), (22, 6)]);
            path(&[(15, 6), (22, 6), (22, 13)])
        }
        External => {
            path(&[(10, 4), (3, 4), (3, 21), (20, 21), (20, 14)]);
            path(&[(13, 3), (21, 3), (21, 11)]);
            line(21., 3., 9., 15.)
        }
        Database => {
            boxy(4., 3., 16., 18., 5.);
            for y in [7, 13] {
                path(&[(4, y), (9, y + 2), (15, y + 2), (20, y)])
            }
        }
        Flag => {
            line(5., 2., 5., 22.);
            path(&[(5, 4), (12, 3), (19, 5), (19, 14), (12, 12), (5, 13)])
        }
        Building => {
            boxy(3., 7., 8., 14., 1.);
            boxy(11., 3., 10., 18., 1.);
            line(16., 7., 16., 17.)
        }
        Bookmark => path(&[(5, 3), (19, 3), (19, 21), (12, 16), (5, 21), (5, 3)]),
        Drag => {
            for y in [6., 12., 18.] {
                dot(9., y);
                dot(15., y)
            }
        }
        Split => {
            line(12., 5., 12., 12.);
            path(&[(5, 18), (5, 12), (19, 12), (19, 18)]);
            dot(5., 19.);
            dot(19., 19.);
            dot(12., 5.)
        }
        Trash => {
            line(2., 6., 22., 6.);
            line(8., 3., 16., 3.);
            path(&[(5, 6), (7, 21), (17, 21), (19, 6)]);
            line(12., 10., 12., 17.)
        }
    }
}
