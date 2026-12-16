use gpui::{prelude::*, *};
use std::f32::consts::TAU;
use std::sync::Arc;

pub fn icon(id: usize, n: f32, color: u32) -> impl IntoElement {
    canvas(
        |_, _, _| (),
        move |b, _, w, _| {
            let mut p = PathBuilder::stroke(px(if id == 17 {
                2.1
            } else {
                (n * 0.075).clamp(1.2, 1.8)
            }));
            let mut line = |pts: &[(f32, f32)]| {
                for (j, &(x, y)) in pts.iter().enumerate() {
                    let a = b.origin + point(px(n * x / 24.), px(n * y / 24.));
                    if j == 0 { p.move_to(a) } else { p.line_to(a) }
                }
            };
            let ring = |x: f32, y: f32, r: f32| {
                (0..=32)
                    .map(|k| {
                        let a = k as f32 * TAU / 32.;
                        (x + r * a.cos(), y + r * a.sin())
                    })
                    .collect::<Vec<_>>()
            };
            match id {
                // 1: Overview grid
                1 => {
                    for x in [3., 14.] {
                        for y in [3., 14.] {
                            line(&[
                                (x, y + 1.),
                                (x + 1., y),
                                (x + 6., y),
                                (x + 7., y + 1.),
                                (x + 7., y + 6.),
                                (x + 6., y + 7.),
                                (x + 1., y + 7.),
                                (x, y + 6.),
                                (x, y + 1.),
                            ])
                        }
                    }
                }
                // 2: Servers stack
                2 => {
                    for y in [3., 14.] {
                        line(&[
                            (2., y + 2.),
                            (4., y),
                            (20., y),
                            (22., y + 2.),
                            (22., y + 5.),
                            (20., y + 7.),
                            (4., y + 7.),
                            (2., y + 5.),
                            (2., y + 2.),
                        ]);
                        line(&[(5., y + 3.5), (8., y + 3.5)])
                    }
                }
                // 3: Profile document
                3 => {
                    line(&[
                        (6., 3.),
                        (15., 3.),
                        (20., 8.),
                        (20., 20.),
                        (19., 21.),
                        (5., 21.),
                        (4., 20.),
                        (4., 4.),
                        (6., 3.),
                    ]);
                    line(&[(14., 3.), (14., 9.), (20., 9.)]);
                    line(&[(8., 13.), (16., 13.)]);
                    line(&[(8., 17.), (14., 17.)])
                }
                // 4: Routing fork
                4 => {
                    line(&ring(6., 5., 2.6));
                    line(&ring(6., 19., 2.6));
                    line(&ring(18., 5., 2.6));
                    line(&[(6., 8.), (6., 16.)]);
                    line(&[(6., 15.), (8., 13.), (15., 13.), (18., 10.), (18., 8.)])
                }
                // 5: Live connections waveform
                5 => {
                    for (x, h) in [(3., 5.), (7.5, 12.), (12., 20.), (16.5, 14.), (21., 7.)] {
                        line(&[(x, 12. - h / 2.), (x, 12. + h / 2.)])
                    }
                }
                // 6: Settings gear
                6 => {
                    line(&ring(12., 12., 3.4));
                    line(
                        &(0..=48)
                            .map(|k| {
                                let a = k as f32 * TAU / 48.;
                                let r = if matches!(k % 6, 1..=3) { 10.3 } else { 8. };
                                (12. + r * a.cos(), 12. + r * a.sin())
                            })
                            .collect::<Vec<_>>(),
                    )
                }
                // 7: Diagnostics terminal
                7 => {
                    line(&[(2., 4.), (22., 4.), (22., 20.), (2., 20.), (2., 4.)]);
                    line(&[(6., 9.), (9., 12.), (6., 15.)]);
                    line(&[(12., 15.), (17., 15.)])
                }
                // 8: Shield
                8 => line(&[
                    (12., 2.),
                    (21., 6.),
                    (20., 14.),
                    (17., 19.),
                    (12., 22.),
                    (7., 19.),
                    (4., 14.),
                    (3., 6.),
                    (12., 2.),
                ]),
                // 9: Chevron right
                9 => line(&[(9., 5.), (16., 12.), (9., 19.)]),
                // 10: Search loupe
                10 => {
                    line(&ring(10., 10., 7.));
                    line(&[(15., 15.), (21., 21.)])
                }
                // 11: Plus
                11 => {
                    line(&[(4., 12.), (20., 12.)]);
                    line(&[(12., 4.), (12., 20.)])
                }
                // 12: Checkmark
                12 => line(&[(4., 12.), (10., 18.), (20., 6.)]),
                // 13: Download arrow, 14: Upload arrow
                13 | 14 => {
                    let (a, b, c) = if id == 13 {
                        (3.0, 20., 13.)
                    } else {
                        (21., 4., 11.)
                    };
                    line(&[(12., a), (12., b)]);
                    line(&[(5., c), (12., b), (19., c)])
                }
                // 15: Error cross
                15 => {
                    line(&[(6., 6.), (18., 18.)]);
                    line(&[(6., 18.), (18., 6.)])
                }
                // 16: Power
                16 => {
                    let a = (0..=48)
                        .map(|i| {
                            let a = 0.65 + (TAU - 1.3) * i as f32 / 48.;
                            (12. + 9. * a.sin(), 12. - 9. * a.cos())
                        })
                        .collect::<Vec<_>>();
                    line(&a);
                    line(&[(12., 1.5), (12., 12.)])
                }
                // 17: Signal bars
                17 => {
                    for (x, h) in [(3., 4.), (9., 8.), (15., 12.), (21., 16.)] {
                        line(&[(x, 20.), (x, 20. - h)])
                    }
                }
                // 18: Chevron down
                18 => line(&[(5., 9.), (12., 16.), (19., 9.)]),
                // 19: Globe
                19 => {
                    line(&ring(12., 12., 9.5));
                    line(&[(2.5, 12.), (21.5, 12.)]);
                    line(
                        &(0..=32)
                            .map(|i| {
                                let a = TAU * i as f32 / 32.;
                                (12. + 4. * a.cos(), 12. + 9.5 * a.sin())
                            })
                            .collect::<Vec<_>>(),
                    )
                }
                // 20: Ping lightning
                20 => line(&[
                    (13., 2.),
                    (4., 14.),
                    (12., 14.),
                    (11., 22.),
                    (20., 10.),
                    (12., 10.),
                    (13., 2.),
                ]),
                // 21: Sort arrows
                21 => {
                    line(&[(7., 19.), (7., 5.)]);
                    line(&[(3.5, 8.5), (7., 5.), (10.5, 8.5)]);
                    line(&[(17., 5.), (17., 19.)]);
                    line(&[(13.5, 15.5), (17., 19.), (20.5, 15.5)])
                }
                // 23: Window minimize
                23 => line(&[(6., 12.), (18., 12.)]),
                // 24: Window maximize
                24 => line(&[(6., 6.), (18., 6.), (18., 18.), (6., 18.), (6., 6.)]),
                // 25: Window restore
                25 => {
                    line(&[(5., 9.), (15., 9.), (15., 19.), (5., 19.), (5., 9.)]);
                    line(&[(9., 9.), (9., 5.), (19., 5.), (19., 15.), (15., 15.)])
                }
                // 26: Window close
                26 => {
                    line(&[(6., 6.), (18., 18.)]);
                    line(&[(6., 18.), (18., 6.)])
                }
                // 28: Clipboard
                28 => {
                    line(&[(8., 3.), (16., 3.), (16., 6.5), (8., 6.5), (8., 3.)]);
                    line(&[
                        (8., 5.),
                        (5., 5.),
                        (4., 6.),
                        (4., 20.),
                        (5., 21.),
                        (19., 21.),
                        (20., 20.),
                        (20., 6.),
                        (19., 5.),
                        (16., 5.),
                    ]);
                    line(&[(8., 11.5), (16., 11.5)]);
                    line(&[(8., 15.5), (14., 15.5)])
                }
                // 29: Mode / Tunnel layers
                29 => {
                    line(&[(12., 3.), (21., 7.5), (12., 12.), (3., 7.5), (12., 3.)]);
                    line(&[(3., 12.5), (12., 17.), (21., 12.5)]);
                    line(&[(3., 17.), (12., 21.5), (21., 17.)])
                }
                // 30: Right arrow (pipeline connector)
                30 => {
                    line(&[(3., 12.), (20., 12.)]);
                    line(&[(14.5, 6.5), (20., 12.), (14.5, 17.5)])
                }
                // 31: Warning triangle
                31 => {
                    line(&[(12., 3.), (21.5, 20.), (2.5, 20.), (12., 3.)]);
                    line(&[(12., 9.5), (12., 14.5)]);
                    line(&[(12., 17.), (12., 17.6)])
                }
                // 32: Reject / block circle with slash
                32 => {
                    line(&ring(12., 12., 9.));
                    line(&[(6., 6.), (18., 18.)])
                }
                // 33: Home house (clean consumer nav)
                33 => {
                    line(&[
                        (3.5, 10.5),
                        (12., 3.5),
                        (20.5, 10.5),
                        (20.5, 20.),
                        (19.5, 21.),
                        (4.5, 21.),
                        (3.5, 20.),
                        (3.5, 10.5),
                    ]);
                    line(&[(9.5, 21.), (9.5, 14.5), (14.5, 14.5), (14.5, 21.)])
                }
                // 34: Services 2x2 rounded tiles
                34 => {
                    for x in [3.5, 13.5] {
                        for y in [3.5, 13.5] {
                            line(&[
                                (x, y + 1.5),
                                (x + 1.5, y),
                                (x + 5.5, y),
                                (x + 7., y + 1.5),
                                (x + 7., y + 5.5),
                                (x + 5.5, y + 7.),
                                (x + 1.5, y + 7.),
                                (x, y + 5.5),
                                (x, y + 1.5),
                            ])
                        }
                    }
                }
                // 35: Bell notification
                35 => {
                    line(&[
                        (6., 16.),
                        (6., 10.5),
                        (7.5, 6.5),
                        (12., 4.5),
                        (16.5, 6.5),
                        (18., 10.5),
                        (18., 16.),
                        (20., 18.),
                        (4., 18.),
                        (6., 16.),
                    ]);
                    line(&[(10., 20.5), (12., 21.5), (14., 20.5)])
                }
                // 36: Profile user
                36 => {
                    line(&ring(12., 8., 3.8));
                    line(&[
                        (5., 20.5),
                        (6.5, 16.5),
                        (12., 15.),
                        (17.5, 16.5),
                        (19., 20.5),
                    ])
                }
                // 37: Play triangle (optically shifted +1.5px toward tip per better-ui)
                37 => line(&[(8.5, 5.), (19.5, 12.), (8.5, 19.), (8.5, 5.)]),
                // 38: Pencil edit
                38 => {
                    line(&[
                        (4., 20.),
                        (5.5, 14.5),
                        (16., 4.),
                        (20., 8.),
                        (9.5, 18.5),
                        (4., 20.),
                    ]);
                    line(&[(13.5, 6.5), (17.5, 10.5)])
                }
                // 39: Sliders / route settings
                39 => {
                    line(&[(4., 7.), (20., 7.)]);
                    line(&[(4., 17.), (20., 17.)]);
                    line(&ring(9., 7., 2.2));
                    line(&ring(15., 17., 2.2))
                }
                // 40: Help circle
                40 => {
                    line(&ring(12., 12., 9.5));
                    line(&[
                        (9.2, 9.2),
                        (10.5, 7.2),
                        (13.5, 7.2),
                        (14.8, 9.0),
                        (12., 11.5),
                        (12., 13.5),
                    ]);
                    line(&[(12., 16.5), (12., 17.2)])
                }
                // 41: Copy squares
                41 => {
                    line(&[(9., 9.), (20., 9.), (20., 20.), (9., 20.), (9., 9.)]);
                    line(&[(15., 9.), (15., 4.5), (4.5, 4.5), (4.5, 15.), (9., 15.)])
                }
                // 42: Padlock (small)
                42 => {
                    line(&[(6., 11.), (18., 11.), (18., 20.5), (6., 20.5), (6., 11.)]);
                    line(&[
                        (8.5, 11.),
                        (8.5, 7.5),
                        (10., 5.),
                        (14., 5.),
                        (15.5, 7.5),
                        (15.5, 11.),
                    ])
                }
                // 43: Reset circular arrow
                43 => {
                    let arc = (0..=28)
                        .map(|i| {
                            let a = 0.6 + (TAU - 1.3) * i as f32 / 28.;
                            (12. + 7.5 * a.cos(), 12. + 7.5 * a.sin())
                        })
                        .collect::<Vec<_>>();
                    line(&arc);
                    line(&[(16., 4.5), (19.5, 7.5), (15.5, 9.5)])
                }
                // 44: Laptop / local device
                44 => {
                    line(&[(4.5, 6.), (19.5, 6.), (19.5, 16.), (4.5, 16.), (4.5, 6.)]);
                    line(&[(2.5, 19.), (21.5, 19.)])
                }
                // 45: yokaze geometric ring-slash brand emblem
                45 => {
                    line(&ring(12., 12., 7.6));
                    line(&[(5., 19.), (19., 5.)])
                }
                // 46: yokaze night-wind glyph (for Welcome)
                46 => {
                    line(&[(4., 9.), (15.5, 9.), (18., 7.5), (16.5, 5.5)]);
                    line(&[(3., 13.), (18.5, 13.), (20.5, 11.5), (19., 9.5)]);
                    line(&[(6., 17.), (14.5, 17.), (16.5, 18.5), (15., 20.)])
                }
                // 47: Folder outline (game libraries / directory rules)
                47 => line(&[
                    (3., 7.5),
                    (3., 5.8),
                    (4.5, 4.5),
                    (9.5, 4.5),
                    (11.5, 7.),
                    (19.5, 7.),
                    (21., 8.5),
                    (21., 18.5),
                    (19.5, 20.),
                    (4.5, 20.),
                    (3., 18.5),
                    (3., 7.5),
                ]),
                // 48: Gamepad controller (game proxy groups)
                48 => {
                    line(&[
                        (6.5, 7.),
                        (17.5, 7.),
                        (20.5, 9.5),
                        (21.5, 16.),
                        (19.5, 18.),
                        (16.5, 17.5),
                        (14.5, 14.5),
                        (9.5, 14.5),
                        (7.5, 17.5),
                        (4.5, 18.),
                        (2.5, 16.),
                        (3.5, 9.5),
                        (6.5, 7.),
                    ]);
                    line(&[(6.5, 11.), (10.5, 11.)]);
                    line(&[(8.5, 9.), (8.5, 13.)]);
                    line(&[(16., 10.), (16.5, 10.)]);
                    line(&[(18., 12.), (18.5, 12.)]);
                }
                49 => {
                    line(&[(3., 4.), (21., 4.), (21., 20.), (3., 20.), (3., 4.)]);
                    line(&[(9., 4.), (9., 20.)]);
                }
                _ => {
                    line(&[(5., 5.), (19., 19.)]);
                    line(&[(5., 19.), (19., 5.)])
                }
            }
            if let Ok(path) = p.build() {
                w.paint_path(path, rgb(color))
            }
        },
    )
    .size(px(n))
    .flex_shrink_0()
}

#[allow(dead_code)]
pub fn logo() -> Arc<RenderImage> {
    let frame = image::RgbaImage::from_raw(128, 128, crate::mark::icon(128)).unwrap();
    Arc::new(RenderImage::new([image::Frame::new(frame)]))
}

/// Twin tapered strokes follow the mark while connecting. On confirmation
/// they open into a single fading outline. The canvas never affects layout.
pub fn connection_trails(seconds: f32, confirmed: Option<f32>) -> impl IntoElement {
    canvas(
        |_, _, _| (),
        move |bounds, _, window, _| {
            let progress = confirmed.unwrap_or(0.);
            let radius =
                f32::from(bounds.size.width) * 0.5 + 6. + 9. * (1. - (1. - progress).powi(3));
            let at = |angle: f32| {
                let (y, x) = angle.sin_cos();
                let scale = radius / (x.powi(4) + y.powi(4)).sqrt().sqrt();
                bounds.center() + point(px(x * scale), px(y * scale))
            };
            let phase = (seconds % 1.6) * TAU / 1.6;
            for (shift, tint) in [(0., crate::LAVENDER), (TAU * 0.5, crate::WARM)] {
                let span =
                    (1.84 + 0.42 * (phase * 2.).sin()) * (1. - progress) + TAU * 0.5 * progress;
                for i in 0..16 {
                    let t = (i + 1) as f32 / 16.;
                    let brightness = t + (1. - t) * progress;
                    let mut path = PathBuilder::stroke(px(0.7 + 1.8 * brightness));
                    for j in 0..=4 {
                        let f = (4 * i + j) as f32 / 64.;
                        let pos = at(phase + shift - span * (1. - f));
                        if j == 0 {
                            path.move_to(pos);
                        } else {
                            path.line_to(pos);
                        }
                    }
                    if let Ok(path) = path.build() {
                        let color = if confirmed.is_some() {
                            crate::GREEN
                        } else {
                            tint
                        };
                        window.paint_path(
                            path,
                            crate::catalog_art::hsla_from_rgb(color, brightness * (1. - progress)),
                        );
                    }
                }
            }
        },
    )
    .absolute()
    .inset_0()
}

pub fn signal(t: f32) -> impl IntoElement {
    canvas(
        |_, _, _| (),
        move |b, _, w, _| {
            for i in -5..=5 {
                let x = i as f32 / 5.5;
                let h = (1. - x * x).sqrt() * 10.;
                let y = (t * 7. + x * 3.).sin() * (h - 2.);
                for (a, z, c) in [(-h, h, crate::BORDER_CTRL), (y - 1.8, y + 1.8, crate::FG)] {
                    let mut p = PathBuilder::stroke(px(1.25));
                    p.move_to(b.center() + point(px(x * 10.), px(a)));
                    p.line_to(b.center() + point(px(x * 10.), px(z)));
                    if let Ok(path) = p.build() {
                        w.paint_path(path, rgb(c))
                    }
                }
            }
        },
    )
    .size(px(22.))
    .flex_shrink_0()
}

#[allow(dead_code)]
pub fn region_badge(code: &str, active: bool) -> Div {
    let (bg, border, fg) = if active {
        (crate::SUCCESS_BG, crate::SUCCESS_BORDER, crate::GREEN)
    } else {
        (crate::PANEL_HI, crate::BORDER_CTRL, crate::PEARL)
    };
    div()
        .w(px(30.))
        .h(px(22.))
        .rounded(px(6.))
        .bg(rgb(bg))
        .border_1()
        .border_color(rgb(border))
        .flex()
        .items_center()
        .justify_center()
        .flex_shrink_0()
        .child(
            div()
                .font_family("Consolas")
                .text_size(px(12.))
                .line_height(px(14.))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(rgb(fg))
                .child(code.to_owned()),
        )
}

#[allow(dead_code)]
pub fn latency_bars(delay_ms: Option<u64>) -> impl IntoElement {
    canvas(
        |_, _, _| (),
        move |b, _, w, _| {
            let (bars, active_color) = match delay_ms {
                Some(ms) if ms < 80 => (4usize, crate::GREEN),
                Some(ms) if ms < 180 => (3, crate::WARM),
                Some(ms) if ms < 320 => (2, crate::WARM),
                Some(_) => (1, crate::CORAL),
                None => (0, crate::LINE),
            };
            let base_x = f32::from(b.origin.x);
            let bottom_y = f32::from(b.origin.y + b.size.height);
            for i in 0..4 {
                let h = 3.5 + i as f32 * 2.2;
                let x = base_x + i as f32 * 3.5;
                let col = if i < bars { active_color } else { crate::LINE };
                w.paint_quad(fill(
                    Bounds::new(point(px(x), px(bottom_y - h)), size(px(2.2), px(h))),
                    rgb(col),
                ));
            }
        },
    )
    .w(px(14.))
    .h(px(12.))
    .flex_shrink_0()
}
