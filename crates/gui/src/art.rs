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
                (n * 0.075).clamp(1.15, 1.75)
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
                4 => {
                    line(&ring(6., 5., 2.6));
                    line(&ring(6., 19., 2.6));
                    line(&ring(18., 5., 2.6));
                    line(&[(6., 8.), (6., 16.)]);
                    line(&[(6., 15.), (8., 13.), (15., 13.), (18., 10.), (18., 8.)])
                }
                5 => {
                    for (x, h) in [(3., 5.), (7.5, 12.), (12., 20.), (16.5, 14.), (21., 7.)] {
                        line(&[(x, 12. - h / 2.), (x, 12. + h / 2.)])
                    }
                }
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
                7 => {
                    line(&[(2., 4.), (22., 4.), (22., 20.), (2., 20.), (2., 4.)]);
                    line(&[(6., 9.), (9., 12.), (6., 15.)]);
                    line(&[(12., 15.), (17., 15.)])
                }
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
                9 => line(&[(9., 5.), (16., 12.), (9., 19.)]),
                10 => {
                    line(&ring(10., 10., 7.));
                    line(&[(15., 15.), (21., 21.)])
                }
                11 => {
                    line(&[(4., 12.), (20., 12.)]);
                    line(&[(12., 4.), (12., 20.)])
                }
                12 => line(&[(4., 12.), (10., 18.), (20., 6.)]),
                13 | 14 => {
                    let (a, b, c) = if id == 13 {
                        (3.0, 20., 13.)
                    } else {
                        (21., 4., 11.)
                    };
                    line(&[(12., a), (12., b)]);
                    line(&[(5., c), (12., b), (19., c)])
                }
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
                17 => {
                    for (x, h) in [(3., 4.), (9., 8.), (15., 12.), (21., 16.)] {
                        line(&[(x, 20.), (x, 20. - h)])
                    }
                }
                18 => line(&[(5., 9.), (12., 16.), (19., 9.)]),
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

pub fn logo() -> Arc<RenderImage> {
    let frame = image::RgbaImage::from_raw(128, 128, crate::mark::icon(128)).unwrap();
    Arc::new(RenderImage::new([image::Frame::new(frame)]))
}
pub fn signal(t: f32) -> impl IntoElement {
    canvas(
        |_, _, _| (),
        move |b, _, w, _| {
            for i in -5..=5 {
                let x = i as f32 / 5.5;
                let h = (1. - x * x).sqrt() * 11.;
                let y = (t * 7. + x * 3.).sin() * (h - 2.);
                for (a, z, c) in [(-h, h, 0x535353), (y - 1.8, y + 1.8, 0xffffff)] {
                    let mut p = PathBuilder::stroke(px(1.25));
                    p.move_to(b.center() + point(px(x * 11.), px(a)));
                    p.line_to(b.center() + point(px(x * 11.), px(z)));
                    if let Ok(path) = p.build() {
                        w.paint_path(path, rgb(c))
                    }
                }
            }
        },
    )
    .size(px(24.))
    .flex_shrink_0()
}

pub fn chart(history: Vec<(u64, u64)>, tx: bool) -> impl IntoElement {
    canvas(
        |_, _, _| (),
        move |b, _, w, _| {
            let peak = history
                .iter()
                .map(|&(a, z)| if tx { z } else { a })
                .max()
                .unwrap_or(1)
                .max(1) as f32;
            let mut p = PathBuilder::stroke(px(1.3));
            for (i, &(a, z)) in history.iter().rev().enumerate() {
                let value = if tx { z } else { a };
                let v = b.origin
                    + point(
                        b.size.width * (1. - i as f32 / 59.),
                        b.size.height * (0.92 - 0.84 * value as f32 / peak),
                    );
                if i == 0 { p.move_to(v) } else { p.line_to(v) }
            }
            if history.len() > 1
                && let Ok(path) = p.build()
            {
                w.paint_path(path, rgb(0xdcdce0))
            }
        },
    )
    .h(px(32.))
    .w(px(92.))
    .flex_shrink_0()
}

pub fn flag(colors: [u32; 3]) -> impl IntoElement {
    canvas(
        |_, _, _| (),
        move |b, _, w, _| {
            let r = f32::from(b.size.width) * 0.5;
            let mut stripes = [(); 3].map(|_| PathBuilder::stroke(px(1.05)));
            for i in 0..38 {
                let y = i as f32 - 18.5;
                let x = (r * r - y * y).max(0.).sqrt();
                let p = &mut stripes[i * 3 / 38];
                p.move_to(b.center() + point(px(-x), px(y)));
                p.line_to(b.center() + point(px(x), px(y)));
            }
            for (p, c) in stripes.into_iter().zip(colors) {
                if let Ok(path) = p.build() {
                    w.paint_path(path, rgb(c))
                }
            }
        },
    )
    .size(px(38.))
}
