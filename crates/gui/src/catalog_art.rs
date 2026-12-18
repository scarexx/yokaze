use gpui::{prelude::*, *};

pub fn hsla_from_rgb(hex: u32, alpha: f32) -> Hsla {
    let mut c: Hsla = rgb(hex).into();
    c.a = alpha.clamp(0.0, 1.0);
    c
}

/// Clean Apple Pro live throughput line graph (pure GPUI vector, scales cleanly at any DPI).
pub fn speed_sparkline(
    samples: Vec<f32>,
    active: bool,
    width: f32,
    height: f32,
) -> impl IntoElement {
    canvas(
        |_, _, _| (),
        move |b, _, w, _| {
            let x0 = f32::from(b.origin.x);
            let y0 = f32::from(b.origin.y);
            let bw = f32::from(b.size.width).max(1.0);
            let bh = f32::from(b.size.height).max(1.0);

            if !active || samples.len() < 2 {
                let mut base = PathBuilder::stroke(px(1.2));
                base.move_to(point(px(x0), px(y0 + bh - 4.0)));
                base.line_to(point(px(x0 + bw), px(y0 + bh - 4.0)));
                if let Ok(path) = base.build() {
                    w.paint_path(path, hsla_from_rgb(0xffffff, 0.10));
                }
                return;
            }

            let max_v = samples.iter().copied().fold(1.0_f32, f32::max).max(1.0);
            let pad_top = 4.0_f32;
            let pad_bot = 3.0_f32;
            let usable_h = (bh - pad_top - pad_bot).max(6.0);
            let n = samples.len();

            let pts: Vec<(f32, f32)> = samples
                .iter()
                .enumerate()
                .map(|(i, &v)| {
                    let frac_x = i as f32 / (n - 1) as f32;
                    let frac_y = (v / max_v).clamp(0.04, 1.0);
                    (
                        x0 + frac_x * (bw - 4.0),
                        y0 + pad_top + (1.0 - frac_y) * usable_h,
                    )
                })
                .collect();

            // Subtle vertical cyan wash underneath the curve
            let mut area = PathBuilder::fill();
            area.move_to(point(px(pts[0].0), px(pts[0].1)));
            for pair in pts.windows(2) {
                let (ax, ay) = pair[0];
                let (bx, by) = pair[1];
                let mid = (ax + bx) * 0.5;
                area.cubic_bezier_to(
                    point(px(bx), px(by)),
                    point(px(mid), px(ay)),
                    point(px(mid), px(by)),
                );
            }
            if let Some(&(lx, _)) = pts.last() {
                area.line_to(point(px(lx), px(y0 + bh)));
                area.line_to(point(px(pts[0].0), px(y0 + bh)));
            }
            area.close();
            if let Ok(path) = area.build() {
                w.paint_path(
                    path,
                    linear_gradient(
                        180.0,
                        linear_color_stop(hsla_from_rgb(0x5ac8fa, 0.24), 0.0),
                        linear_color_stop(hsla_from_rgb(0x5ac8fa, 0.0), 1.0),
                    ),
                );
            }

            // Crisp cyan curve stroke
            let mut stroke = PathBuilder::stroke(px(1.7));
            stroke.move_to(point(px(pts[0].0), px(pts[0].1)));
            for pair in pts.windows(2) {
                let (ax, ay) = pair[0];
                let (bx, by) = pair[1];
                let mid = (ax + bx) * 0.5;
                stroke.cubic_bezier_to(
                    point(px(bx), px(by)),
                    point(px(mid), px(ay)),
                    point(px(mid), px(by)),
                );
            }
            if let Ok(path) = stroke.build() {
                w.paint_path(path, rgb(0x5ac8fa));
            }

            // Crisp white latest-sample dot
            if let Some(&(lx, ly)) = pts.last() {
                w.paint_quad(
                    fill(
                        Bounds::new(point(px(lx - 2.5), px(ly - 2.5)), size(px(5.), px(5.))),
                        rgb(0xffffff),
                    )
                    .corner_radii(Corners::all(px(2.5))),
                );
            }
        },
    )
    .w(px(width))
    .h(px(height))
    .flex_shrink_0()
}

/// Real accurate vector country flags (`w x h`, rounded `3px`).
pub fn country_flag(iso: &str, width: f32, height: f32) -> impl IntoElement {
    let code = iso.to_ascii_uppercase();
    canvas(
        |_, _, _| (),
        move |b, _, w, _| {
            let x = f32::from(b.origin.x);
            let y = f32::from(b.origin.y);
            let rect = |rx: f32, ry: f32, rw: f32, rh: f32, col: u32| {
                fill(
                    Bounds::new(
                        point(px(x + rx * width), px(y + ry * height)),
                        size(px(rw * width), px(rh * height)),
                    ),
                    rgb(col),
                )
            };
            let horiz3 = |w: &mut Window, c1: u32, c2: u32, c3: u32| {
                w.paint_quad(rect(0., 0., 1., 1. / 3., c1));
                w.paint_quad(rect(0., 1. / 3., 1., 1. / 3., c2));
                w.paint_quad(rect(0., 2. / 3., 1., 1. / 3., c3));
            };
            let vert3 = |w: &mut Window, c1: u32, c2: u32, c3: u32| {
                w.paint_quad(rect(0., 0., 1. / 3., 1., c1));
                w.paint_quad(rect(1. / 3., 0., 1. / 3., 1., c2));
                w.paint_quad(rect(2. / 3., 0., 1. / 3., 1., c3));
            };
            let nordic = |w: &mut Window, bg: u32, cross: u32| {
                w.paint_quad(rect(0., 0., 1., 1., bg));
                w.paint_quad(rect(0.28, 0., 0.16, 1., cross));
                w.paint_quad(rect(0., 0.40, 1., 0.20, cross));
            };

            match code.as_str() {
                "DE" => horiz3(w, 0x111111, 0xdd0000, 0xffce00),
                "NL" => horiz3(w, 0xae1c28, 0xffffff, 0x21468b),
                "RU" => horiz3(w, 0xffffff, 0x0039a6, 0xd52b1e),
                "SE" => nordic(w, 0x006aa7, 0xfecc02),
                "FI" => nordic(w, 0xffffff, 0x003580),
                "NO" => {
                    nordic(w, 0xba0c2f, 0xffffff);
                    w.paint_quad(rect(0.31, 0., 0.10, 1., 0x00205b));
                    w.paint_quad(rect(0., 0.44, 1., 0.12, 0x00205b));
                }
                "FR" => vert3(w, 0x0055a4, 0xffffff, 0xef4135),
                "IT" => vert3(w, 0x009246, 0xffffff, 0xce2b37),
                "PL" => {
                    w.paint_quad(rect(0., 0., 1., 0.5, 0xffffff));
                    w.paint_quad(rect(0., 0.5, 1., 0.5, 0xdc143c));
                }
                "UA" => {
                    w.paint_quad(rect(0., 0., 1., 0.5, 0x0057b7));
                    w.paint_quad(rect(0., 0.5, 1., 0.5, 0xffd700));
                }
                "AT" => horiz3(w, 0xed2939, 0xffffff, 0xed2939),
                "EE" => horiz3(w, 0x0072ce, 0x111111, 0xffffff),
                "LV" => {
                    w.paint_quad(rect(0., 0., 1., 1., 0x9e3039));
                    w.paint_quad(rect(0., 0.40, 1., 0.20, 0xffffff));
                }
                "LT" => horiz3(w, 0xfdb913, 0x006a44, 0xc1272d),
                "ES" => {
                    w.paint_quad(rect(0., 0., 1., 1., 0xaa151b));
                    w.paint_quad(rect(0., 0.25, 1., 0.50, 0xf1bf00));
                }
                "JP" => {
                    w.paint_quad(rect(0., 0., 1., 1., 0xffffff));
                    let r = height * 0.28;
                    w.paint_quad(
                        fill(
                            Bounds::new(
                                point(px(x + width * 0.5 - r), px(y + height * 0.5 - r)),
                                size(px(r * 2.), px(r * 2.)),
                            ),
                            rgb(0xbc002d),
                        )
                        .corner_radii(Corners::all(px(r))),
                    );
                }
                "CH" => {
                    w.paint_quad(rect(0., 0., 1., 1., 0xd52b1e));
                    w.paint_quad(rect(0.42, 0.20, 0.16, 0.60, 0xffffff));
                    w.paint_quad(rect(0.28, 0.40, 0.44, 0.20, 0xffffff));
                }
                "TR" => {
                    w.paint_quad(rect(0., 0., 1., 1., 0xe30a17));
                    let r = height * 0.30;
                    w.paint_quad(
                        fill(
                            Bounds::new(
                                point(px(x + width * 0.35 - r), px(y + height * 0.5 - r)),
                                size(px(r * 2.), px(r * 2.)),
                            ),
                            rgb(0xffffff),
                        )
                        .corner_radii(Corners::all(px(r))),
                    );
                    let r2 = height * 0.23;
                    w.paint_quad(
                        fill(
                            Bounds::new(
                                point(px(x + width * 0.40 - r2), px(y + height * 0.5 - r2)),
                                size(px(r2 * 2.), px(r2 * 2.)),
                            ),
                            rgb(0xe30a17),
                        )
                        .corner_radii(Corners::all(px(r2))),
                    );
                    let star = height * 0.16;
                    w.paint_quad(
                        fill(
                            Bounds::new(
                                point(px(x + width * 0.60), px(y + height * 0.5 - star * 0.5)),
                                size(px(star), px(star)),
                            ),
                            rgb(0xffffff),
                        )
                        .corner_radii(Corners::all(px(star * 0.5))),
                    );
                }
                "US" => {
                    for i in 0..7 {
                        let col = if i % 2 == 0 { 0xb22234 } else { 0xffffff };
                        w.paint_quad(rect(0., i as f32 / 7., 1., 1. / 7. + 0.01, col));
                    }
                    w.paint_quad(rect(0., 0., 0.46, 0.55, 0x3c3b6e));
                }
                "GB" => {
                    w.paint_quad(rect(0., 0., 1., 1., 0x012169));
                    w.paint_quad(rect(0.40, 0., 0.20, 1., 0xffffff));
                    w.paint_quad(rect(0., 0.38, 1., 0.24, 0xffffff));
                    w.paint_quad(rect(0.44, 0., 0.12, 1., 0xc8102e));
                    w.paint_quad(rect(0., 0.43, 1., 0.14, 0xc8102e));
                }
                "CA" => {
                    w.paint_quad(rect(0., 0., 0.25, 1., 0xd80621));
                    w.paint_quad(rect(0.25, 0., 0.50, 1., 0xffffff));
                    w.paint_quad(rect(0.75, 0., 0.25, 1., 0xd80621));
                    w.paint_quad(rect(0.43, 0.30, 0.14, 0.40, 0xd80621));
                }
                "KZ" => {
                    w.paint_quad(rect(0., 0., 1., 1., 0x00afca));
                    let r = height * 0.24;
                    w.paint_quad(
                        fill(
                            Bounds::new(
                                point(px(x + width * 0.5 - r), px(y + height * 0.5 - r)),
                                size(px(r * 2.), px(r * 2.)),
                            ),
                            rgb(0xfec50c),
                        )
                        .corner_radii(Corners::all(px(r))),
                    );
                }
                "SG" => {
                    w.paint_quad(rect(0., 0., 1., 0.5, 0xef3340));
                    w.paint_quad(rect(0., 0.5, 1., 0.5, 0xffffff));
                    let r = height * 0.17;
                    w.paint_quad(
                        fill(
                            Bounds::new(
                                point(px(x + width * 0.25 - r), px(y + height * 0.25 - r)),
                                size(px(r * 2.), px(r * 2.)),
                            ),
                            rgb(0xffffff),
                        )
                        .corner_radii(Corners::all(px(r))),
                    );
                }
                "CZ" => {
                    w.paint_quad(rect(0., 0., 1., 0.5, 0xffffff));
                    w.paint_quad(rect(0., 0.5, 1., 0.5, 0xd7141a));
                    let mut tri = PathBuilder::fill();
                    tri.move_to(point(px(x), px(y)));
                    tri.line_to(point(px(x + width * 0.48), px(y + height * 0.5)));
                    tri.line_to(point(px(x), px(y + height)));
                    tri.close();
                    if let Ok(path) = tri.build() {
                        w.paint_path(path, rgb(0x11457e));
                    }
                }
                "KR" => {
                    w.paint_quad(rect(0., 0., 1., 1., 0xffffff));
                    let r = height * 0.26;
                    w.paint_quad(
                        fill(
                            Bounds::new(
                                point(px(x + width * 0.5 - r), px(y + height * 0.5 - r)),
                                size(px(r * 2.), px(r)),
                            ),
                            rgb(0xcd2e3a),
                        )
                        .corner_radii(Corners {
                            top_left: px(r),
                            top_right: px(r),
                            bottom_left: px(0.),
                            bottom_right: px(0.),
                        }),
                    );
                    w.paint_quad(
                        fill(
                            Bounds::new(
                                point(px(x + width * 0.5 - r), px(y + height * 0.5)),
                                size(px(r * 2.), px(r)),
                            ),
                            rgb(0x0047a0),
                        )
                        .corner_radii(Corners {
                            top_left: px(0.),
                            top_right: px(0.),
                            bottom_left: px(r),
                            bottom_right: px(r),
                        }),
                    );
                }
                "HK" => {
                    w.paint_quad(rect(0., 0., 1., 1., 0xde2910));
                    let r = height * 0.22;
                    w.paint_quad(
                        fill(
                            Bounds::new(
                                point(px(x + width * 0.5 - r), px(y + height * 0.5 - r)),
                                size(px(r * 2.), px(r * 2.)),
                            ),
                            rgb(0xffffff),
                        )
                        .corner_radii(Corners::all(px(r))),
                    );
                }
                _ => {
                    w.paint_quad(rect(0., 0., 1., 1., 0x1c1c21));
                    let r = height * 0.26;
                    w.paint_quad(
                        fill(
                            Bounds::new(
                                point(px(x + width * 0.5 - r), px(y + height * 0.5 - r)),
                                size(px(r * 2.), px(r * 2.)),
                            ),
                            rgb(0x8e8e93),
                        )
                        .corner_radii(Corners::all(px(r))),
                    );
                }
            }
        },
    )
    .w(px(width))
    .h(px(height))
    .rounded(px(3.))
    .overflow_hidden()
    .flex_shrink_0()
}
