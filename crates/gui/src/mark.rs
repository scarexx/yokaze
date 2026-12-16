// Pure-Rust 4x4 supersampled rasterizer for the Yokaze cat-spirit mascot icon
// (shared by `build.rs` for the embedded Windows `.ico` and `tray.rs` for the system tray).

const HEAD_POLY: &[(f32, f32)] = &[
    (20.5, 4.8),
    (18.2, 6.0),
    (16.5, 8.8),
    (12.6, 18.8),
    (9.2, 20.6),
    (7.3, 23.0),
    (6.8, 26.2),
    (6.8, 41.8),
    (7.6, 45.6),
    (9.8, 48.0),
    (12.2, 49.4),
    (29.2, 57.2),
    (32.5, 58.4),
    (36.2, 58.2),
    (39.8, 56.6),
    (52.8, 49.2),
    (55.8, 47.0),
    (57.2, 44.0),
    (57.2, 41.2),
    (57.2, 27.6),
    (56.7, 24.6),
    (55.2, 22.6),
    (56.6, 11.8),
    (56.0, 9.7),
    (53.8, 10.0),
    (44.8, 15.2),
    (39.0, 13.5),
    (33.0, 12.5),
    (27.2, 12.2),
    (22.8, 6.4),
];

const W_MOUTH: &[(f32, f32)] = &[
    (15.2, 44.4),
    (17.6, 49.2),
    (20.3, 45.4),
    (23.0, 50.7),
    (25.8, 46.8),
];

fn point_in_poly(u: f32, v: f32, poly: &[(f32, f32)]) -> bool {
    let mut inside = false;
    let mut j = poly.len() - 1;
    for i in 0..poly.len() {
        let (xi, yi) = poly[i];
        let (xj, yj) = poly[j];
        if ((yi > v) != (yj > v)) && (u < (xj - xi) * (v - yi) / (yj - yi) + xi) {
            inside = !inside;
        }
        j = i;
    }
    inside
}

fn dist_sq_to_segment(px: f32, py: f32, ax: f32, ay: f32, bx: f32, by: f32) -> f32 {
    let dx = bx - ax;
    let dy = by - ay;
    let len_sq = dx * dx + dy * dy;
    let t = if len_sq > 1e-6 {
        ((px - ax) * dx + (py - ay) * dy) / len_sq
    } else {
        0.0
    }
    .clamp(0.0, 1.0);
    let cx = ax + t * dx;
    let cy = ay + t * dy;
    (px - cx) * (px - cx) + (py - cy) * (py - cy)
}

fn min_dist_to_poly_edges(u: f32, v: f32, poly: &[(f32, f32)]) -> f32 {
    let mut best = f32::MAX;
    for i in 0..poly.len() {
        let (ax, ay) = poly[i];
        let (bx, by) = poly[(i + 1) % poly.len()];
        let d = dist_sq_to_segment(u, v, ax, ay, bx, by);
        if d < best {
            best = d;
        }
    }
    best.sqrt()
}

fn in_squircle(x: f32, y: f32, r: f32) -> Option<f32> {
    let qx = (x - 32.0).abs() - (32.0 - r);
    let qy = (y - 32.0).abs() - (32.0 - r);
    let out_x = qx.max(0.0);
    let out_y = qy.max(0.0);
    let sdf = (out_x * out_x + out_y * out_y).sqrt() + qx.max(qy).min(0.0) - r;
    (sdf <= 0.0).then_some(-sdf)
}

fn sample_pixel(x: f32, y: f32) -> [u8; 4] {
    let Some(edge_depth) = in_squircle(x, y, 15.0) else {
        return [0, 0, 0, 0];
    };

    // Transform from 64x64 squircle space into mascot head 64x64 space
    let mx = (x - 8.6) / 0.735;
    let my = (y - 8.8) / 0.735;

    let inside_head = point_in_poly(mx, my, HEAD_POLY);
    let edge_dist = min_dist_to_poly_edges(mx, my, HEAD_POLY);

    if inside_head {
        // Left eye & Right eye ellipses
        let lx = (mx - 13.3) / 4.25;
        let ly = (my - 35.6) / 8.0;
        let rx = (mx - 31.0) / 5.75;
        let ry = (my - 39.5) / 8.9;
        if lx * lx + ly * ly <= 1.0 || rx * rx + ry * ry <= 1.0 {
            return [11, 11, 15, 255];
        }
        // W zig-zag mouth
        for pair in W_MOUTH.windows(2) {
            let (ax, ay) = pair[0];
            let (bx, by) = pair[1];
            if dist_sq_to_segment(mx, my, ax, ay, bx, by) <= 1.65 * 1.65 {
                return [11, 11, 15, 255];
            }
        }
        // Soft 3D white -> lavender cheek shading
        let shade = ((mx * 0.55 + my * 0.45) / 64.0).clamp(0.0, 1.0);
        let right_plane = if mx > 43.5 - (my - 15.0) * 0.18 {
            10.0
        } else {
            0.0
        };
        let r = (255.0 - shade * 28.0 - right_plane).round() as u8;
        let g = (255.0 - shade * 32.0 - right_plane).round() as u8;
        let b = (255.0 - shade * 12.0 - right_plane * 0.4).round() as u8;
        return [r, g, b, 255];
    }

    // Bold dark sticker outline around mascot
    if edge_dist <= 3.7 {
        return [9, 9, 12, 255];
    }

    // Subtle rim highlight on dark obsidian squircle
    if edge_depth <= 1.25 {
        let rim = (68.0 - (y / 64.0) * 34.0).round() as u8;
        return [rim, rim, rim.saturating_add(8), 255];
    }

    let bg = (34.0 - (y / 64.0) * 16.0).round() as u8;
    [bg, bg, bg.saturating_add(4), 255]
}

pub fn icon(n: usize) -> Vec<u8> {
    let mut rgba = Vec::with_capacity(n * n * 4);
    let inv = 64.0 / n as f32;
    for y in 0..n {
        for x in 0..n {
            let mut acc = [0u32; 4];
            for sy in 0..4 {
                for sx in 0..4 {
                    let u = (x as f32 + (sx as f32 + 0.5) * 0.25) * inv;
                    let v = (y as f32 + (sy as f32 + 0.5) * 0.25) * inv;
                    let px = sample_pixel(u, v);
                    acc[0] += u32::from(px[0]) * u32::from(px[3]);
                    acc[1] += u32::from(px[1]) * u32::from(px[3]);
                    acc[2] += u32::from(px[2]) * u32::from(px[3]);
                    acc[3] += u32::from(px[3]);
                }
            }
            let a = (acc[3] + 8) / 16;
            if a == 0 {
                rgba.extend([0, 0, 0, 0]);
            } else {
                let r = ((acc[0] + acc[3] / 2) / acc[3]).min(255) as u8;
                let g = ((acc[1] + acc[3] / 2) / acc[3]).min(255) as u8;
                let b = ((acc[2] + acc[3] / 2) / acc[3]).min(255) as u8;
                rgba.extend([r, g, b, a as u8]);
            }
        }
    }
    rgba
}
