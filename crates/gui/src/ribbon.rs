//! A ruled band with three half-turns. Evaluate each cross-section once, then
//! sample its filaments into a monochrome buffer at twice the display resolution.
use gpui::{RenderImage, Window};
use std::f32::consts::TAU;
use std::sync::Arc;

const WIDTH: usize = 876;
const HEIGHT: usize = 476;
const STEPS: usize = 180;
const THREADS: usize = 64;

#[derive(Default)]
pub(super) struct Ribbon {
    frame: Option<Arc<RenderImage>>,
    key: Option<(f32, f32)>,
    light: Vec<u8>,
}
impl Ribbon {
    pub fn frame(&mut self, time: f32, strength: f32, window: &mut Window) -> Arc<RenderImage> {
        if self.key == Some((time, strength))
            && let Some(image) = &self.frame
        {
            return image.clone();
        }
        self.light.resize(WIDTH * HEIGHT, 0);
        draw(&mut self.light, time, strength);
        let tint = (strength.clamp(0., 1.) * 0.35).clamp(0., 0.35);
        let r = (244.0 + (52.0 - 244.0) * tint).round() as u8;
        let g = (245.0 + (229.0 - 245.0) * tint).round() as u8;
        let b = (247.0 + (168.0 - 247.0) * tint).round() as u8;
        let mut pixels = Vec::with_capacity(WIDTH * HEIGHT * 4);
        for c in self.light.iter().copied() {
            pixels.extend_from_slice(&[r, g, b, c]);
        }
        let rgba = image::RgbaImage::from_raw(WIDTH as u32, HEIGHT as u32, pixels).unwrap();
        let image = Arc::new(RenderImage::new([image::Frame::new(rgba)]));
        // A running animation must not leave one atlas entry per frame.
        if let Some(old) = self.frame.replace(image.clone()) {
            let _ = window.drop_image(old);
        }
        self.key = Some((time, strength));
        image
    }
}

fn draw(light: &mut [u8], time: f32, strength: f32) {
    light.fill(0);
    let time = time + 5.;
    let phase = time * 0.55;
    let (sr, cr) = (-0.12 + 0.038 * (time * 0.71).sin()).sin_cos();
    let sx = 2.1 * (0.95 + 0.05 * strength);
    let sy = 1.62 * (0.92 + 0.08 * strength);
    let mut sections = [(0., 0., 0., 0.); STEPS + 1];
    for (i, s) in sections.iter_mut().enumerate() {
        let a = TAU * i as f32 / STEPS as f32;
        let (dy, dx) = a.sin_cos();
        let b = 1.5 * a + phase * 0.44 + 1.25;
        let (sb, cb) = b.sin_cos();
        let r = 108. + 7. * (2. * b + phase).sin() + 8. * (3. * a + phase).cos();
        let x = r * dx + 10. * (2. * a + phase).sin();
        let y = 0.538 * r * dy + 26. * (2. * a - 0.4 + phase * 0.35).sin() - 6.;
        let u = 46. * cb * dx + 12. * sb;
        let v = 0.538 * 46. * cb * dy + 37. * sb;
        *s = (
            438. + sx * (cr * x - sr * y),
            234. + sy * (sr * x + cr * y),
            sx * (cr * u - sr * v),
            sy * (sr * u + cr * v),
        );
    }
    for k in 0..THREADS {
        let h = k as f32 / (THREADS - 1) as f32;
        let v = 2. * h - 1.;
        let mut stops = [0.; 17];
        for (j, stop) in stops.iter_mut().enumerate() {
            let u = j as f32 / 16.;
            let gloss = (u * 16. + h * 4.8 - phase).cos() + 0.2 * (17. * h + 9. * u + phase).sin();
            let shine = (0.82 * gloss).max(0.).powi(3);
            *stop = (45.
                + 170. * shine
                + 34. * (1. + (u * 18. - 4. * h - phase).cos())
                + 45. * v.abs().powi(5))
            .min(255.)
                * (0.88 + 0.12 * strength);
        }
        let mut previous = None;
        for &(x, y, du, dv) in &sections {
            let x = x + du * v;
            let y = y + dv * v;
            let u = (((x - 98.) * 312. + (y - 140.) * 120.) * 8. / 111744.).clamp(0., 15.999);
            let j = u as usize;
            let intensity = stops[j] + (stops[j + 1] - stops[j]) * (u - j as f32);
            if let Some((x0, y0)) = previous {
                stroke(
                    light,
                    (x0, y0),
                    (x, y),
                    intensity,
                    0.86 + 0.39 * v.abs().powi(7),
                );
            }
            previous = Some((x, y));
        }
    }
}

// Coverage along the minor axis avoids dotted lines as a filament turns.
fn stroke(
    light: &mut [u8],
    (mut x, mut y): (f32, f32),
    (mut x1, mut y1): (f32, f32),
    value: f32,
    radius: f32,
) {
    let steep = (y1 - y).abs() > (x1 - x).abs();
    if steep {
        std::mem::swap(&mut x, &mut y);
        std::mem::swap(&mut x1, &mut y1);
    }
    if x > x1 {
        std::mem::swap(&mut x, &mut x1);
        std::mem::swap(&mut y, &mut y1);
    }
    if x1 - x < 0.0001 {
        return;
    }
    let slope = (y1 - y) / (x1 - x);
    let width = radius * (1. + slope * slope).sqrt() + 0.5;
    for i in x.ceil() as i32..x1.ceil() as i32 {
        let center = y + (i as f32 - x) * slope;
        for j in (center - width).ceil() as i32..=(center + width).floor() as i32 {
            let (col, row) = if steep {
                (j as usize, i as usize)
            } else {
                (i as usize, j as usize)
            };
            if col < WIDTH && row < HEIGHT {
                let p = &mut light[row * WIDTH + col];
                let alpha = (width - (j as f32 - center).abs()).clamp(0., 1.);
                *p = (*p as f32 + (value - *p as f32) * alpha + 0.5) as u8;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn ribbon_is_visible_and_clear_of_the_edges() {
        use super::*;
        let mut pixels = vec![0; WIDTH * HEIGHT];
        for t in [0., 1., 5., 12., 18., 24., 47.] {
            draw(&mut pixels, t, 1.);
            assert!(pixels.iter().any(|&v| v > 160));
            assert!(
                pixels[..WIDTH]
                    .iter()
                    .chain(&pixels[(HEIGHT - 1) * WIDTH..])
                    .all(|&v| v == 0)
            );
            assert!(
                pixels
                    .chunks_exact(WIDTH)
                    .all(|row| row[0] == 0 && row[WIDTH - 1] == 0)
            );
        }
    }
}
