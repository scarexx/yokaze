use std::time::Instant;

// Finite transitions use a normalized critically damped response.
// A reversal starts at the interpolated position, even between two frames.
pub struct Slide {
    from: f32,
    to: f32,
    at: Instant,
    duration: f32,
}
impl Slide {
    pub fn new(to: f32) -> Self {
        Self {
            from: to,
            to,
            at: Instant::now(),
            duration: 0.,
        }
    }
    pub fn from_to(from: f32, to: f32, seconds: f32, now: Instant) -> Self {
        Self {
            from,
            to,
            at: now,
            duration: seconds,
        }
    }
    pub fn value(&self, now: Instant) -> f32 {
        if self.duration == 0. {
            return self.to;
        }
        let t = (now.saturating_duration_since(self.at).as_secs_f32() / self.duration).min(1.);
        let response = |x: f32| 1. - (1. + 8. * x) * (-8. * x).exp();
        self.from + (self.to - self.from) * (response(t) / response(1.))
    }
    pub fn target(&mut self, to: f32, seconds: f32, now: Instant) {
        if to != self.to {
            *self = Self {
                from: self.value(now),
                to,
                at: now,
                duration: seconds,
            }
        }
    }
    pub fn step(&mut self, now: Instant, moving: bool) -> bool {
        if !moving || now.saturating_duration_since(self.at).as_secs_f32() >= self.duration {
            self.duration = 0.;
        }
        self.duration > 0.
    }
}

pub fn lerp_rgb(a: u32, b: u32, t: f32) -> u32 {
    let t = t.clamp(0.0, 1.0);
    let mix = |shift: u32| -> u32 {
        let ca = ((a >> shift) & 0xff) as f32;
        let cb = ((b >> shift) & 0xff) as f32;
        ((ca + (cb - ca) * t).round() as u32).min(255)
    };
    (mix(16) << 16) | (mix(8) << 8) | mix(0)
}

// Stretch around the current center. Vanishes at every detent, including on reversal.
pub fn stretch(position: f32, max: f32) -> f32 {
    let fraction = position.fract().abs();
    max * 4. * fraction * (1. - fraction)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    #[test]
    fn selection_stays_within_track_and_settles() {
        let start = Instant::now();
        let slide = Slide::from_to(0., 2., 0.26, start);
        let mut last = 0.;
        for ms in 0..=260 {
            let p = slide.value(start + Duration::from_millis(ms));
            let extra = stretch(p, 12.);
            assert!(p >= last && p * 130. >= extra && p * 130. + extra <= 260.);
            last = p;
        }
        assert_eq!(last, 2.);
        assert_eq!(stretch(last, 12.), 0.);
    }

    #[test]
    fn reversal_is_continuous_and_frame_rate_independent() {
        let t = Instant::now();
        let mut values = vec![];
        for fps in [60, 120] {
            let mut slide = Slide::new(0.);
            slide.target(4., 0.4, t);
            for frame in 1..fps / 5 {
                slide.step(t + Duration::from_secs_f32(frame as f32 / fps as f32), true);
            }
            let mid = t + Duration::from_millis(200);
            let v = slide.value(mid);
            slide.target(1., 0.3, mid);
            assert_eq!(v, slide.value(mid));
            values.push(v);
            assert!(!slide.step(mid, false));
            assert_eq!(slide.value(mid), 1.);
        }
        assert_eq!(values[0], values[1]);
    }
}
