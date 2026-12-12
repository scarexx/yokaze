use std::time::Instant;

// All finite transitions sample a monotonic clock. A reversal starts at the
// interpolated position, even between two frames.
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
    pub fn value(&self, now: Instant) -> f32 {
        if self.duration == 0. {
            return self.to;
        }
        let t = (now.saturating_duration_since(self.at).as_secs_f32() / self.duration).min(1.);
        self.to + (self.from - self.to) * (1. - t).powi(4) * (1. + 4. * t)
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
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
