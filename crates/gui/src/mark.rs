// The same three facets are used in the title bar, tray and wordmark.
const FACETS: [[(f32, f32); 4]; 3] = [
    [(1., 6.), (7., 6.), (13., 15.), (10., 20.)],
    [(9., 3.), (15., 3.), (17., 6.), (14., 11.)],
    [(19., 3.), (24., 3.), (13., 22.), (8., 22.)],
];

pub fn icon(n: usize) -> Vec<u8> {
    let mut rgba = Vec::with_capacity(n * n * 4);
    for y in 0..n {
        for x in 0..n {
            let mut hits = 0;
            for dy in [0.25, 0.75] {
                for dx in [0.25, 0.75] {
                    let u = (x as f32 + dx) * 24. / n as f32;
                    let v = (y as f32 + dy) * 24. / n as f32;
                    hits += FACETS.iter().any(|poly| {
                        (0..4).all(|i| {
                            let (a, b) = poly[i];
                            let (c, d) = poly[(i + 1) % 4];
                            (c - a) * (v - b) >= (d - b) * (u - a)
                        })
                    }) as u16;
                }
            }
            rgba.extend([255, 255, 255, (hits * 255 / 4) as u8])
        }
    }
    rgba
}
