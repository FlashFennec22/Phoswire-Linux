//! The tray icon: a pink neon ring with a soft glow.
//!
//! Drawn here rather than loaded from a file, at each size the tray may ask
//! for, so it stays sharp at every display scale. Ported unchanged from the
//! Windows version's `icon.rs`, so both look the same; the launcher and
//! window use an SVG drawing of the same ring
//! (`assets/io.github.flashfennec22.Phoswire.svg`).

/// The bright middle of the tube, where neon looks almost white.
const HOT: [f32; 3] = [255.0, 214.0, 244.0];
/// The tube itself.
const TUBE: [f32; 3] = [255.0, 62.0, 190.0];
/// The light it throws around it.
const GLOW: [f32; 3] = [255.0, 24.0, 160.0];
/// How opaque the glow is right at the tube.
const GLOW_STRENGTH: f32 = 0.75;

/// Sizes offered to the tray, which picks the one closest to its own.
const SIZES: [usize; 6] = [16, 22, 24, 32, 48, 64];

/// The ring at every size, as StatusNotifierItem pixmaps (ARGB32, network
/// byte order).
pub fn pixmaps() -> Vec<ksni::Icon> {
    SIZES
        .iter()
        .map(|&n| ksni::Icon {
            width: n as i32,
            height: n as i32,
            data: pixels(n).iter().flat_map(|p| p.to_be_bytes()).collect(),
        })
        .collect()
}

/// The ring as `n`×`n` pixels, top row first, each `0xAARRGGBB` with
/// straight (not premultiplied) alpha, as icons expect.
pub fn pixels(n: usize) -> Vec<u32> {
    let s = n as f32;
    let centre = s / 2.0;
    // Half the tube's thickness, and how far the glow reaches beyond it.
    // Small icons get a bolder tube and less glow, to read at tray size.
    let half = (s * 0.07).max(1.15);
    let spread = s * 0.075;
    // How white the middle of the tube gets: at tray size a white line
    // would read as a second ring, so it only shows in larger icons.
    let heat = ((s - 16.0) / 24.0).clamp(0.25, 1.0);
    // As large as the glow allows without being cut off at the edge.
    let radius = centre - half - 2.0 * spread;
    const SAMPLES: usize = 4;

    let mut out = Vec::with_capacity(n * n);
    for y in 0..n {
        for x in 0..n {
            // Coverage of the tube and of its white-hot middle, sampled on a
            // grid inside the pixel so the edges are smooth.
            let (mut tube, mut hot) = (0.0f32, 0.0f32);
            for sy in 0..SAMPLES {
                for sx in 0..SAMPLES {
                    let px = x as f32 + (sx as f32 + 0.5) / SAMPLES as f32;
                    let py = y as f32 + (sy as f32 + 0.5) / SAMPLES as f32;
                    let d = ((px - centre).hypot(py - centre) - radius).abs();
                    if d <= half {
                        tube += 1.0;
                        if d <= half * 0.4 {
                            hot += 1.0;
                        }
                    }
                }
            }
            let total = (SAMPLES * SAMPLES) as f32;
            let (tube, hot) = (tube / total, hot / total);

            let d = ((x as f32 + 0.5 - centre).hypot(y as f32 + 0.5 - centre) - radius).abs();
            let beyond = (d - half).max(0.0) / spread;
            let glow = GLOW_STRENGTH * (-beyond * beyond).exp();

            // The tube over its glow.
            let tube_colour = if tube > 0.0 { mix(TUBE, HOT, heat * hot / tube) } else { TUBE };
            let alpha = tube + glow * (1.0 - tube);
            let pixel = if alpha <= 0.0 {
                0
            } else {
                let channel = |i: usize| {
                    let v = (tube_colour[i] * tube + GLOW[i] * glow * (1.0 - tube)) / alpha;
                    v.round().clamp(0.0, 255.0) as u32
                };
                let a = (alpha * 255.0).round().clamp(0.0, 255.0) as u32;
                a << 24 | channel(0) << 16 | channel(1) << 8 | channel(2)
            };
            out.push(pixel);
        }
    }
    out
}

fn mix(a: [f32; 3], b: [f32; 3], t: f32) -> [f32; 3] {
    [a[0] + (b[0] - a[0]) * t, a[1] + (b[1] - a[1]) * t, a[2] + (b[2] - a[2]) * t]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_ring_is_clear_in_the_middle_and_at_the_corners() {
        for n in SIZES {
            let p = pixels(n);
            assert_eq!(p.len(), n * n);
            let alpha = |x: usize, y: usize| p[y * n + x] >> 24;
            // The glow fades out but never quite to nothing: near enough.
            assert!(alpha(n / 2, n / 2) < 16, "centre at {n}");
            assert!(alpha(0, 0) < 16, "corner at {n}");
            assert!(p.iter().any(|&px| px >> 24 == 255), "some of the tube is solid at {n}");
        }
        let icons = pixmaps();
        assert!(icons.iter().all(|i| i.data.len() == (i.width * i.height * 4) as usize));
    }
}
