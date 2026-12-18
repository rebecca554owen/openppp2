use slint::{Image, Rgba8Pixel, SharedPixelBuffer};

pub const COLORS: [u32; 5] = [0x38bdf8, 0xa78bfa, 0x34d399, 0xf59e0b, 0xec4899];

fn line(buf: &mut SharedPixelBuffer<Rgba8Pixel>, values: &[f64], max: f64, color: u32) {
    let w = buf.width() as usize;
    let h = buf.height() as usize;
    let px = buf.make_mut_slice();
    let mut put = |x: usize, y: usize, a: f64| {
        let p = &mut px[y * w + x];
        let alpha = (a * 255.).clamp(0., 255.) as u8;
        if alpha > p.a {
            *p = Rgba8Pixel::new((color >> 16) as u8, (color >> 8) as u8, color as u8, alpha);
        }
    };
    if values.is_empty() {
        for x in 0..w {
            if x % 6 < 3 {
                put(x, h / 2, 0.4)
            }
        }
        return;
    }
    let height = |i: usize| 3. + (1. - (values[i] / max).clamp(0., 1.)) * (h - 7) as f64;
    let end = if values.len() == 1 { w / 2 } else { w - 4 };
    let mut last = height(0);
    for x in 3..=end {
        let t = (x - 3) as f64 * (values.len() - 1) as f64 / (end - 3) as f64;
        let i = t.floor() as usize;
        let v = height(i) + (height((i + 1).min(values.len() - 1)) - height(i)) * t.fract();
        if values.len() > 1 {
            for y in 0..h {
                let d = y as f64 - v;
                let edge =
                    (1.3 - (y as f64 - (last + v) / 2.).abs() + (last - v).abs() / 2.).max(0.);
                let fill = if d > 0. {
                    0.28 * (1. - d / (h as f64 - v))
                } else {
                    0.
                };
                if edge + fill > 0. {
                    put(x, y, edge.max(fill))
                }
            }
        }
        last = v;
    }
    for x in end - 6..=(end + 6).min(w - 1) {
        for y in 0..h {
            let d = (x as f64 - end as f64).hypot(y as f64 - last);
            put(x, y, (3. - d).max(0.24 - 0.04 * d))
        }
    }
}
pub fn chart(series: &[(usize, Vec<f64>)], large: bool) -> Image {
    let mut buf = if large {
        SharedPixelBuffer::new(800, 160)
    } else {
        SharedPixelBuffer::new(180, 28)
    };
    let max = series
        .iter()
        .flat_map(|(_, v)| v)
        .copied()
        .fold(0.000001, f64::max);
    for (i, v) in series {
        line(&mut buf, v, max, COLORS[*i])
    }
    Image::from_rgba8(buf)
}
#[test]
fn draws_empty_single_flat_and_spikes() {
    for v in [vec![], vec![0.], vec![0.; 40], vec![1., 0., 1.]] {
        let mut b = SharedPixelBuffer::new(180, 28);
        line(&mut b, &v, 1., COLORS[0]);
        assert!(b.as_slice().iter().any(|p| p.a > 0));
        assert!(b.as_slice().iter().any(|p| p.a == 0));
    }
}
