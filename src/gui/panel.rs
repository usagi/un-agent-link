//! Flat live mesh topology renderer embedded in the Mesh & Sessions detail pane.
use super::Model;
use crate::i18n::Lang;
use std::f32::consts::TAU;
use unuit::{Bounds, area};
use unuit_field::{
    Mode, native,
    software::Canvas,
    standard::{Prepared, Surface},
};

fn label(c: &mut Canvas<'_>, b: Bounds, s: &str, size: f32, color: u32) -> native::Result<()> {
    if b.w <= 4. || b.h <= 4. {
        return Ok(());
    }
    let run = c
        .prepare(s, size, b.h, Mode::End(b.w))
        .map_err(|e| format!("{e:?}"))?;
    c.text(b, &run, color, 0.);
    Ok(())
}

fn draw_dotted_line(
    c: &mut Canvas<'_>,
    x1: f32,
    y1: f32,
    x2: f32,
    y2: f32,
    steps: usize,
    color: u32,
) {
    for i in 1..steps {
        let t = i as f32 / steps as f32;
        let x = x1 + (x2 - x1) * t;
        let y = y1 + (y2 - y1) * t;
        c.rect(area(x - 1., y - 1., 2., 2.), 1., color, 0.);
    }
}

pub(super) fn draw_topology(m: &Model, b: Bounds, c: &mut Canvas<'_>) -> native::Result<()> {
    if b.w < 180. || b.h < 130. {
        return Ok(());
    }
    let p = m.palette();
    let ja = m.lang == Lang::Ja;

    // Single flat 1px container — no nested card borders.
    c.rect(b, 8., p.card, 0.);
    c.rect(b, 8., p.border, 1.);

    let Some(act) = &m.activity else {
        label(
            c,
            area(b.x + 14., b.y + 18., b.w - 28., 22.),
            m.lang.text("liveOffline"),
            13.,
            p.text,
        )?;
        let hint = if ja {
            "デーモンを起動するとライブトポロジが表示されます。"
        } else {
            "Start the daemon to view the live mesh topology."
        };
        label(
            c,
            area(b.x + 14., b.y + 44., b.w - 28., 18.),
            hint,
            11.,
            p.muted,
        )?;
        return Ok(());
    };

    let legend_h = 26.;
    let plot_h = (b.h - legend_h - 8.).max(80.);
    let cx = b.x + b.w * 0.5;
    let cy = b.y + plot_h * 0.52;
    let orbit = (b.w.min(plot_h) * 0.29).max(28.);

    // Subtle orbit ring
    for i in 0..36 {
        let ang = (i as f32 / 36.) * TAU;
        let rx = cx + orbit * ang.cos();
        let ry = cy + orbit * ang.sin();
        c.rect(area(rx - 0.9, ry - 0.9, 1.8, 1.8), 0.9, p.border, 0.);
    }

    let self_node = act["self_node"].as_str().unwrap_or("");
    let mut node_list: Vec<String> = act["nodes"]
        .as_object()
        .map(|map| map.keys().cloned().collect())
        .unwrap_or_default();
    if node_list.is_empty() && !self_node.is_empty() {
        node_list.push(self_node.to_owned());
    }

    let mut coords = std::collections::BTreeMap::<String, (f32, f32)>::new();
    let count = node_list.len().max(1);
    for (i, name) in node_list.iter().enumerate() {
        let (nx, ny) = if count == 1 {
            (cx, cy)
        } else {
            let ang = -std::f32::consts::FRAC_PI_2 + (i as f32 / count as f32) * TAU;
            (cx + orbit * ang.cos(), cy + orbit * ang.sin())
        };
        coords.insert(name.clone(), (nx, ny));
    }

    // Mesh links
    for i in 0..node_list.len() {
        for j in (i + 1)..node_list.len() {
            let (x1, y1) = coords[&node_list[i]];
            let (x2, y2) = coords[&node_list[j]];
            draw_dotted_line(c, x1, y1, x2, y2, 18, p.border);
        }
    }

    // Animated traffic packets
    if let Some(ev_list) = act["events"].as_array() {
        let resolve_node = |mailbox: &str| -> Option<String> {
            if coords.contains_key(mailbox) {
                return Some(mailbox.to_owned());
            }
            if let Some(rest) = mailbox.strip_prefix('~')
                && let Some((node, _)) = rest.split_once('/')
                && coords.contains_key(node)
            {
                return Some(node.to_owned());
            }
            node_list
                .iter()
                .find(|n| mailbox.starts_with(&format!("{n}-")))
                .cloned()
        };
        for (idx, ev) in ev_list.iter().rev().take(6).enumerate() {
            let from = ev["from"].as_str().unwrap_or("");
            let to = ev["to"].as_str().unwrap_or("");
            let kind = ev["kind"].as_str().unwrap_or("ask");
            if let (Some(fn_name), Some(tn_name)) = (resolve_node(from), resolve_node(to))
                && fn_name != tn_name
                && let (Some(&(x1, y1)), Some(&(x2, y2))) =
                    (coords.get(&fn_name), coords.get(&tn_name))
            {
                let pkt_color = match kind {
                    "reply" => p.ok,
                    "progress" => p.focus,
                    _ => p.warn,
                };
                let phase = (((m.anim_tick as usize + idx * 7) % 24) as f32) / 24.0;
                let px = x1 + (x2 - x1) * phase;
                let py = y1 + (y2 - y1) * phase;
                c.rect(area(px - 4.5, py - 4.5, 9., 9.), 4.5, pkt_color, 0.);
            }
        }
    }

    // Nodes
    let node_r = if count >= 10 {
        7.
    } else if count >= 7 {
        9.
    } else {
        11.
    };
    let compact = count >= 7;
    for name in &node_list {
        let (nx, ny) = coords[name];
        let is_self = name == self_node;
        let ring = if is_self { p.accent } else { p.ok };
        c.rect(
            area(nx - node_r, ny - node_r, node_r * 2., node_r * 2.),
            node_r,
            ring,
            0.,
        );
        let inner = (node_r * 0.55).max(3.5);
        c.rect(
            area(nx - inner, ny - inner, inner * 2., inner * 2.),
            inner,
            p.card,
            0.,
        );
        let core = (node_r * 0.27).max(2.);
        c.rect(
            area(nx - core, ny - core, core * 2., core * 2.),
            core,
            ring,
            0.,
        );
        let lbl = if is_self && !compact {
            if ja {
                format!("{name} (自端末)")
            } else {
                format!("{name} (this)")
            }
        } else {
            name.clone()
        };
        let max_w = if compact { 82. } else { 180. };
        let run = c
            .prepare(&lbl, 11., 15., Mode::End(max_w))
            .map_err(|e| format!("{e:?}"))?;
        let text_w = run.plan().lines().next().map_or(0., |l| l.width());
        let lx = (nx - text_w * 0.5).clamp(b.x + 6., (b.right() - text_w - 6.).max(b.x + 6.));
        let ly = if count > 1 && ny < cy - 4. {
            (ny - node_r - 17.).max(b.y + 6.)
        } else {
            (ny + node_r + 5.).min(b.bottom() - legend_h - 17.)
        };
        c.text(
            area(lx, ly, max_w.min(b.right() - lx - 6.), 15.),
            &run,
            if is_self { p.text } else { p.muted },
            0.,
        );
    }

    // Compact 1-line inline legend (divider line only, no nested box)
    let ly = b.bottom() - legend_h;
    c.rect(area(b.x + 10., ly, b.w - 20., 1.), 0., p.border, 0.);
    let mut lx = b.x + 12.;
    let ty = ly + 6.;
    let items: &[(u32, &str, f32)] = if ja {
        &[
            (p.accent, "自端末", 52.),
            (p.ok, "接続先", 52.),
            (p.warn, "ask", 34.),
            (p.focus, "progress", 60.),
            (p.ok, "reply", 42.),
        ]
    } else {
        &[
            (p.accent, "this", 36.),
            (p.ok, "peer", 38.),
            (p.warn, "ask", 34.),
            (p.focus, "progress", 60.),
            (p.ok, "reply", 42.),
        ]
    };
    for &(color, text, w) in items {
        if lx + 12. + w > b.right() - 8. {
            break;
        }
        c.rect(area(lx, ty + 3., 7., 7.), 3.5, color, 0.);
        label(c, area(lx + 11., ty, w, 15.), text, 10., p.muted)?;
        lx += 11. + w + 8.;
    }
    Ok(())
}
