use std::process::ExitCode;

use unbound_app::Edges;
use unbound_app::prelude::{
    Align, AppContext, AppEvent, Application, Dim, DirtyFlags, EventOutcome, HeadlessTestHarness,
    Justify, RawNodeDesc, TextStyle, Vec2, ViewBuilder, WindowCommand,
};
use unbound_engine::game_host::{GameWindowConfig, run_game};

const FIXED_HEADLESS_DT_SECS: f32 = 1.0 / 60.0;
const DEFAULT_HEADLESS_SMOKE_FRAMES: u32 = 60;

const ROOT_KEY: u64 = 0x7773_6d6f_6b65_0001;
const CARD_KEY: u64 = 0x7773_6d6f_6b65_0002;
const TITLE_KEY: u64 = 0x7773_6d6f_6b65_0003;
const SUBTITLE_KEY: u64 = 0x7773_6d6f_6b65_0004;
const FRAME_ROW_KEY: u64 = 0x7773_6d6f_6b65_0005;
const LOGICAL_ROW_KEY: u64 = 0x7773_6d6f_6b65_0006;
const PHYSICAL_ROW_KEY: u64 = 0x7773_6d6f_6b65_0007;
const DPI_ROW_KEY: u64 = 0x7773_6d6f_6b65_0008;
const BADGE_KEY: u64 = 0x7773_6d6f_6b65_0009;
const BADGE_TEXT_KEY: u64 = 0x7773_6d6f_6b65_000a;
const DEBUG_BANNER_KEY: u64 = 0x7773_6d6f_6b65_000b;
const DEBUG_BANNER_TEXT_KEY: u64 = 0x7773_6d6f_6b65_000c;

#[derive(Clone, Debug, PartialEq, Eq)]
struct SmokeCliOptions {
    smoke_frames: Option<u32>,
    headless: bool,
}

fn parse_smoke_args<I, S>(args: I) -> Result<SmokeCliOptions, String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut iter = args.into_iter();
    let mut smoke_frames: Option<u32> = None;
    let mut headless = false;

    while let Some(arg) = iter.next() {
        let token = arg.as_ref();
        match token {
            "--smoke-frames" => {
                let raw = iter
                    .next()
                    .ok_or_else(|| String::from("--smoke-frames requires a positive integer"))?;
                let parsed = parse_positive_frame_count(raw.as_ref())?;
                smoke_frames = Some(parsed);
            }
            "--headless" => {
                headless = true;
            }
            _ => {
                if let Some(raw) = token.strip_prefix("--smoke-frames=") {
                    let parsed = parse_positive_frame_count(raw)?;
                    smoke_frames = Some(parsed);
                } else {
                    return Err(format!(
                        "unknown argument `{token}`; expected `--smoke-frames <N>` or `--headless`"
                    ));
                }
            }
        }
    }

    Ok(SmokeCliOptions {
        smoke_frames,
        headless,
    })
}

fn parse_positive_frame_count(raw: &str) -> Result<u32, String> {
    let parsed = raw.parse::<u32>().map_err(|_| {
        format!("invalid --smoke-frames value `{raw}`: expected a positive integer")
    })?;
    if parsed == 0 {
        return Err(String::from(
            "invalid --smoke-frames value `0`: expected a positive integer (>= 1)",
        ));
    }
    Ok(parsed)
}

struct WindowSmokeApp {
    debug_tools: bool,
    smoke_frames: Option<u32>,
}

struct WindowSmokeState {
    frame_count: u64,
    elapsed_secs: f64,
    logical_viewport: Vec2,
    os_scale: f32,
    effective_scale: f32,
    close_requested: bool,
}

impl WindowSmokeApp {
    fn new(debug_tools: bool, smoke_frames: Option<u32>) -> Self {
        Self {
            debug_tools,
            smoke_frames,
        }
    }
}

impl Application for WindowSmokeApp {
    type State = WindowSmokeState;

    fn init(&mut self, ctx: &mut AppContext) -> Self::State {
        if self.debug_tools {
            ctx.set_performance_monitor_visible(true);
        }
        ctx.request_animation_frame();
        WindowSmokeState {
            frame_count: 0,
            elapsed_secs: 0.0,
            logical_viewport: ctx.viewport,
            os_scale: ctx.os_scale,
            effective_scale: ctx.effective_scale(),
            close_requested: false,
        }
    }

    fn reduce(
        &mut self,
        state: &mut Self::State,
        event: AppEvent,
        ctx: &mut AppContext,
    ) -> EventOutcome {
        state.logical_viewport = ctx.viewport;
        state.os_scale = ctx.os_scale;
        state.effective_scale = ctx.effective_scale();

        match event {
            AppEvent::Tick { dt } => {
                state.frame_count = state.frame_count.saturating_add(1);
                if dt.is_finite() && dt > 0.0 {
                    state.elapsed_secs += f64::from(dt);
                }
                if let Some(limit) = self.smoke_frames {
                    if state.frame_count >= u64::from(limit) && !state.close_requested {
                        state.close_requested = true;
                        ctx.push_window_command(WindowCommand::RequestClose);
                    } else if !state.close_requested {
                        ctx.request_animation_frame();
                    }
                } else {
                    ctx.request_animation_frame();
                }
                EventOutcome::new(DirtyFlags::LAYOUT | DirtyFlags::PAINT)
            }
            _ => EventOutcome::new(DirtyFlags::NONE),
        }
    }

    fn view(&mut self, state: &Self::State, view: &mut ViewBuilder<'_>) {
        let physical_w = (state.logical_viewport.x * state.os_scale).round().max(0.0);
        let physical_h = (state.logical_viewport.y * state.os_scale).round().max(0.0);

        let frame_line = match self.smoke_frames {
            Some(limit) => format!(
                "Frame: {} / {}   Elapsed: {:.2}s",
                state.frame_count, limit, state.elapsed_secs
            ),
            None => format!(
                "Frame: {}   Elapsed: {:.2}s",
                state.frame_count, state.elapsed_secs
            ),
        };
        let logical_line = format!(
            "Logical Viewport: {:.0} x {:.0}",
            state.logical_viewport.x, state.logical_viewport.y
        );
        let physical_line = format!("Physical Surface: {:.0} x {:.0}", physical_w, physical_h);
        let dpi_line = format!(
            "DPI Scale: {:.2}x   Effective Scale: {:.2}x",
            state.os_scale, state.effective_scale
        );

        let root_desc = RawNodeDesc::container()
            .width(Dim::percent(100.0))
            .height(Dim::percent(100.0))
            .column()
            .align(Align::Center)
            .justify(Justify::Center)
            .padding(Edges::all(24.0))
            .fill_rgba([16, 20, 28, 255]);

        let card_border = if self.debug_tools {
            [34, 197, 94, 200]
        } else {
            [148, 163, 184, 96]
        };

        let card_desc = RawNodeDesc::container()
            .width(Dim::px(560.0))
            .column()
            .gap(12.0)
            .padding(Edges::all(24.0))
            .fill_rgba([24, 30, 42, 245])
            .border_rgba(card_border, 1.5)
            .radius(12.0);

        let title_style = TextStyle {
            font_size: 22.0,
            weight: 700,
            ..TextStyle::default()
        };
        let subtitle_style = TextStyle {
            font_size: 13.0,
            weight: 500,
            ..TextStyle::default()
        };
        let metric_style = TextStyle {
            font_size: 15.0,
            weight: 500,
            ..TextStyle::default()
        };
        let badge_style = TextStyle {
            font_size: 13.0,
            weight: 700,
            ..TextStyle::default()
        };

        let (badge_fill, badge_label) = if self.debug_tools {
            ([22, 163, 74, 255], "Debug Overlay: ON")
        } else {
            ([51, 65, 85, 255], "Debug Overlay: OFF")
        };

        let badge_desc = RawNodeDesc::container()
            .padding(Edges::xy(12.0, 6.0))
            .radius(6.0)
            .fill_rgba(badge_fill);

        view.container(ROOT_KEY, root_desc, |root| {
            root.container(CARD_KEY, card_desc, |card| {
                let _ = card.text(TITLE_KEY, "Unbound Engine Window Smoke", title_style);
                let _ = card.text(
                    SUBTITLE_KEY,
                    "Deterministic Window Telemetry HUD",
                    subtitle_style,
                );
                let _ = card.text(FRAME_ROW_KEY, &frame_line, metric_style.clone());
                let _ = card.text(LOGICAL_ROW_KEY, &logical_line, metric_style.clone());
                let _ = card.text(PHYSICAL_ROW_KEY, &physical_line, metric_style.clone());
                let _ = card.text(DPI_ROW_KEY, &dpi_line, metric_style);
                card.container(BADGE_KEY, badge_desc, |badge| {
                    let _ = badge.text(BADGE_TEXT_KEY, badge_label, badge_style.clone());
                });
                if self.debug_tools {
                    let debug_banner_desc = RawNodeDesc::container()
                        .padding(Edges::xy(12.0, 8.0))
                        .radius(6.0)
                        .fill_rgba([20, 83, 45, 220])
                        .border_rgba([74, 222, 128, 220], 1.0);
                    card.container(DEBUG_BANNER_KEY, debug_banner_desc, |banner| {
                        let _ = banner.text(
                            DEBUG_BANNER_TEXT_KEY,
                            "Host Debug Tools Active: Performance Overlay & DevTools Enabled",
                            badge_style,
                        );
                    });
                }
            });
        });
    }
}

fn run_headless_smoke(config: GameWindowConfig, smoke_frames: u32) -> ExitCode {
    let debug_tools = config.debug_tools;
    let width = config.width;
    let height = config.height;
    let app = WindowSmokeApp::new(debug_tools, Some(smoke_frames));
    let options = config.into_run_options(app);
    let mut harness = HeadlessTestHarness::new(options.app, width, height);
    let mut close_seen = false;
    for _ in 0..smoke_frames {
        let _ = harness.step_frame(FIXED_HEADLESS_DT_SECS);
        let commands = harness.runtime_mut().drain_window_commands();
        if commands
            .iter()
            .any(|cmd| matches!(cmd, WindowCommand::RequestClose))
        {
            close_seen = true;
            break;
        }
    }
    if !close_seen {
        eprintln!(
            "[window_smoke] headless smoke did not emit WindowCommand::RequestClose within {smoke_frames} frames"
        );
        return ExitCode::FAILURE;
    }
    println!(
        "[window_smoke] headless smoke passed: frames={smoke_frames} size={width}x{height} debug_tools={debug_tools}"
    );
    ExitCode::SUCCESS
}

fn main() -> ExitCode {
    let cli = match parse_smoke_args(std::env::args().skip(1)) {
        Ok(cli) => cli,
        Err(err) => {
            eprintln!("[window_smoke] {err}");
            return ExitCode::FAILURE;
        }
    };

    let config = match GameWindowConfig::new("Unbound Engine Window Smoke")
        .with_size(1280, 720)
        .with_debug_overlay_from_env()
    {
        Ok(config) => config,
        Err(err) => {
            eprintln!("[window_smoke] {err}");
            return ExitCode::FAILURE;
        }
    };

    if cli.headless {
        let frames = cli.smoke_frames.unwrap_or(DEFAULT_HEADLESS_SMOKE_FRAMES);
        return run_headless_smoke(config, frames);
    }

    let app = WindowSmokeApp::new(config.debug_tools, cli.smoke_frames);
    match run_game(app, config) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("[window_smoke] window execution failed: {err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_smoke_args_accepts_valid_flags_and_rejects_invalid_inputs() {
        assert_eq!(
            parse_smoke_args(Vec::<&str>::new()),
            Ok(SmokeCliOptions {
                smoke_frames: None,
                headless: false,
            })
        );
        assert_eq!(
            parse_smoke_args(["--smoke-frames", "60"]),
            Ok(SmokeCliOptions {
                smoke_frames: Some(60),
                headless: false,
            })
        );
        assert_eq!(
            parse_smoke_args(["--smoke-frames=12", "--headless"]),
            Ok(SmokeCliOptions {
                smoke_frames: Some(12),
                headless: true,
            })
        );

        assert!(parse_smoke_args(["--smoke-frames"]).is_err());
        assert!(parse_smoke_args(["--smoke-frames", "0"]).is_err());
        assert!(parse_smoke_args(["--smoke-frames", "-5"]).is_err());
        assert!(parse_smoke_args(["--smoke-frames", "abc"]).is_err());
        assert!(parse_smoke_args(["--unknown-flag"]).is_err());
    }

    #[test]
    fn headless_smoke_exits_after_requested_frames_and_distinguishes_debug_banner() {
        let clean_cfg = GameWindowConfig::new("Clean").with_debug_tools(false);
        let clean_opts = clean_cfg.into_run_options(WindowSmokeApp::new(false, Some(3)));
        let mut clean_harness = HeadlessTestHarness::new(clean_opts.app, 1280, 720);
        let _ = clean_harness.step_frame(FIXED_HEADLESS_DT_SECS);
        assert!(
            clean_harness
                .runtime_mut()
                .widget_rect(DEBUG_BANNER_KEY)
                .is_none()
        );

        let debug_cfg = GameWindowConfig::new("Debug").with_debug_tools(true);
        let debug_opts = debug_cfg.into_run_options(WindowSmokeApp::new(true, Some(3)));
        let mut debug_harness = HeadlessTestHarness::new(debug_opts.app, 1280, 720);
        let mut closed = false;
        for _ in 0..3 {
            let _ = debug_harness.step_frame(FIXED_HEADLESS_DT_SECS);
            if debug_harness
                .runtime_mut()
                .drain_window_commands()
                .iter()
                .any(|c| matches!(c, WindowCommand::RequestClose))
            {
                closed = true;
            }
        }
        assert!(closed);
        assert!(
            debug_harness
                .runtime_mut()
                .widget_rect(DEBUG_BANNER_KEY)
                .is_some()
        );
    }
}
