//! 实时 Context / Cost / Elapsed HUD 与不可绕过的 `--max-cost` 美元硬熔断器。
//!
//! 内部统一使用 `u128` 纳美元（`1 USD = 1_000_000_000 nano-USD`）记账，
//! 消除浮点累计误差导致的边界误放行。

use std::fmt;
use std::io::{self, Write};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

const NANOS_PER_USD: u128 = 1_000_000_000;
const NANOS_PER_USD_F64: f64 = 1_000_000_000.0;

const ANSI_GREEN: &str = "\x1b[32m";
const ANSI_YELLOW: &str = "\x1b[33m";
const ANSI_RED_BOLD: &str = "\x1b[1;31m";
const ANSI_CYAN: &str = "\x1b[36m";
const ANSI_DIM: &str = "\x1b[2m";
const ANSI_RESET: &str = "\x1b[0m";

/// 单个模型的每百万 Token 单价（单位：微美元 / 1M tokens）与默认上下文窗口。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModelPricing {
    pub input_micros_per_mtok: u64,
    pub cached_input_micros_per_mtok: u64,
    pub output_micros_per_mtok: u64,
    pub default_context_window: usize,
}

impl ModelPricing {
    pub fn is_paid(&self) -> bool {
        self.input_micros_per_mtok > 0
            || self.cached_input_micros_per_mtok > 0
            || self.output_micros_per_mtok > 0
    }

    /// 精确计算单次调用的纳美元花费（`tokens * (micros/1e6 USD) = tokens * micros * 1e-3 nano-USD`；向上取整防漏算）。
    pub fn cost_nanos(&self, usage: TokenUsage) -> u128 {
        let input = (usage.input_tokens as u128) * (self.input_micros_per_mtok as u128);
        let cached =
            (usage.cached_input_tokens as u128) * (self.cached_input_micros_per_mtok as u128);
        let output = (usage.output_tokens as u128) * (self.output_micros_per_mtok as u128);
        let scaled = input.saturating_add(cached).saturating_add(output);
        if scaled == 0 {
            0
        } else {
            // 1 micro-USD / 1_000_000 tokens = 1e-12 USD = 1e-3 nano-USD，向上取整保证绝不低估花费。
            scaled.div_ceil(1_000)
        }
    }
}

/// 按模型名称匹配主流厂商定价（兼容 OpenRouter `provider/model` 前缀；未知云模型按保守费率计价）。
pub fn pricing_for_model(model: &str) -> ModelPricing {
    let lower = model.trim().to_ascii_lowercase();

    // 本地推理（Ollama / LM Studio / local）零 API 费用
    if lower.starts_with("ollama/")
        || lower.starts_with("ollama:")
        || lower.starts_with("lmstudio/")
        || lower.starts_with("local/")
    {
        return ModelPricing {
            input_micros_per_mtok: 0,
            cached_input_micros_per_mtok: 0,
            output_micros_per_mtok: 0,
            default_context_window: 128_000,
        };
    }

    let stripped = lower.rsplit('/').next().unwrap_or(&lower);

    if stripped.starts_with("claude-opus-4") {
        ModelPricing {
            input_micros_per_mtok: 15_000_000,
            cached_input_micros_per_mtok: 1_500_000,
            output_micros_per_mtok: 75_000_000,
            default_context_window: 200_000,
        }
    } else if stripped.starts_with("claude-sonnet-4") || stripped.starts_with("claude-3-7-sonnet") {
        ModelPricing {
            input_micros_per_mtok: 3_000_000,
            cached_input_micros_per_mtok: 300_000,
            output_micros_per_mtok: 15_000_000,
            default_context_window: 200_000,
        }
    } else if stripped.starts_with("claude-haiku-4") || stripped.starts_with("claude-3-5-haiku") {
        ModelPricing {
            input_micros_per_mtok: 800_000,
            cached_input_micros_per_mtok: 80_000,
            output_micros_per_mtok: 4_000_000,
            default_context_window: 200_000,
        }
    } else if stripped.starts_with("gpt-4.1-nano") {
        ModelPricing {
            input_micros_per_mtok: 100_000,
            cached_input_micros_per_mtok: 25_000,
            output_micros_per_mtok: 400_000,
            default_context_window: 1_000_000,
        }
    } else if stripped.starts_with("gpt-4.1-mini") {
        ModelPricing {
            input_micros_per_mtok: 400_000,
            cached_input_micros_per_mtok: 100_000,
            output_micros_per_mtok: 1_600_000,
            default_context_window: 1_000_000,
        }
    } else if stripped.starts_with("gpt-4.1") {
        ModelPricing {
            input_micros_per_mtok: 2_000_000,
            cached_input_micros_per_mtok: 500_000,
            output_micros_per_mtok: 8_000_000,
            default_context_window: 1_000_000,
        }
    } else if stripped.starts_with("gpt-4o-mini") {
        ModelPricing {
            input_micros_per_mtok: 150_000,
            cached_input_micros_per_mtok: 75_000,
            output_micros_per_mtok: 600_000,
            default_context_window: 128_000,
        }
    } else if stripped.starts_with("gpt-4o") {
        ModelPricing {
            input_micros_per_mtok: 2_500_000,
            cached_input_micros_per_mtok: 1_250_000,
            output_micros_per_mtok: 10_000_000,
            default_context_window: 128_000,
        }
    } else if stripped.starts_with("o4-mini") || stripped.starts_with("o3-mini") {
        ModelPricing {
            input_micros_per_mtok: 1_100_000,
            cached_input_micros_per_mtok: 275_000,
            output_micros_per_mtok: 4_400_000,
            default_context_window: 200_000,
        }
    } else if stripped.starts_with("o3") {
        ModelPricing {
            input_micros_per_mtok: 2_000_000,
            cached_input_micros_per_mtok: 500_000,
            output_micros_per_mtok: 8_000_000,
            default_context_window: 200_000,
        }
    } else if stripped.starts_with("gemini-2.5-flash") {
        ModelPricing {
            input_micros_per_mtok: 300_000,
            cached_input_micros_per_mtok: 75_000,
            output_micros_per_mtok: 2_500_000,
            default_context_window: 1_000_000,
        }
    } else if stripped.starts_with("gemini-2.5-pro") {
        ModelPricing {
            input_micros_per_mtok: 1_250_000,
            cached_input_micros_per_mtok: 312_500,
            output_micros_per_mtok: 10_000_000,
            default_context_window: 1_000_000,
        }
    } else {
        // 未知云端模型采用保守默认费率，避免预算熔断被未知名称静默绕过。
        ModelPricing {
            input_micros_per_mtok: 3_000_000,
            cached_input_micros_per_mtok: 300_000,
            output_micros_per_mtok: 15_000_000,
            default_context_window: 128_000,
        }
    }
}

/// 单轮模型调用的 Token 消耗。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TokenUsage {
    pub input_tokens: u64,
    pub cached_input_tokens: u64,
    pub output_tokens: u64,
}

/// 单轮入账凭据。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TurnReceipt {
    pub turn: u32,
    pub turn_cost_usd: f64,
    pub total_cost_usd: f64,
    pub remaining_usd: Option<f64>,
}

/// 请求前放行余量。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct BudgetHeadroom {
    pub spent_usd: f64,
    pub estimated_next_usd: f64,
    pub remaining_usd: Option<f64>,
}

/// 预算超额熔断错误（附完整账单与续跑提示）。
#[derive(Debug, Clone, PartialEq)]
pub struct BudgetExceeded {
    pub model: String,
    pub turns: u32,
    pub total_input_tokens: u64,
    pub total_cached_input_tokens: u64,
    pub total_output_tokens: u64,
    pub spent_usd: f64,
    pub estimated_next_usd: f64,
    pub max_cost_usd: f64,
    pub elapsed: Duration,
    pub phase: &'static str,
}

impl BudgetExceeded {
    /// 生成清晰的终端熔断账单汇总与断点续跑提示。
    pub fn format_report(&self) -> String {
        let suggested_cap = (self.max_cost_usd * 2.0).max(self.spent_usd + 0.25);
        format!(
            "\n[BUDGET HALTED: --max-cost ${:.4} reached ({})]\n\
             Model          : {}\n\
             Turns Completed: {}\n\
             Tokens         : {} in ({} cached) / {} out\n\
             Spent / Cap    : ${:.4} / ${:.4} (next est. +${:.4})\n\
             Elapsed        : {:.1}s\n\
             Checkpoint     : Session paused before spending beyond budget.\n\
             Resume Hint    : Re-run with `--max-cost {:.2}` (or switch to a local `ollama/*` model).",
            self.max_cost_usd,
            self.phase,
            self.model,
            self.turns,
            format_compact_tokens(self.total_input_tokens),
            format_compact_tokens(self.total_cached_input_tokens),
            format_compact_tokens(self.total_output_tokens),
            self.spent_usd,
            self.max_cost_usd,
            self.estimated_next_usd,
            self.elapsed.as_secs_f64(),
            suggested_cap,
        )
    }
}

impl fmt::Display for BudgetExceeded {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "hard budget circuit breaker tripped ({}): spent ${:.4} + est ${:.4} exceeds cap ${:.4}",
            self.phase, self.spent_usd, self.estimated_next_usd, self.max_cost_usd
        )
    }
}

impl std::error::Error for BudgetExceeded {}

/// 可持久化的会话用量快照（供 ACP `session/load` 恢复累计花费与上下文占用）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeterSnapshot {
    pub spent_nanos: u64,
    pub total_input_tokens: u64,
    pub total_cached_input_tokens: u64,
    pub total_output_tokens: u64,
    pub current_context_tokens: usize,
    pub turns: u32,
}

/// 实时上下文/费用/耗时计量与硬预算熔断器。
#[derive(Debug, Clone)]
pub struct BudgetMeter {
    model: String,
    pricing: ModelPricing,
    context_window: usize,
    max_cost_nanos: Option<u128>,
    spent_nanos: u128,
    total_input_tokens: u64,
    total_cached_input_tokens: u64,
    total_output_tokens: u64,
    current_context_tokens: usize,
    turns: u32,
    started_at: Instant,
}

impl BudgetMeter {
    pub fn new(
        model: impl Into<String>,
        max_cost_usd: Option<f64>,
        context_window_override: Option<usize>,
    ) -> Result<Self, String> {
        let model = model.into();
        let pricing = pricing_for_model(&model);
        let context_window = context_window_override.unwrap_or(pricing.default_context_window);
        if context_window == 0 {
            return Err("context_window must be > 0".to_string());
        }

        let max_cost_nanos = match max_cost_usd {
            Some(usd) => {
                if !usd.is_finite() || usd < 0.0 {
                    return Err(format!("max_cost_usd must be finite and >= 0.0, got {usd}"));
                }
                Some((usd * NANOS_PER_USD_F64).round() as u128)
            }
            None => None,
        };

        Ok(Self {
            model,
            pricing,
            context_window,
            max_cost_nanos,
            spent_nanos: 0,
            total_input_tokens: 0,
            total_cached_input_tokens: 0,
            total_output_tokens: 0,
            current_context_tokens: 0,
            turns: 0,
            started_at: Instant::now(),
        })
    }

    pub fn model(&self) -> &str {
        &self.model
    }

    pub fn pricing(&self) -> ModelPricing {
        self.pricing
    }

    pub fn context_window(&self) -> usize {
        self.context_window
    }

    pub fn spent_usd(&self) -> f64 {
        nanos_to_usd(self.spent_nanos)
    }

    pub fn max_cost_usd(&self) -> Option<f64> {
        self.max_cost_nanos.map(nanos_to_usd)
    }

    pub fn remaining_usd(&self) -> Option<f64> {
        self.max_cost_nanos
            .map(|cap| nanos_to_usd(cap.saturating_sub(self.spent_nanos)))
    }

    pub fn context_fill_percent(&self) -> f64 {
        (self.current_context_tokens as f64 / self.context_window as f64) * 100.0
    }

    pub fn turns(&self) -> u32 {
        self.turns
    }

    pub fn current_context_tokens(&self) -> usize {
        self.current_context_tokens
    }

    pub fn total_input_tokens(&self) -> u64 {
        self.total_input_tokens
    }

    pub fn total_cached_input_tokens(&self) -> u64 {
        self.total_cached_input_tokens
    }

    pub fn total_output_tokens(&self) -> u64 {
        self.total_output_tokens
    }

    pub fn snapshot(&self) -> MeterSnapshot {
        MeterSnapshot {
            spent_nanos: u64::try_from(self.spent_nanos).unwrap_or(u64::MAX),
            total_input_tokens: self.total_input_tokens,
            total_cached_input_tokens: self.total_cached_input_tokens,
            total_output_tokens: self.total_output_tokens,
            current_context_tokens: self.current_context_tokens,
            turns: self.turns,
        }
    }

    pub fn restore_snapshot(&mut self, snap: MeterSnapshot) {
        self.spent_nanos = u128::from(snap.spent_nanos);
        self.total_input_tokens = snap.total_input_tokens;
        self.total_cached_input_tokens = snap.total_cached_input_tokens;
        self.total_output_tokens = snap.total_output_tokens;
        self.current_context_tokens = snap.current_context_tokens;
        self.turns = snap.turns;
    }

    /// 切换会话模型及单价表，同时完整保留已累计费用、轮次与 Token 统计。
    pub fn switch_model(
        &mut self,
        model: impl Into<String>,
        context_window_override: Option<usize>,
    ) -> Result<(), String> {
        let model = model.into();
        let pricing = pricing_for_model(&model);
        let context_window = context_window_override.unwrap_or(pricing.default_context_window);
        if context_window == 0 {
            return Err("context_window must be > 0".to_string());
        }
        self.model = model;
        self.pricing = pricing;
        self.context_window = context_window;
        Ok(())
    }

    /// 每次向模型发起请求前必须调用的硬熔断检查；超额立即中止。
    pub fn check_before_request(
        &self,
        estimated_input_tokens: u64,
        estimated_output_tokens: u64,
    ) -> Result<BudgetHeadroom, BudgetExceeded> {
        let est_nanos = self.pricing.cost_nanos(TokenUsage {
            input_tokens: estimated_input_tokens,
            cached_input_tokens: 0,
            output_tokens: estimated_output_tokens,
        });

        if let Some(cap) = self.max_cost_nanos {
            let zero_cap_paid = cap == 0 && self.pricing.is_paid();
            let already_exhausted = cap > 0 && self.spent_nanos >= cap;
            let would_exceed = self.spent_nanos.saturating_add(est_nanos) > cap;
            if zero_cap_paid || already_exhausted || would_exceed {
                return Err(self.build_exceeded(est_nanos, cap, "pre-request gate"));
            }
        }

        Ok(BudgetHeadroom {
            spent_usd: self.spent_usd(),
            estimated_next_usd: nanos_to_usd(est_nanos),
            remaining_usd: self.remaining_usd(),
        })
    }

    /// 记录本轮模型真实 Token 用量并更新上下文与花费；若本轮触顶立即返回熔断错误。
    pub fn record_turn(
        &mut self,
        usage: TokenUsage,
        active_context_tokens: usize,
    ) -> Result<TurnReceipt, BudgetExceeded> {
        let turn_nanos = self.pricing.cost_nanos(usage);
        self.spent_nanos = self.spent_nanos.saturating_add(turn_nanos);
        self.total_input_tokens = self.total_input_tokens.saturating_add(usage.input_tokens);
        self.total_cached_input_tokens = self
            .total_cached_input_tokens
            .saturating_add(usage.cached_input_tokens);
        self.total_output_tokens = self.total_output_tokens.saturating_add(usage.output_tokens);
        self.current_context_tokens = active_context_tokens;
        self.turns = self.turns.saturating_add(1);

        if let Some(cap) = self.max_cost_nanos {
            let hit_cap = (cap == 0 && turn_nanos > 0) || (cap > 0 && self.spent_nanos >= cap);
            if hit_cap {
                return Err(self.build_exceeded(0, cap, "post-turn cap reached"));
            }
        }

        Ok(TurnReceipt {
            turn: self.turns,
            turn_cost_usd: nanos_to_usd(turn_nanos),
            total_cost_usd: self.spent_usd(),
            remaining_usd: self.remaining_usd(),
        })
    }

    /// 渲染底部紧凑单行状态栏（实时 Context 占比 / 累计 Token / 精确美元花费 / 耗时）。
    pub fn render_hud(&self, use_color: bool) -> String {
        self.render_hud_at(self.started_at.elapsed(), use_color)
    }

    pub fn render_hud_at(&self, elapsed: Duration, use_color: bool) -> String {
        let ctx_pct = self.context_fill_percent();
        let ctx_str = format!(
            "{:.1}% ({}/{})",
            ctx_pct,
            format_compact_tokens(self.current_context_tokens as u64),
            format_compact_tokens(self.context_window as u64)
        );
        let tok_str = format!(
            "{} in / {} out",
            format_compact_tokens(self.total_input_tokens),
            format_compact_tokens(self.total_output_tokens)
        );
        let cost_str = match self.max_cost_nanos {
            Some(cap) => format!("${:.4}/${:.4}", self.spent_usd(), nanos_to_usd(cap)),
            None => format!("${:.4} (no cap)", self.spent_usd()),
        };
        let elapsed_str = format!("{:.1}s", elapsed.as_secs_f64());

        if !use_color {
            return format!(
                "[HUD] ctx {ctx_str} | tok {tok_str} | cost {cost_str} | {elapsed_str} | turn {}",
                self.turns
            );
        }

        let ctx_color = gauge_color(ctx_pct);
        let cost_color = match self.max_cost_nanos {
            Some(cap) if cap > 0 => {
                let pct = (self.spent_nanos as f64 / cap as f64) * 100.0;
                gauge_color(pct)
            }
            Some(_) => ANSI_RED_BOLD,
            None => ANSI_GREEN,
        };

        format!(
            "{ANSI_CYAN}[HUD]{ANSI_RESET} ctx {ctx_color}{ctx_str}{ANSI_RESET} \
             {ANSI_DIM}|{ANSI_RESET} tok {tok_str} \
             {ANSI_DIM}|{ANSI_RESET} cost {cost_color}{cost_str}{ANSI_RESET} \
             {ANSI_DIM}|{ANSI_RESET} {elapsed_str} \
             {ANSI_DIM}|{ANSI_RESET} turn {}",
            self.turns
        )
    }

    /// 在终端当前行原地刷新状态栏。
    pub fn write_hud_inline<W: Write>(&self, writer: &mut W, use_color: bool) -> io::Result<()> {
        let line = self.render_hud(use_color);
        if use_color {
            write!(writer, "\r\x1b[2K{line}")?;
        } else {
            writeln!(writer, "{line}")?;
        }
        writer.flush()
    }

    fn build_exceeded(
        &self,
        estimated_next_nanos: u128,
        cap_nanos: u128,
        phase: &'static str,
    ) -> BudgetExceeded {
        BudgetExceeded {
            model: self.model.clone(),
            turns: self.turns,
            total_input_tokens: self.total_input_tokens,
            total_cached_input_tokens: self.total_cached_input_tokens,
            total_output_tokens: self.total_output_tokens,
            spent_usd: nanos_to_usd(self.spent_nanos),
            estimated_next_usd: nanos_to_usd(estimated_next_nanos),
            max_cost_usd: nanos_to_usd(cap_nanos),
            elapsed: self.started_at.elapsed(),
            phase,
        }
    }
}

fn gauge_color(percent: f64) -> &'static str {
    if percent >= 85.0 {
        ANSI_RED_BOLD
    } else if percent >= 60.0 {
        ANSI_YELLOW
    } else {
        ANSI_GREEN
    }
}

fn nanos_to_usd(nanos: u128) -> f64 {
    (nanos as f64) / (NANOS_PER_USD as f64)
}

fn format_compact_tokens(tokens: u64) -> String {
    if tokens >= 1_000_000 {
        format!("{:.2}M", tokens as f64 / 1_000_000.0)
    } else if tokens >= 1_000 {
        format!("{:.1}k", tokens as f64 / 1_000.0)
    } else {
        tokens.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_hard_usd_circuit_breaker_at_exact_boundary_and_pre_request() {
        // claude-sonnet-4-5: $3/1M in, $15/1M out => 10k in ($0.03) + 1k out ($0.015) = $0.045
        let mut meter = BudgetMeter::new("claude-sonnet-4-5", Some(0.05), None).unwrap();

        // 首轮预检放行（预估 $0.03 < $0.05）
        let head = meter.check_before_request(10_000, 0).unwrap();
        assert!((head.remaining_usd.unwrap() - 0.05).abs() < 1e-6);

        // 第 1 轮入账 $0.045，剩余 $0.005
        let receipt = meter
            .record_turn(
                TokenUsage {
                    input_tokens: 10_000,
                    cached_input_tokens: 0,
                    output_tokens: 1_000,
                },
                11_000,
            )
            .unwrap();
        assert_eq!(receipt.turn, 1);
        assert!((receipt.total_cost_usd - 0.045).abs() < 1e-6);

        // 下轮预估 3k in ($0.009) 将使总额达到 $0.054 > $0.05 -> 请求前立刻熔断
        let tripped = meter.check_before_request(3_000, 0).unwrap_err();
        assert_eq!(tripped.phase, "pre-request gate");
        let report = tripped.format_report();
        assert!(report.contains("BUDGET HALTED"));
        assert!(report.contains("--max-cost"));

        // 若再入账 1k output ($0.015 -> 总计 $0.060 >= $0.05) -> 入账即熔断
        let post_err = meter
            .record_turn(
                TokenUsage {
                    input_tokens: 0,
                    cached_input_tokens: 0,
                    output_tokens: 1_000,
                },
                12_000,
            )
            .unwrap_err();
        assert_eq!(post_err.phase, "post-turn cap reached");
        assert!(meter.check_before_request(0, 0).is_err());
    }

    #[test]
    fn zero_budget_blocks_paid_models_but_allows_local_ollama_models() {
        let paid = BudgetMeter::new("gpt-4.1", Some(0.0), None).unwrap();
        assert!(paid.check_before_request(0, 0).is_err());

        let mut local = BudgetMeter::new("ollama/qwen2.5-coder", Some(0.0), None).unwrap();
        assert!(local.check_before_request(50_000, 4_000).is_ok());
        let receipt = local
            .record_turn(
                TokenUsage {
                    input_tokens: 50_000,
                    cached_input_tokens: 0,
                    output_tokens: 4_000,
                },
                54_000,
            )
            .unwrap();
        assert_eq!(receipt.total_cost_usd, 0.0);
    }

    #[test]
    fn renders_compact_hud_with_context_tokens_cost_and_elapsed() {
        let mut meter = BudgetMeter::new("gpt-4.1", Some(1.0), Some(100_000)).unwrap();
        meter
            .record_turn(
                TokenUsage {
                    input_tokens: 20_000,
                    cached_input_tokens: 0,
                    output_tokens: 5_000,
                },
                25_000,
            )
            .unwrap();
        let hud = meter.render_hud_at(Duration::from_millis(12_300), false);
        assert!(hud.contains("ctx 25.0% (25.0k/100.0k)"));
        assert!(hud.contains("tok 20.0k in / 5.0k out"));
        assert!(hud.contains("cost $0.0800/$1.0000"));
        assert!(hud.contains("12.3s"));
        assert!(hud.contains("turn 1"));
    }
}
