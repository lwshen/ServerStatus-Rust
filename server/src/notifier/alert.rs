#![deny(warnings)]
//! 自定义告警的去重 / 持续时长 / 恢复 状态机。
//!
//! 条件本身写在各通知器的模板或脚本里，这里只关心「这次检查时哪些告警成立」：
//! 每次检查把当前成立的告警（key + 文本）交给 [`AlertTracker::update`]，
//! 它返回这次需要发出的「触发」和「恢复」。
//!
//! - 等待中：条件刚成立，还没持续满 `hold_secs`，不发通知
//! - 已触发：持续满 `hold_secs` 时发一次，之后条件一直成立也不再发
//! - 已恢复：已触发的告警不再成立时发一次恢复，然后忘掉它

use std::collections::HashMap;

/// 一条当前成立的告警。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Alert {
    /// 告警身份，同一个 key 视为同一条告警
    pub key: String,
    /// 通知里展示的文本
    pub text: String,
}

/// 一次检查的结果，里面都是要发出去的文本。
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Transition {
    /// 这次新触发的告警
    pub fired: Vec<String>,
    /// 这次恢复的告警（触发时发出去的那份文本）
    pub recovered: Vec<String>,
}

#[derive(Debug)]
struct AlertState {
    key: String,
    /// 条件开始成立的时间
    since: u64,
    fired: bool,
    text: String,
}

#[derive(Debug, Default)]
struct HostAlerts {
    /// 上一次检查的时间
    checked: u64,
    // 每台主机的告警很少，用 Vec 保持模板里的先后顺序
    states: Vec<AlertState>,
}

/// 主机这么久没被检查过，就当它已经不在了（没发掉线事件就消失的主机，比如动态注册的被清理掉）。
const STALE_SECS: u64 = 24 * 3600;

#[derive(Debug)]
pub struct AlertTracker {
    hold_secs: u64,
    hosts: HashMap<String, HostAlerts>,
    /// 上一次清理过期主机的时间
    pruned: u64,
}

impl AlertTracker {
    /// `hold_secs`：条件持续多少秒才触发，0 为立即触发。
    pub fn new(hold_secs: u64) -> Self {
        Self {
            hold_secs,
            hosts: HashMap::new(),
            pruned: 0,
        }
    }

    /// 记录 `host` 在 `now`（unix 秒）这次检查时成立的告警。
    pub fn update(&mut self, host: &str, now: u64, active: Vec<Alert>) -> Transition {
        let mut out = Transition::default();

        // 同一次检查里 key 相同的行算同一条告警
        let mut current: Vec<Alert> = Vec::with_capacity(active.len());
        for alert in active {
            if let Some(same) = current.iter_mut().find(|o| o.key == alert.key) {
                same.text.push('\n');
                same.text.push_str(&alert.text);
            } else {
                current.push(alert);
            }
        }

        if now.saturating_sub(self.pruned) >= STALE_SECS / 2 {
            self.pruned = now;
            self.hosts.retain(|_, o| now.saturating_sub(o.checked) < STALE_SECS);
        }

        let entry = self.hosts.entry(host.to_string()).or_default();
        if now.saturating_sub(entry.checked) >= STALE_SECS {
            entry.states.clear();
        }
        entry.checked = now;
        let states = &mut entry.states;

        // 不再成立：触发过的发恢复，还在等待的直接丢掉（下次重新计时）
        states.retain_mut(|state| {
            if current.iter().any(|o| o.key == state.key) {
                return true;
            }
            if state.fired {
                out.recovered.push(std::mem::take(&mut state.text));
            }
            false
        });

        for alert in current {
            let idx = states.iter().position(|o| o.key == alert.key).unwrap_or_else(|| {
                states.push(AlertState {
                    key: alert.key.clone(),
                    since: now,
                    fired: false,
                    text: String::new(),
                });
                states.len() - 1
            });
            let state = &mut states[idx];
            if !state.fired && now.saturating_sub(state.since) >= self.hold_secs {
                state.fired = true;
                state.text.clone_from(&alert.text);
                out.fired.push(alert.text);
            }
        }

        if states.is_empty() {
            self.hosts.remove(host);
        }

        out
    }

    /// 忘掉 `host` 的全部告警状态，不产生恢复通知（主机掉线时用）。
    pub fn clear(&mut self, host: &str) {
        self.hosts.remove(host);
    }
}

/// 告警身份：把数字抹掉后的文本。
///
/// 告警文本里通常带实时数值（「当前 63%」），每次检查都不一样，
/// 抹掉数字后同一条规则渲染出来的文本才稳定。
pub fn alert_key(text: &str) -> String {
    let mut key = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if !c.is_ascii_digit() {
            key.push(c);
            continue;
        }
        // 一整个数字（含小数部分）换成一个 #
        key.push('#');
        loop {
            while chars.next_if(char::is_ascii_digit).is_some() {}
            let mut rest = chars.clone();
            if rest.next() == Some('.') && rest.next().is_some_and(|d| d.is_ascii_digit()) {
                chars.next();
            } else {
                break;
            }
        }
    }
    key
}

/// 把渲染后的模板内容拆成告警，每个非空行一条。
pub fn alerts_from_lines(content: &str) -> Vec<Alert> {
    content
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(|line| Alert {
            key: alert_key(line),
            text: line.to_string(),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const MEM: &str = "😲 h1 主机内存使用率超80%, 当前85%";
    const HDD: &str = "😲 h1 主机硬盘使用率超80%, 当前91%";

    fn active(lines: &[&str]) -> Vec<Alert> {
        alerts_from_lines(&lines.join("\n"))
    }

    fn fired(lines: &[&str]) -> Transition {
        Transition {
            fired: lines.iter().map(ToString::to_string).collect(),
            recovered: Vec::new(),
        }
    }

    fn recovered(lines: &[&str]) -> Transition {
        Transition {
            fired: Vec::new(),
            recovered: lines.iter().map(ToString::to_string).collect(),
        }
    }

    #[test]
    fn fires_at_first_check_when_no_hold() {
        let mut t = AlertTracker::new(0);
        assert_eq!(t.update("h1", 1000, active(&[MEM])), fired(&[MEM]));
    }

    #[test]
    fn waits_until_condition_has_held_long_enough() {
        let mut t = AlertTracker::new(300);
        assert_eq!(t.update("h1", 1000, active(&[MEM])), Transition::default());
        assert_eq!(t.update("h1", 1299, active(&[MEM])), Transition::default());
        assert_eq!(t.update("h1", 1300, active(&[MEM])), fired(&[MEM]));
    }

    #[test]
    fn a_gap_in_the_condition_restarts_the_wait() {
        let mut t = AlertTracker::new(300);
        t.update("h1", 1000, active(&[MEM]));
        // 中间有一次检查不成立：既不恢复（还没触发过），也要重新计时
        assert_eq!(t.update("h1", 1200, active(&[])), Transition::default());
        assert_eq!(t.update("h1", 1250, active(&[MEM])), Transition::default());
        assert_eq!(t.update("h1", 1400, active(&[MEM])), Transition::default());
        assert_eq!(t.update("h1", 1550, active(&[MEM])), fired(&[MEM]));
    }

    #[test]
    fn stays_silent_while_the_alert_keeps_firing() {
        let mut t = AlertTracker::new(0);
        t.update("h1", 1000, active(&[MEM]));
        // 数值变了，还是同一条告警
        let later = "😲 h1 主机内存使用率超80%, 当前97.5%";
        assert_eq!(t.update("h1", 1030, active(&[later])), Transition::default());
        assert_eq!(t.update("h1", 9999, active(&[MEM])), Transition::default());
    }

    #[test]
    fn recovers_once_then_can_fire_again() {
        let mut t = AlertTracker::new(0);
        t.update("h1", 1000, active(&[MEM]));
        assert_eq!(t.update("h1", 1030, active(&[])), recovered(&[MEM]));
        assert_eq!(t.update("h1", 1060, active(&[])), Transition::default());
        assert_eq!(t.update("h1", 1090, active(&[MEM])), fired(&[MEM]));
    }

    #[test]
    fn recovery_carries_the_text_that_was_sent() {
        let mut t = AlertTracker::new(0);
        t.update("h1", 1000, active(&[MEM]));
        t.update("h1", 1030, active(&["😲 h1 主机内存使用率超80%, 当前99%"]));
        assert_eq!(t.update("h1", 1060, active(&[])), recovered(&[MEM]));
    }

    #[test]
    fn a_firing_alert_does_not_hide_another_one() {
        let mut t = AlertTracker::new(300);
        t.update("h1", 1000, active(&[HDD]));
        assert_eq!(t.update("h1", 1300, active(&[HDD])), fired(&[HDD]));
        // 硬盘告警已经触发很久，之后内存也超了
        assert_eq!(t.update("h1", 50_000, active(&[MEM, HDD])), Transition::default());
        assert_eq!(t.update("h1", 50_300, active(&[MEM, HDD])), fired(&[MEM]));
        // 内存恢复，硬盘仍在告警
        assert_eq!(t.update("h1", 50_330, active(&[HDD])), recovered(&[MEM]));
        assert_eq!(t.update("h1", 50_360, active(&[])), recovered(&[HDD]));
    }

    #[test]
    fn hosts_are_tracked_separately() {
        let mut t = AlertTracker::new(0);
        t.update("h1", 1000, active(&[MEM]));
        assert_eq!(t.update("h2", 1000, active(&[MEM])), fired(&[MEM]));
        assert_eq!(t.update("h2", 1030, active(&[])), recovered(&[MEM]));
        assert_eq!(t.update("h1", 1030, active(&[MEM])), Transition::default());
    }

    #[test]
    fn clear_forgets_alerts_without_recovery() {
        let mut t = AlertTracker::new(300);
        t.update("h1", 1000, active(&[HDD]));
        t.update("h1", 1300, active(&[HDD]));
        t.update("h1", 1310, active(&[MEM, HDD]));
        t.clear("h1");
        // 掉线不算恢复；重新上线后从头计时
        assert_eq!(t.update("h1", 1400, active(&[MEM, HDD])), Transition::default());
        assert_eq!(t.update("h1", 1700, active(&[MEM, HDD])), fired(&[MEM, HDD]));
    }

    #[test]
    fn a_host_not_checked_for_a_day_is_forgotten() {
        const DAY: u64 = 24 * 3600;
        let mut t = AlertTracker::new(0);
        t.update("gone", 1000, active(&[MEM]));
        t.update("h1", 1000, active(&[HDD]));
        // gone 没发掉线事件就消失了（比如动态注册的主机被清理），h1 一直在检查
        t.update("h1", 1000 + DAY / 2, active(&[HDD]));
        t.update("h1", 1000 + DAY, active(&[HDD]));
        // 很久以后同名主机回来：不发恢复，按新告警处理
        assert_eq!(t.update("gone", 1030 + DAY, active(&[])), Transition::default());
        assert_eq!(t.update("gone", 1060 + DAY, active(&[MEM])), fired(&[MEM]));
        assert_eq!(t.update("h1", 1060 + DAY, active(&[])), recovered(&[HDD]));
    }

    #[test]
    fn same_key_twice_in_one_check_is_one_alert() {
        let mut t = AlertTracker::new(0);
        let a = "磁盘 nvme0n1 使用率 91%";
        let b = "磁盘 nvme1n1 使用率 95%";
        assert_eq!(t.update("h1", 1000, active(&[a, b])), fired(&[&format!("{a}\n{b}")]));
        assert_eq!(t.update("h1", 1030, active(&[a, b])), Transition::default());
    }

    #[test]
    fn key_ignores_numbers_only() {
        assert_eq!(alert_key("内存 当前85%"), alert_key("内存 当前97.5%"));
        assert_eq!(alert_key("load 0.5 / 12"), alert_key("load 13.25 / 4"));
        assert_ne!(alert_key("内存 当前85%"), alert_key("硬盘 当前85%"));
        // 句末的点不是小数点
        assert_ne!(alert_key("up 5."), alert_key("up 5"));
    }

    #[test]
    fn lines_become_alerts_and_blank_lines_are_dropped() {
        let alerts = alerts_from_lines(&format!("\n  {MEM}  \n\n{HDD}\n"));
        assert_eq!(
            alerts,
            vec![
                Alert {
                    key: alert_key(MEM),
                    text: MEM.to_string()
                },
                Alert {
                    key: alert_key(HDD),
                    text: HDD.to_string()
                },
            ]
        );
    }
}
