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
//!
//! 模板通知（一行一条告警）用 [`AlertTracker`]，webhook（整条消息一条告警）用 [`MessageTracker`]。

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
    /// 这次检查里第几条 key 相同的告警
    nth: usize,
    /// 条件开始成立的时间
    since: u64,
    fired: bool,
    text: String,
}

/// 主机这么久没被检查过，就当它已经不在了（没发掉线事件就消失的主机，比如动态注册的被清理掉）。
const STALE_SECS: u64 = 24 * 3600;

/// 每台主机一份状态 `T`，带上一次检查的时间。
#[derive(Debug)]
struct Hosts<T> {
    map: HashMap<String, (u64, T)>,
    /// 上一次清理过期主机的时间
    pruned: u64,
}

impl<T: Default> Hosts<T> {
    fn new() -> Self {
        Self {
            map: HashMap::new(),
            pruned: 0,
        }
    }

    /// `host` 在 `now` 这次检查要用的状态，过期的状态作废。
    fn check(&mut self, host: &str, now: u64) -> &mut T {
        if now.saturating_sub(self.pruned) >= STALE_SECS / 2 {
            self.pruned = now;
            self.map
                .retain(|_, (checked, _)| now.saturating_sub(*checked) < STALE_SECS);
        }

        let (checked, state) = self.map.entry(host.to_string()).or_default();
        if now.saturating_sub(*checked) >= STALE_SECS {
            *state = T::default();
        }
        *checked = now;
        state
    }

    fn remove(&mut self, host: &str) {
        self.map.remove(host);
    }
}

#[derive(Debug)]
pub struct AlertTracker {
    hold_secs: u64,
    // 每台主机的告警很少，用 Vec 保持先后顺序
    hosts: Hosts<Vec<AlertState>>,
}

impl AlertTracker {
    /// `hold_secs`：条件持续多少秒才触发，0 为立即触发。
    pub fn new(hold_secs: u64) -> Self {
        Self {
            hold_secs,
            hosts: Hosts::new(),
        }
    }

    /// 记录 `host` 在 `now`（unix 秒）这次检查时成立的告警。
    pub fn update(&mut self, host: &str, now: u64, active: Vec<Alert>) -> Transition {
        let mut out = Transition::default();

        // key 相同的告警（比如两块盘各一行，或者多行消息里重复的 <pre>）按出现的次序区分，
        // 各算各的，发出去的顺序也和模板里一致
        let mut current: Vec<(usize, Alert)> = Vec::with_capacity(active.len());
        for alert in active {
            let nth = current.iter().filter(|(_, o)| o.key == alert.key).count();
            current.push((nth, alert));
        }

        let states = self.hosts.check(host, now);

        // 不再成立：触发过的发恢复，还在等待的直接丢掉（下次重新计时）
        states.retain_mut(|state| {
            if current.iter().any(|(nth, o)| *nth == state.nth && o.key == state.key) {
                return true;
            }
            if state.fired {
                out.recovered.push(std::mem::take(&mut state.text));
            }
            false
        });

        for (nth, alert) in current {
            let idx = states
                .iter()
                .position(|o| o.nth == nth && o.key == alert.key)
                .unwrap_or_else(|| {
                    states.push(AlertState {
                        key: alert.key.clone(),
                        nth,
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

        out
    }

    /// 忘掉 `host` 的全部告警状态，不产生恢复通知（主机掉线时用）。
    pub fn clear(&mut self, host: &str) {
        self.hosts.remove(host);
    }
}

/// 一次检查后「整条消息」要做什么。
#[derive(Debug, PartialEq, Eq)]
pub enum MessageChange {
    None,
    /// 发出这条消息
    Send(String),
    /// 不再告警了，内容是最后一次发出的消息
    Recovered(String),
}

#[derive(Debug, Default)]
struct MessageState {
    /// 最后一次发出的消息
    sent: Option<Alert>,
    /// 和已发出的不一样、还没等满的消息：key 和开始时间
    waiting: Option<(String, u64)>,
}

/// 把一整条消息当作一条告警来跟踪（webhook 用，脚本返回的结构拆不成一条条告警）。
///
/// 和 [`AlertTracker`] 的区别是消息内容会变（比如又多了一个条件）：
/// 变化后的消息自己持续满 `hold_secs` 才发并取代已发出的那条，
/// 等待期间已发出的那条仍然算数，变回去不重发，全部解除时按它发恢复。
#[derive(Debug)]
pub struct MessageTracker {
    hold_secs: u64,
    hosts: Hosts<MessageState>,
}

impl MessageTracker {
    pub fn new(hold_secs: u64) -> Self {
        Self {
            hold_secs,
            hosts: Hosts::new(),
        }
    }

    /// 记录 `host` 在 `now` 这次检查时要发的消息，`None` 为不需要发。
    pub fn update(&mut self, host: &str, now: u64, current: Option<String>) -> MessageChange {
        let state = self.hosts.check(host, now);

        let Some(text) = current else {
            state.waiting = None;
            return state
                .sent
                .take()
                .map_or(MessageChange::None, |sent| MessageChange::Recovered(sent.text));
        };

        let key = alert_key(&text);
        if state.sent.as_ref().is_some_and(|sent| sent.key == key) {
            state.waiting = None;
            return MessageChange::None;
        }

        let since = match &state.waiting {
            Some((waiting, since)) if *waiting == key => *since,
            _ => now,
        };
        if now.saturating_sub(since) < self.hold_secs {
            state.waiting = Some((key, since));
            return MessageChange::None;
        }

        state.waiting = None;
        state.sent = Some(Alert {
            key,
            text: text.clone(),
        });
        MessageChange::Send(text)
    }

    /// 忘掉 `host` 的状态，不产生恢复通知（主机掉线时用）。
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
    fn lines_with_the_same_key_are_separate_alerts() {
        let mut t = AlertTracker::new(0);
        let a = "磁盘 nvme0n1 使用率 91%";
        let b = "磁盘 nvme1n1 使用率 95%";
        assert_eq!(t.update("h1", 1000, active(&[a])), fired(&[a]));
        assert_eq!(t.update("h1", 1030, active(&[a, b])), fired(&[b]));
        assert_eq!(t.update("h1", 1060, active(&[a, b])), Transition::default());
        assert_eq!(t.update("h1", 1090, active(&[a])), recovered(&[b]));
    }

    #[test]
    fn repeated_lines_keep_their_order() {
        let mut t = AlertTracker::new(0);
        let lines = ["<pre>", "内存 85%", "</pre>", "<pre>", "硬盘 91%", "</pre>"];
        assert_eq!(t.update("h1", 1000, active(&lines)), fired(&lines));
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

    const HDD_MSG: &str = r#"{"text":"hdd 85"}"#;
    const BOTH_MSG: &str = r#"{"text":"cpu 95.0 | hdd 86"}"#;

    fn msg(text: &str) -> Option<String> {
        Some(text.to_string())
    }

    fn send(text: &str) -> MessageChange {
        MessageChange::Send(text.to_string())
    }

    fn message_recovered(text: &str) -> MessageChange {
        MessageChange::Recovered(text.to_string())
    }

    #[test]
    fn message_is_sent_once_after_the_hold_time() {
        let mut t = MessageTracker::new(300);
        assert_eq!(t.update("h1", 1000, msg(HDD_MSG)), MessageChange::None);
        assert_eq!(t.update("h1", 1299, msg(HDD_MSG)), MessageChange::None);
        assert_eq!(t.update("h1", 1300, msg(HDD_MSG)), send(HDD_MSG));
        // 数字变了还是同一条
        assert_eq!(t.update("h1", 1330, msg(r#"{"text":"hdd 99"}"#)), MessageChange::None);
    }

    #[test]
    fn message_cleared_before_it_was_sent_is_dropped() {
        let mut t = MessageTracker::new(300);
        t.update("h1", 1000, msg(HDD_MSG));
        assert_eq!(t.update("h1", 1100, None), MessageChange::None);
        // 重新计时
        assert_eq!(t.update("h1", 1200, msg(HDD_MSG)), MessageChange::None);
        assert_eq!(t.update("h1", 1400, msg(HDD_MSG)), MessageChange::None);
        assert_eq!(t.update("h1", 1500, msg(HDD_MSG)), send(HDD_MSG));
    }

    #[test]
    fn recovery_carries_the_last_sent_message() {
        let mut t = MessageTracker::new(0);
        t.update("h1", 1000, msg(HDD_MSG));
        assert_eq!(t.update("h1", 1030, None), message_recovered(HDD_MSG));
        assert_eq!(t.update("h1", 1060, None), MessageChange::None);
        assert_eq!(t.update("h1", 1090, msg(HDD_MSG)), send(HDD_MSG));
    }

    #[test]
    fn changed_message_waits_its_own_hold_time_then_replaces_the_sent_one() {
        let mut t = MessageTracker::new(300);
        t.update("h1", 1000, msg(HDD_MSG));
        t.update("h1", 1300, msg(HDD_MSG));
        assert_eq!(t.update("h1", 2000, msg(BOTH_MSG)), MessageChange::None);
        assert_eq!(t.update("h1", 2300, msg(BOTH_MSG)), send(BOTH_MSG));
        assert_eq!(t.update("h1", 2330, msg(BOTH_MSG)), MessageChange::None);
        assert_eq!(t.update("h1", 2360, None), message_recovered(BOTH_MSG));
    }

    #[test]
    fn brief_change_back_to_the_sent_message_sends_nothing() {
        let mut t = MessageTracker::new(300);
        t.update("h1", 1000, msg(HDD_MSG));
        t.update("h1", 1300, msg(HDD_MSG));
        // CPU 尖峰让消息变了一下，又变回已发出的那条
        assert_eq!(t.update("h1", 2000, msg(BOTH_MSG)), MessageChange::None);
        assert_eq!(t.update("h1", 2030, msg(HDD_MSG)), MessageChange::None);
        assert_eq!(t.update("h1", 2400, msg(HDD_MSG)), MessageChange::None);
        // 之后再变，要重新等满
        assert_eq!(t.update("h1", 2430, msg(BOTH_MSG)), MessageChange::None);
        assert_eq!(t.update("h1", 2700, msg(BOTH_MSG)), MessageChange::None);
        assert_eq!(t.update("h1", 2730, msg(BOTH_MSG)), send(BOTH_MSG));
    }

    #[test]
    fn clearing_while_a_changed_message_waits_recovers_the_sent_one() {
        let mut t = MessageTracker::new(300);
        t.update("h1", 1000, msg(HDD_MSG));
        t.update("h1", 1300, msg(HDD_MSG));
        t.update("h1", 2000, msg(BOTH_MSG));
        assert_eq!(t.update("h1", 2030, None), message_recovered(HDD_MSG));
    }

    #[test]
    fn message_clear_forgets_the_host_without_recovery() {
        let mut t = MessageTracker::new(0);
        t.update("h1", 1000, msg(HDD_MSG));
        t.update("h2", 1000, msg(HDD_MSG));
        t.clear("h1");
        assert_eq!(t.update("h1", 1030, None), MessageChange::None);
        assert_eq!(t.update("h2", 1030, None), message_recovered(HDD_MSG));
    }

    #[test]
    fn message_of_a_host_not_checked_for_a_day_is_forgotten() {
        let mut t = MessageTracker::new(0);
        t.update("gone", 1000, msg(HDD_MSG));
        assert_eq!(t.update("gone", 1000 + STALE_SECS, None), MessageChange::None);
    }
}
