#![deny(warnings)]
//! tgbot / wechat / email 共用的模板通知流程。

use anyhow::Result;
use log::info;
use minijinja::context;
use serde::Serialize;
use std::sync::Mutex;

use crate::jinja::{render_template, render_template_strict};
use crate::notifier::alert::{alerts_from_lines, AlertTracker};
use crate::notifier::{get_tag, Event, HostStat, Notifier};

/// 自定义告警恢复时用的模板 tag，也是 webhook 脚本里的 event 名。
pub const TAG_RECOVERED: &str = "CustomRecovered";

/// 配置里没写 `recover_tpl` 时的恢复通知，`{{alert}}` 为触发时发出的告警内容。
pub fn default_recover_tpl() -> String {
    "😌 {{host.location}} {{host.name}} 告警已恢复\n{{alert}}".to_string()
}

/// 渲染 `e` 对应的模板并发送。
///
/// 上下线通知原样发送；自定义告警（`custom_tpl`）渲染出的每一行是一条告警，
/// 经 `alerts` 去重：持续满设定时长才发、只发一次、解除后发一次恢复。
pub fn notify_by_tpl<N, C>(
    notifier: &N,
    config: &C,
    title: &str,
    alerts: &Mutex<AlertTracker>,
    e: &Event,
    stat: &HostStat,
    now: u64,
) -> Result<()>
where
    N: Notifier + ?Sized,
    C: Serialize,
{
    let kind = notifier.kind();

    if !matches!(e, Event::Custom) {
        if matches!(e, Event::NodeDown) {
            // 掉线期间没有自定义告警检查，掉线不算恢复，重新上线后从头计时
            alerts.lock().unwrap().clear(&stat.name);
        }
        let content = render_template(
            kind,
            get_tag(e),
            context!(host => stat, config => config, ip_info => stat.ip_info, sys_info => stat.sys_info),
            true,
        )?;
        return notifier.send_notify(content);
    }

    // 渲染失败时保持原状态，不能当成「条件已解除」
    let content = render_template_strict(
        kind,
        get_tag(e),
        context!(host => stat, config => config, ip_info => stat.ip_info, sys_info => stat.sys_info),
    )?;
    let active = alerts_from_lines(&content);
    info!("render.custom.tpl => {active:?}");

    let change = alerts.lock().unwrap().update(&stat.name, now, active);

    if !change.fired.is_empty() {
        notifier.send_notify(format!("{title}\n{}", change.fired.join("\n")))?;
    }

    if !change.recovered.is_empty() {
        let content = render_template(
            kind,
            TAG_RECOVERED,
            context!(
                host => stat,
                config => config,
                ip_info => stat.ip_info,
                sys_info => stat.sys_info,
                alert => change.recovered.join("\n"),
            ),
            true,
        )?;
        // recover_tpl 置空则不发恢复通知
        if !content.is_empty() {
            notifier.send_notify(format!("{title}\n{content}"))?;
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jinja::add_template;

    const CUSTOM_TPL: &str = r"
{% if host.cpu > 90 %}
<pre>😲 {{host.name}} CPU 超90%, 当前{{ host.cpu | round }}%</pre>
{% endif %}

{% if host.hdd_used / host.hdd_total > 0.8 %}
<pre>😲 {{host.name}} 硬盘超80%, 当前{{ (100 * host.hdd_used / host.hdd_total) | round }}%</pre>
{% endif %}
";

    #[derive(Serialize)]
    struct Cfg {
        title: &'static str,
    }
    const CFG: Cfg = Cfg { title: "❗Title" };

    struct Fake {
        kind: &'static str,
        sent: Mutex<Vec<String>>,
        alerts: Mutex<AlertTracker>,
    }

    impl Notifier for Fake {
        fn kind(&self) -> &'static str {
            self.kind
        }
        fn notify(&self, _e: &Event, _stat: &HostStat) -> Result<()> {
            unreachable!()
        }
        fn send_notify(&self, content: String) -> Result<()> {
            self.sent.lock().unwrap().push(content);
            Ok(())
        }
    }

    impl Fake {
        /// 模板是全局注册的，每个测试用自己的 kind。
        fn new(kind: &'static str, custom_tpl: &str, recover_tpl: &str, hold_secs: u64) -> Self {
            add_template(
                kind,
                get_tag(&Event::NodeUp),
                "{{config.title}} up {{host.name}}".into(),
            );
            add_template(
                kind,
                get_tag(&Event::NodeDown),
                "{{config.title}} down {{host.name}}".into(),
            );
            add_template(kind, get_tag(&Event::Custom), custom_tpl.into());
            add_template(kind, TAG_RECOVERED, recover_tpl.into());
            Self {
                kind,
                sent: Mutex::new(Vec::new()),
                alerts: Mutex::new(AlertTracker::new(hold_secs)),
            }
        }

        fn notify_at(&self, now: u64, e: &Event, stat: &HostStat) {
            notify_by_tpl(self, &CFG, CFG.title, &self.alerts, e, stat, now).unwrap();
        }

        /// 取走到目前为止发出的通知。
        fn take_sent(&self) -> Vec<String> {
            std::mem::take(&mut *self.sent.lock().unwrap())
        }
    }

    fn host(cpu: f64, hdd_used: u64) -> HostStat {
        HostStat {
            name: "h1".into(),
            location: "🏠".into(),
            cpu,
            hdd_used,
            hdd_total: 100,
            ..Default::default()
        }
    }

    const NO_SEND: Vec<String> = Vec::new();

    #[test]
    fn custom_alert_is_sent_once_while_it_lasts() {
        let n = Fake::new("t_once", CUSTOM_TPL, &default_recover_tpl(), 0);

        n.notify_at(1000, &Event::Custom, &host(95.0, 10));
        assert_eq!(n.take_sent(), ["❗Title\n<pre>😲 h1 CPU 超90%, 当前95.0%</pre>"]);

        n.notify_at(1030, &Event::Custom, &host(97.0, 10));
        n.notify_at(1060, &Event::Custom, &host(93.0, 10));
        assert_eq!(n.take_sent(), NO_SEND);
    }

    #[test]
    fn custom_alert_waits_for_the_hold_time() {
        let n = Fake::new("t_hold", CUSTOM_TPL, &default_recover_tpl(), 300);

        n.notify_at(1000, &Event::Custom, &host(95.0, 10));
        n.notify_at(1150, &Event::Custom, &host(95.0, 10));
        // 瞬时尖峰过去了，什么都不发
        n.notify_at(1180, &Event::Custom, &host(20.0, 10));
        assert_eq!(n.take_sent(), NO_SEND);

        n.notify_at(2000, &Event::Custom, &host(95.0, 10));
        n.notify_at(2300, &Event::Custom, &host(96.0, 10));
        assert_eq!(n.take_sent(), ["❗Title\n<pre>😲 h1 CPU 超90%, 当前96.0%</pre>"]);
    }

    #[test]
    fn recovery_is_sent_once_with_the_original_alert() {
        let n = Fake::new("t_recover", CUSTOM_TPL, &default_recover_tpl(), 0);

        n.notify_at(1000, &Event::Custom, &host(95.0, 85));
        assert_eq!(
            n.take_sent(),
            ["❗Title\n<pre>😲 h1 CPU 超90%, 当前95.0%</pre>\n<pre>😲 h1 硬盘超80%, 当前85.0%</pre>"]
        );

        // CPU 恢复，硬盘仍在告警
        n.notify_at(1030, &Event::Custom, &host(20.0, 85));
        assert_eq!(
            n.take_sent(),
            ["❗Title\n😌 🏠 h1 告警已恢复\n<pre>😲 h1 CPU 超90%, 当前95.0%</pre>"]
        );

        n.notify_at(1060, &Event::Custom, &host(20.0, 85));
        assert_eq!(n.take_sent(), NO_SEND);
    }

    #[test]
    fn multi_line_alerts_keep_their_lines_in_order() {
        let tpl = r"
{% if host.cpu > 90 %}
<pre>
😲 {{host.name}} CPU 超90%
当前 {{ host.cpu | round }}%
</pre>
{% endif %}
{% if host.hdd_used > 80 %}
<pre>
😲 {{host.name}} 硬盘超80%
当前 {{ host.hdd_used }}%
</pre>
{% endif %}
";
        let n = Fake::new("t_multi_line", tpl, &default_recover_tpl(), 0);

        n.notify_at(1000, &Event::Custom, &host(95.0, 85));
        assert_eq!(
            n.take_sent(),
            ["❗Title\n<pre>\n😲 h1 CPU 超90%\n当前 95.0%\n</pre>\n<pre>\n😲 h1 硬盘超80%\n当前 85%\n</pre>"]
        );

        // 后一条先恢复，前一条还在
        n.notify_at(1030, &Event::Custom, &host(95.0, 10));
        assert_eq!(
            n.take_sent(),
            ["❗Title\n😌 🏠 h1 告警已恢复\n<pre>\n😲 h1 硬盘超80%\n当前 85%\n</pre>"]
        );
    }

    #[test]
    fn empty_recover_tpl_turns_recovery_off() {
        let n = Fake::new("t_no_recover", CUSTOM_TPL, "", 0);

        n.notify_at(1000, &Event::Custom, &host(95.0, 10));
        n.take_sent();
        n.notify_at(1030, &Event::Custom, &host(20.0, 10));
        assert_eq!(n.take_sent(), NO_SEND);

        // 恢复过了，再超限照常触发
        n.notify_at(1060, &Event::Custom, &host(95.0, 10));
        assert_eq!(n.take_sent().len(), 1);
    }

    #[test]
    fn node_events_are_sent_as_rendered() {
        let n = Fake::new("t_node", CUSTOM_TPL, &default_recover_tpl(), 0);

        n.notify_at(1000, &Event::NodeDown, &host(0.0, 10));
        n.notify_at(1100, &Event::NodeUp, &host(0.0, 10));
        assert_eq!(n.take_sent(), ["❗Title down h1", "❗Title up h1"]);
    }

    #[test]
    fn going_offline_forgets_alerts_without_recovery() {
        let n = Fake::new("t_offline", CUSTOM_TPL, &default_recover_tpl(), 0);

        n.notify_at(1000, &Event::Custom, &host(95.0, 10));
        n.notify_at(1030, &Event::NodeDown, &host(95.0, 10));
        n.take_sent();

        // 重新上线后条件已解除：不发恢复
        n.notify_at(1100, &Event::NodeUp, &host(20.0, 10));
        n.notify_at(1130, &Event::Custom, &host(20.0, 10));
        assert_eq!(n.take_sent(), ["❗Title up h1"]);
    }

    #[test]
    fn a_failed_render_is_not_taken_as_recovery() {
        // tcp_count 为 0 时整除报错，模板渲染失败
        let tpl = format!("{CUSTOM_TPL}{{% set x = 1 // host.tcp_count %}}");
        let n = Fake::new("t_render_err", &tpl, &default_recover_tpl(), 0);
        let ok = HostStat {
            tcp_count: 1,
            ..host(95.0, 10)
        };

        n.notify_at(1000, &Event::Custom, &ok);
        n.take_sent();

        let failed = notify_by_tpl(&n, &CFG, CFG.title, &n.alerts, &Event::Custom, &host(95.0, 10), 1030);
        assert!(failed.is_err());
        n.notify_at(1060, &Event::Custom, &ok);
        assert_eq!(n.take_sent(), NO_SEND);
    }
}
