#![deny(warnings)]
//! tgbot / wechat / email 共用的模板通知流程。

use anyhow::Result;
use log::info;
use minijinja::context;
use serde::Serialize;
use std::fmt::Write as _;
use std::sync::Mutex;

use crate::jinja::{render_template, render_template_strict, JINJA_ENV};
use crate::notifier::alert::{alert_key, alerts_from_lines, Alert, AlertTracker};
use crate::notifier::{get_tag, Event, HostStat, Notifier};

/// 行号标记：`MARK_START` + 行号 + `MARK_END`。
const MARK_START: char = '\u{1}';
const MARK_END: char = '\u{2}';

/// 自定义告警恢复时用的模板 tag，也是 webhook 脚本里的 event 名。
pub const TAG_RECOVERED: &str = "CustomRecovered";

/// 配置里没写 `recover_tpl` 时的恢复通知，`{{alert}}` 为触发时发出的告警内容。
pub fn default_recover_tpl() -> String {
    "😌 {{host.location}} {{host.name}} 告警已恢复\n{{alert}}".to_string()
}

/// 注册 `kind` 的自定义告警模板。
///
/// 告警要有不随其它告警变化的身份，渲染结果的文本做不到（只差数字的两行分不清），
/// 所以给模板每个源码行的行首加上带行号的标记，渲染后按标记把内容对回源码行。
pub fn add_custom_template(kind: &str, tpl: &str) {
    let name = format!("{kind}.{}", get_tag(&Event::Custom));
    let mut env = JINJA_ENV.lock().unwrap();
    if let Some(marked) = mark_lines(tpl) {
        if env.add_template_owned(name.clone(), marked).is_ok() {
            return;
        }
    }
    // 加不了标记就用原模板，告警退回按文本识别；原模板有语法错误和其它模板一样直接报错
    env.add_template_owned(name, tpl.to_string()).unwrap();
}

/// 给模板加上行号标记；不能保证渲染结果不变时返回 `None`。
///
/// 标记加在每个源码行的行首和每个 `{% %}` 标签之后：一段文字只有和它前面的标记处在
/// 同一个分支里，才能保证「文字渲染出来了，标记也一定在」，所以行首的标记不够
/// （`{% endif %}` 开头的行，行首还在上一个分支里）。
/// 标记只能加在模板的普通文本里：跨行的 `{{ }}`、`{% %}`、`{# #}` 内部不加。
fn mark_lines(src: &str) -> Option<String> {
    if src.contains([MARK_START, MARK_END]) {
        return None;
    }

    let mut out = String::with_capacity(src.len() + 64);
    let mut line = 1;
    let mut at_line_start = true;
    // 所在定界符的结束符和内容的起始位置，None 为普通文本
    let mut inside: Option<(&str, usize)> = None;
    // 定界符里的字符串字面量用的引号
    let mut quote: Option<char> = None;
    // `{{ }}` 里字典字面量的嵌套层数，`{{ {'a': {'b': 1}} }}` 里的 }} 不是结束符
    let mut braces = 0_usize;

    let mut i = 0;
    while let Some(c) = src[i..].chars().next() {
        let rest = &src[i..];

        if at_line_start && inside.is_none() {
            write!(out, "{MARK_START}{line}{MARK_END}").ok()?;
        }
        at_line_start = false;

        match inside {
            None => {
                let close = match rest.get(..2) {
                    Some("{{") => Some("}}"),
                    Some("{%") => Some("%}"),
                    Some("{#") => Some("#}"),
                    _ => None,
                };
                if let Some(close) = close {
                    // 空白控制（{%- 之类）会把标记两边的换行一起处理，结果会变
                    if rest[2..].starts_with(['-', '+']) {
                        return None;
                    }
                    inside = Some((close, i + 2));
                    out.push_str(&rest[..2]);
                    i += 2;
                    continue;
                }
            }
            Some((close, start)) => {
                if let Some(q) = quote {
                    if c == '\\' {
                        // 转义的下一个字符原样带过
                        let escaped = rest[1..].chars().next().map_or(0, char::len_utf8);
                        out.push_str(&rest[..1 + escaped]);
                        i += 1 + escaped;
                        continue;
                    }
                    if c == q {
                        quote = None;
                    }
                } else if close != "#}" && (c == '"' || c == '\'') {
                    quote = Some(c);
                } else if close == "}}" && c == '{' {
                    braces += 1;
                } else if close == "}}" && c == '}' && braces > 0 {
                    braces -= 1;
                } else if rest.starts_with(close) {
                    let body = &src[start..i];
                    if body.ends_with(['-', '+']) || (close == "%}" && !keeps_text_out_of_values(body)) {
                        return None;
                    }
                    inside = None;
                    out.push_str(close);
                    i += 2;
                    if close == "%}" {
                        write!(out, "{MARK_START}{line}{MARK_END}").ok()?;
                    }
                    continue;
                }
            }
        }

        if c == '\n' {
            line += 1;
            at_line_start = true;
        }
        out.push(c);
        i += c.len_utf8();
    }

    // 定界符没闭合
    if inside.is_some() {
        return None;
    }
    Some(out)
}

/// `{% ... %}` 里的这个标签不会把模板文本变成模板自己能读到的值。
///
/// `{% set x %}…{% endset %}`、macro、filter 这类会把一段模板文本（连同里面的标记）
/// 捕获成值，模板再拿它做判断时结果就变了，去掉标记也挽回不了；raw 块里的定界符
/// 不是语法，这里的扫描分不清。所以只认下面这几种，其它标签一律不加标记。
fn keeps_text_out_of_values(tag: &str) -> bool {
    let tag = tag.trim_start();
    let name_len = tag
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .unwrap_or(tag.len());
    let (name, rest) = tag.split_at(name_len);
    match name {
        "if" | "elif" | "else" | "endif" | "endfor" | "with" | "endwith" => true,
        // 递归循环里 loop(...) 的返回值是循环体渲染出的文本
        "for" => !rest.split_whitespace().any(|word| word == "recursive"),
        // 只有赋值形式 {% set a = ... %}：赋值目标后面紧跟着 =
        "set" => rest
            .trim_start_matches(|c: char| c.is_ascii_alphanumeric() || "_.,() \t\r\n".contains(c))
            .starts_with('='),
        _ => false,
    }
}

/// 把自定义告警模板的渲染结果拆成告警。
///
/// 模板的每个源码行渲染出的内容是一条告警，用「行号 + 去掉数字后的文本」识别：
/// 行号让只差数字的两行各算各的，文本让同一行换了内容（`if / elif`）算另一条。
/// 没有标记的内容（没加上标记的模板）一行一条，只按文本识别。
fn alerts_from_render(content: &str) -> Vec<Alert> {
    let mut chunks = content.split(MARK_START);
    let mut alerts = alerts_from_lines(chunks.next().unwrap_or_default());

    // 同一个源码行上相邻的几段（行首和各个标签之后各有一个标记）合成一条
    let mut current: Option<(&str, String)> = None;
    for chunk in chunks {
        let Some((line, text)) = chunk.split_once(MARK_END) else {
            alerts.extend(current.take().and_then(line_alert));
            alerts.extend(alerts_from_lines(chunk));
            continue;
        };
        match &mut current {
            Some((same, joined)) if *same == line => joined.push_str(text),
            _ => {
                alerts.extend(current.take().and_then(line_alert));
                current = Some((line, text.to_string()));
            }
        }
    }
    alerts.extend(current.and_then(line_alert));

    alerts
}

/// 模板第 `line` 行渲染出的 `text` 对应的告警，没有内容则没有告警。
fn line_alert((line, text): (&str, String)) -> Option<Alert> {
    // 变量的值里带换行时会有好几行，和所在的源码行算同一条
    let text = text
        .lines()
        .map(str::trim)
        .filter(|o| !o.is_empty())
        .collect::<Vec<_>>()
        .join("\n");
    if text.is_empty() {
        return None;
    }
    Some(Alert {
        key: format!("{line}:{}", alert_key(&text)),
        text,
    })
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
    let active = alerts_from_render(&content);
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
            add_custom_template(kind, custom_tpl);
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

    const LOAD_TPL: &str = r"
{% if host.load_1 > 5 %}
1分钟负载过高, 当前 {{ host.load_1 }}
{% endif %}
{% if host.load_5 > 5 %}
5分钟负载过高, 当前 {{ host.load_5 }}
{% endif %}
";

    fn load(load_1: f64, load_5: f64) -> HostStat {
        HostStat {
            name: "h1".into(),
            location: "🏠".into(),
            load_1,
            load_5,
            ..Default::default()
        }
    }

    #[test]
    fn recovery_names_the_right_alert_when_lines_differ_only_in_numbers() {
        let n = Fake::new("t_same_text", LOAD_TPL, "已恢复: {{alert}}", 0);

        n.notify_at(1000, &Event::Custom, &load(9.5, 8.1));
        assert_eq!(
            n.take_sent(),
            ["❗Title\n1分钟负载过高, 当前 9.5\n5分钟负载过高, 当前 8.1"]
        );

        // 前面那条先解除
        n.notify_at(1030, &Event::Custom, &load(1.0, 8.4));
        assert_eq!(n.take_sent(), ["❗Title\n已恢复: 1分钟负载过高, 当前 9.5"]);

        n.notify_at(1060, &Event::Custom, &load(1.0, 1.0));
        assert_eq!(n.take_sent(), ["❗Title\n已恢复: 5分钟负载过高, 当前 8.1"]);
    }

    #[test]
    fn an_alert_is_not_taken_for_another_one_that_was_already_sent() {
        let n = Fake::new("t_same_text_hold", LOAD_TPL, "已恢复: {{alert}}", 300);

        n.notify_at(1000, &Event::Custom, &load(9.5, 1.0));
        n.notify_at(1300, &Event::Custom, &load(9.5, 1.0));
        assert_eq!(n.take_sent(), ["❗Title\n1分钟负载过高, 当前 9.5"]);

        // 5 分钟负载也超了，随后 1 分钟负载回落
        n.notify_at(1330, &Event::Custom, &load(9.5, 8.1));
        n.notify_at(1360, &Event::Custom, &load(1.0, 8.1));
        assert_eq!(n.take_sent(), ["❗Title\n已恢复: 1分钟负载过高, 当前 9.5"]);

        // 5 分钟负载从 1330 起持续超限，满 300 秒要发出来
        n.notify_at(1600, &Event::Custom, &load(1.0, 8.1));
        assert_eq!(n.take_sent(), NO_SEND);
        n.notify_at(1630, &Event::Custom, &load(1.0, 8.3));
        assert_eq!(n.take_sent(), ["❗Title\n5分钟负载过高, 当前 8.3"]);
    }

    #[test]
    fn different_text_from_the_same_template_line_is_another_alert() {
        let tpl =
            "{% if host.cpu > 90 %}CPU 严重 {{ host.cpu }}{% elif host.cpu > 50 %}CPU 偏高 {{ host.cpu }}{% endif %}";
        let n = Fake::new("t_same_line", tpl, "已恢复: {{alert}}", 0);

        n.notify_at(1000, &Event::Custom, &host(60.0, 10));
        n.notify_at(1030, &Event::Custom, &host(95.0, 10));
        assert_eq!(
            n.take_sent(),
            [
                "❗Title\nCPU 偏高 60.0",
                "❗Title\nCPU 严重 95.0",
                "❗Title\n已恢复: CPU 偏高 60.0"
            ]
        );
    }

    #[test]
    fn a_value_with_line_breaks_stays_one_alert() {
        let tpl = "{% if host.cpu > 90 %}\nCPU 高: {{ host.custom }}\n{% endif %}";
        let n = Fake::new("t_multi_line_value", tpl, "已恢复: {{alert}}", 0);
        let stat = |custom: &str| HostStat {
            custom: custom.into(),
            ..host(95.0, 10)
        };

        n.notify_at(1000, &Event::Custom, &stat("第一行\n第二行"));
        assert_eq!(n.take_sent(), ["❗Title\nCPU 高: 第一行\n第二行"]);
        n.notify_at(1030, &Event::Custom, &host(20.0, 10));
        assert_eq!(n.take_sent(), ["❗Title\n已恢复: CPU 高: 第一行\n第二行"]);
    }

    /// 去掉行号标记。
    fn unmarked(content: &str) -> String {
        let mut out = String::new();
        for (i, chunk) in content.split(MARK_START).enumerate() {
            out.push_str(if i == 0 {
                chunk
            } else {
                chunk.split_once(MARK_END).unwrap().1
            });
        }
        out
    }

    fn render(tpl: &str, stat: &HostStat) -> String {
        let mut env = minijinja::Environment::new();
        env.add_template("t", tpl).unwrap();
        env.get_template("t")
            .unwrap()
            .render(context!(host => stat, config => CFG))
            .unwrap()
    }

    #[test]
    fn marks_do_not_change_what_the_sample_templates_render() {
        let cfg: crate::config::Config = toml::from_str(include_str!("../../../config.toml")).unwrap();
        let stat = HostStat {
            name: "h1".into(),
            memory_used: 95,
            memory_total: 100,
            hdd_used: 91,
            hdd_total: 100,
            ..Default::default()
        };

        for tpl in [&cfg.tgbot.custom_tpl, &cfg.wechat.custom_tpl, &cfg.email.custom_tpl] {
            let marked = mark_lines(tpl).expect("sample template can be marked");
            let rendered = render(&marked, &stat);
            assert!(rendered.contains(MARK_START));
            assert_eq!(unmarked(&rendered), render(tpl, &stat));
        }
    }

    #[test]
    fn notifiers_register_their_custom_template_with_marks() {
        use crate::notifier::{email::Email, tgbot::TGBot, wechat::WeChat};

        let cfg: &'static crate::config::Config =
            Box::leak(Box::new(toml::from_str(include_str!("../../../config.toml")).unwrap()));
        let _tgbot = TGBot::new(&cfg.tgbot, 0);
        let _wechat = WeChat::new(&cfg.wechat, 0);
        let _email = Email::new(&cfg.email, 0);

        for kind in ["tgbot", "wechat", "email"] {
            let rendered =
                render_template_strict(kind, get_tag(&Event::Custom), context!(host => host(95.0, 91))).unwrap();
            assert!(rendered.contains(MARK_START), "{kind}");
        }
    }

    #[test]
    fn marks_stay_out_of_tags_expressions_and_comments() {
        let tpl = "{% if host.cpu > 90\n   and host.name %}\nA {{ host.cpu\n | round }} {{ '%}\n}}' }}\n{# 注释\n第二行 #}B\n{% endif %}\n";
        let marked = mark_lines(tpl).unwrap();

        assert_eq!(
            marked,
            "\u{1}1\u{2}{% if host.cpu > 90\n   and host.name %}\u{1}2\u{2}\n\u{1}3\u{2}A {{ host.cpu\n | round }} {{ '%}\n}}' }}\n\u{1}6\u{2}{# 注释\n第二行 #}B\n\u{1}8\u{2}{% endif %}\u{1}8\u{2}\n"
        );
        let stat = host(95.0, 10);
        assert_eq!(unmarked(&render(&marked, &stat)), render(tpl, &stat));
    }

    #[test]
    fn an_alert_after_a_closing_tag_on_the_same_line_keeps_its_identity() {
        // 第 3 行行首还在 CPU 的 if 里面，硬盘告警在 endif 之后
        let tpl = "{% if host.cpu > 90 %}\nCPU {{host.cpu}}\n{% endif %}{% if host.hdd_used > 80 %}HDD {{host.hdd_used}}\n{% endif %}";
        let n = Fake::new("t_closing_tag", tpl, "已恢复: {{alert}}", 300);

        n.notify_at(1000, &Event::Custom, &host(95.0, 85));
        n.notify_at(1300, &Event::Custom, &host(95.0, 85));
        assert_eq!(n.take_sent(), ["❗Title\nCPU 95.0\nHDD 85"]);

        // CPU 恢复又超限，硬盘一直在告警：只有 CPU 的通知
        n.notify_at(1330, &Event::Custom, &host(20.0, 85));
        assert_eq!(n.take_sent(), ["❗Title\n已恢复: CPU 95.0"]);
        n.notify_at(1360, &Event::Custom, &host(95.0, 85));
        n.notify_at(1660, &Event::Custom, &host(96.0, 86));
        assert_eq!(n.take_sent(), ["❗Title\nCPU 96.0"]);
    }

    /// 三条只差数字的告警（身份只能靠行号区分），用各种写法排进模板，
    /// 穷举三个条件的全部组合：每条告警的身份不随其它条件变化，三条互不相同，
    /// 加了标记渲染出来的文字和原模板逐字相同。
    #[test]
    fn every_alert_keeps_one_identity_in_every_combination() {
        let layouts = [
            // 标签各占一行（示例配置的写法）
            "{% if <A> %}\n<TA>\n{% endif %}\n\n{% if <B> %}\n<TB>\n{% endif %}\n\n{% if <C> %}\n<TC>\n{% endif %}\n",
            // 一行一个 if
            "{% if <A> %}<TA>{% endif %}\n{% if <B> %}<TB>{% endif %}\n{% if <C> %}<TC>{% endif %}",
            // endif 和下一个 if 在同一行
            "{% if <A> %}\n<TA>\n{% endif %}{% if <B> %}\n<TB>\n{% endif %}{% if <C> %}\n<TC>\n{% endif %}",
            // endif、下一个 if 和它的文字都在同一行
            "{% if <A> %}\n<TA>\n{% endif %}{% if <B> %}<TB>\n{% endif %}{% if <C> %}<TC>\n{% endif %}",
            // 文字和 endif 在同一行
            "{% if <A> %}\n<TA>{% endif %}\n{% if <B> %}\n<TB>{% endif %}\n{% if <C> %}\n<TC>{% endif %}",
            // if / else
            "{% if <A> %}\n<TA>\n{% else %}\n{% if <B> %}\n<TB>\n{% endif %}\n{% endif %}\n{% if <C> %}\n<TC>\n{% endif %}",
            // else 和后面的标签挤在同一行
            "{% if <A> %}\n<TA>\n{% else %}{% if <B> %}\n<TB>\n{% endif %}{% endif %}{% if <C> %}\n<TC>\n{% endif %}",
            // if / elif / else 各占一行
            "{% if <A> %}\n<TA>\n{% elif <B> %}\n<TB>\n{% else %}\n{% if <C> %}\n<TC>\n{% endif %}\n{% endif %}",
            // 嵌套 if
            "{% if <A> %}\n<TA>\n{% if <B> %}\n<TB>\n{% if <C> %}\n<TC>\n{% endif %}\n{% endif %}\n{% endif %}",
            // 外面套一层 if，里面是并列的条件
            "{% if host.name %}\n{% if <A> %}\n<TA>\n{% endif %}\n{% if <B> %}\n<TB>\n{% endif %}\n{% if <C> %}\n<TC>\n{% endif %}\n{% endif %}",
            // 跨行的标签，中间夹着 set 赋值、with 和注释
            "{% set limit = 5 %}\n{% if <A>\n   and limit %}\n<TA>\n{% endif %}{# 注释\n第二行 #}\n{% with x = 1 %}{% if <B> %}\n<TB>\n{% endif %}{% endwith %}\n{% if <C> %}<TC>{% endif %}",
            // 只循环一次的 for
            "{% for i in range(1) %}\n{% if <A> %}\n<TA>\n{% endif %}{% if <B> %}\n<TB>\n{% endif %}\n{% endfor %}{% if <C> %}\n<TC>\n{% endif %}",
        ];
        let names = ["1分钟负载", "5分钟负载", "15分钟负载"];

        for layout in layouts {
            let tpl = layout
                .replace("<A>", "host.load_1 > 5")
                .replace("<B>", "host.load_5 > 5")
                .replace("<C>", "host.load_15 > 5")
                .replace("<TA>", "1分钟负载 {{ host.load_1 }}")
                .replace("<TB>", "5分钟负载 {{ host.load_5 }}")
                .replace("<TC>", "15分钟负载 {{ host.load_15 }}");
            let marked = mark_lines(&tpl).unwrap_or_else(|| panic!("not marked: {tpl}"));

            let mut keys: [Option<String>; 3] = [None, None, None];
            for combination in 0..8 {
                let value = |bit: u32, high: f64| if combination & (1 << bit) == 0 { 1.0 } else { high };
                let stat = HostStat {
                    name: "h1".into(),
                    load_1: value(0, 9.5),
                    load_5: value(1, 8.5),
                    load_15: value(2, 7.5),
                    ..Default::default()
                };
                let raw = render(&tpl, &stat);
                let rendered = render(&marked, &stat);
                assert_eq!(unmarked(&rendered), raw, "{tpl}");

                let alerts = alerts_from_render(&rendered);
                let lines: Vec<&str> = raw.lines().map(str::trim).filter(|o| !o.is_empty()).collect();
                assert_eq!(
                    alerts.iter().map(|o| o.text.as_str()).collect::<Vec<_>>(),
                    lines,
                    "{tpl}"
                );

                for alert in alerts {
                    let idx = names.iter().position(|o| alert.text.starts_with(o)).unwrap();
                    let key = keys[idx].get_or_insert_with(|| alert.key.clone());
                    assert_eq!(*key, alert.key, "{} in combination {combination} of {tpl}", names[idx]);
                }
            }

            let keys = keys.map(|o| o.unwrap_or_else(|| panic!("an alert never rendered: {tpl}")));
            assert!(
                keys[0] != keys[1] && keys[1] != keys[2] && keys[0] != keys[2],
                "{keys:?} of {tpl}"
            );
        }
    }

    #[test]
    fn text_around_an_inline_tag_stays_one_line() {
        let tpl =
            "{% if host.cpu > 90 %}\nCPU 高{% if host.cpu > 95 %}(严重){% endif %} 当前 {{ host.cpu }}\n{% endif %}";
        let n = Fake::new("t_inline_tag", tpl, "已恢复: {{alert}}", 0);

        n.notify_at(1000, &Event::Custom, &host(97.0, 10));
        assert_eq!(n.take_sent(), ["❗Title\nCPU 高(严重) 当前 97.0"]);
    }

    #[test]
    fn marks_stay_out_of_expressions_with_nested_braces() {
        let tpl = "{{ {'a': {'b': 1}}\n['a']['b'] }} A\nB";
        let marked = mark_lines(tpl).unwrap();

        assert_eq!(marked, "\u{1}1\u{2}{{ {'a': {'b': 1}}\n['a']['b'] }} A\n\u{1}3\u{2}B");
        let stat = host(95.0, 10);
        assert_eq!(unmarked(&render(&marked, &stat)), render(tpl, &stat));
    }

    #[test]
    fn captured_template_text_is_not_changed_by_marks() {
        // 捕获到变量里的文本会被模板自己拿去判断，里面不能混进标记
        let tpl = "
{% set msg %}
{% if host.cpu > 90 %}
CPU 高 {{ host.cpu }}
{% endif %}
{% endset %}
{% if msg | trim %}Alert: {{ msg | trim }}{% endif %}
";
        let n = Fake::new("t_capture", tpl, "已恢复: {{alert}}", 0);

        n.notify_at(1000, &Event::Custom, &host(20.0, 10));
        assert_eq!(n.take_sent(), NO_SEND);

        n.notify_at(1030, &Event::Custom, &host(95.0, 10));
        assert_eq!(n.take_sent(), ["❗Title\nAlert: CPU 高 95.0"]);
    }

    #[test]
    fn only_tags_that_cannot_capture_text_are_marked() {
        let marked = |tpl: &str| mark_lines(tpl).is_some();

        assert!(marked(
            "{% if host.cpu > 90 %}A{% elif host.cpu > 50 %}B{% else %}C{% endif %}"
        ));
        assert!(marked("{% for i in range(2) %}A{% else %}B{% endfor %}"));
        assert!(marked("{% with x = 1 %}A{% endwith %}"));
        assert!(marked("{% set x = host.cpu >= 90 %}{% set ns.a, b = 1, 2 %}A"));

        assert!(!marked("{% set msg %}A{% endset %}"));
        assert!(!marked("{% set msg | upper %}A{% endset %}"));
        assert!(!marked("{% set msg | replace(old='a') %}A{% endset %}"));
        assert!(!marked("{% macro m() %}A{% endmacro %}{{ m() }}"));
        assert!(!marked("{% filter upper %}A{% endfilter %}"));
        assert!(!marked("{% call m() %}A{% endcall %}"));
        assert!(!marked("{% block b %}A{% endblock %}"));
        assert!(!marked("{% autoescape true %}A{% endautoescape %}"));
        assert!(!marked("{% include 'x' %}"));
        // 递归循环里 loop(...) 的返回值是循环体渲染出的文本
        assert!(!marked("{% for i in [[1]] recursive %}A{{ loop(i) }}{% endfor %}"));
    }

    #[test]
    fn templates_that_marks_could_change_are_left_alone() {
        // 空白控制会连同标记两边的换行一起处理
        assert_eq!(mark_lines("{% if host.cpu > 90 -%}\nA\n{%- endif %}"), None);
        assert_eq!(mark_lines("A {{- host.cpu }}"), None);
        assert_eq!(mark_lines("{% raw %}{{ x }}{% endraw %}"), None);
        assert_eq!(mark_lines("A {{ host.cpu"), None);
        assert_eq!(mark_lines("A \u{1} B"), None);
    }

    #[test]
    fn unmarked_template_still_dedups_by_text() {
        let tpl = "{% if host.cpu > 90 -%}\nCPU 超90%, 当前{{ host.cpu }}%\n{%- endif %}";
        let n = Fake::new("t_unmarked", tpl, "已恢复: {{alert}}", 0);

        n.notify_at(1000, &Event::Custom, &host(95.0, 10));
        n.notify_at(1030, &Event::Custom, &host(97.0, 10));
        n.notify_at(1060, &Event::Custom, &host(20.0, 10));
        assert_eq!(
            n.take_sent(),
            ["❗Title\nCPU 超90%, 当前95.0%", "❗Title\n已恢复: CPU 超90%, 当前95.0%"]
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
