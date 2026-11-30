#![deny(warnings)]
// #![allow(unused)]
use anyhow::Result;
use chrono::Local;
use reqwest;
use rhai::serde::{from_dynamic, to_dynamic};
use rhai::{Array, Dynamic, Engine, ImmutableString, Scope, AST};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Mutex;
use tokio::time::Duration;

use crate::notifier::alert::{MessageChange, MessageTracker};
use crate::notifier::tpl::TAG_RECOVERED;
use crate::notifier::{get_tag, now_secs, Event, HostStat, NOTIFIER_HANDLE};

const KIND: &str = "webhook";

#[derive(Debug, Default, Deserialize, Serialize, Clone)]
pub struct Receiver {
    pub enabled: bool,
    pub url: String,
    pub headers: HashMap<String, String>,
    pub username: Option<String>,
    pub password: Option<String>,
    pub timeout: u32,
    pub script: String,
    // 自定义告警去重(只发一次 + 恢复通知)；false 则每次检查都按脚本结果发送，用于原样转发事件
    #[serde(default = "default_as_true")]
    pub dedup: bool,
}

fn default_as_true() -> bool {
    true
}

#[derive(Debug, Default, Deserialize, Serialize, Clone)]
pub struct Config {
    pub enabled: bool,
    pub receiver: Vec<Receiver>,
}

pub struct Webhook {
    config: &'static Config,
    http_client: reqwest::Client,
    engine: Engine,
    ast_list: Vec<Option<AST>>,
    // 每个 receiver 一份告警状态
    alerts: Vec<Mutex<MessageTracker>>,
}

#[allow(clippy::needless_pass_by_value)]
fn join(arr: Array, sep: ImmutableString) -> ImmutableString {
    arr.iter()
        .map(std::string::ToString::to_string)
        .collect::<Vec<_>>()
        .join(sep.as_str())
        .into()
}

fn now_str() -> ImmutableString {
    Local::now().format("%Y-%m-%d %H:%M:%S %Z").to_string().into()
}

#[allow(clippy::needless_pass_by_value)]
fn to_json(o: Dynamic) -> ImmutableString {
    serde_json::to_string(&o).map(std::convert::Into::into).unwrap_or_default()
}

impl Webhook {
    pub fn new(cfg: &'static Config, alert_for: u64) -> Self {
        let mut o = Self {
            config: cfg,
            http_client: reqwest::Client::new(),
            engine: Engine::new(),
            ast_list: Vec::new(),
            alerts: cfg
                .receiver
                .iter()
                .map(|_| Mutex::new(MessageTracker::new(alert_for)))
                .collect(),
        };

        o.engine.register_fn("to_json", to_json);
        o.engine.register_fn("join", join);
        o.engine.register_fn("now_str", now_str);

        for r in &o.config.receiver {
            if r.enabled {
                let ast = o.engine.compile(&r.script).unwrap();
                o.ast_list.push(Some(ast));
            } else {
                o.ast_list.push(None);
            }
        }

        o
    }

    /// 用 `event` 跑第 `idx` 个 receiver 的脚本，脚本决定发送时返回请求体。
    ///
    /// `alert` 只在恢复事件里有值，是触发时发出的请求体。
    fn eval(&self, idx: usize, event: &str, stat: &HostStat, alert: Dynamic) -> Result<Option<String>> {
        let mut scope = Scope::new();
        scope.push("event", event.to_string());
        scope.push("host", to_dynamic(stat)?);
        scope.push("config", to_dynamic(&self.config.receiver[idx])?);
        scope.push("ip_info", to_dynamic(stat.ip_info.as_ref())?);
        scope.push("sys_info", to_dynamic(stat.sys_info.as_ref())?);
        scope.push("alert", alert);

        let res: Dynamic = self
            .engine
            .eval_ast_with_scope(&mut scope, self.ast_list[idx].as_ref().unwrap())?;

        // [notify, json_body/content]
        if let Ok(v) = from_dynamic::<Array>(&res) {
            if v.len() >= 2 && from_dynamic::<bool>(&v[0]).unwrap_or_default() {
                return Ok(Some(serde_json::to_string(&v[1]).unwrap_or_default()));
            }
        }
        Ok(None)
    }

    /// 这次事件要发给哪些 receiver（序号）以及请求体。
    fn outgoing(&self, e: &Event, stat: &HostStat, now: u64) -> Vec<(usize, String)> {
        let mut out = Vec::new();

        for (idx, r) in self.config.receiver.iter().enumerate() {
            if !r.enabled {
                continue;
            }
            // 一个 receiver 的脚本出错不影响其它 receiver
            match self.outgoing_of(idx, r, e, stat, now) {
                Ok(bodies) => out.extend(bodies.into_iter().map(|body| (idx, body))),
                Err(err) => error!("webhook receiver #{idx} script err => {err:?}"),
            }
        }

        out
    }

    /// 这次事件要发给第 `idx` 个 receiver 的请求体。
    fn outgoing_of(&self, idx: usize, r: &Receiver, e: &Event, stat: &HostStat, now: u64) -> Result<Vec<String>> {
        if matches!(e, Event::NodeDown) {
            // 掉线不算恢复，重新上线后从头计时
            self.alerts[idx].lock().unwrap().clear(&stat.name);
        }

        let body = self.eval(idx, get_tag(e), stat, Dynamic::UNIT)?;
        if !matches!(e, Event::Custom) || !r.dedup {
            return Ok(body.into_iter().collect());
        }

        // 脚本返回什么结构都可以，所以一个 receiver 的整条消息算一条告警
        let change = self.alerts[idx].lock().unwrap().update(&stat.name, now, body);
        Ok(match change {
            MessageChange::None => Vec::new(),
            MessageChange::Send(body) => vec![body],
            MessageChange::Recovered(sent) => {
                let alert = to_dynamic(serde_json::from_str::<serde_json::Value>(&sent)?)?;
                // 没处理这个事件的旧脚本不会返回发送，也就没有恢复通知
                self.eval(idx, TAG_RECOVERED, stat, alert)?.into_iter().collect()
            }
        })
    }

    fn call_webhook(&self, r: &'static Receiver, content: String) {
        if content.is_empty() {
            return;
        }

        let handle = NOTIFIER_HANDLE.lock().unwrap().as_ref().unwrap().clone();
        let http_client = self.http_client.clone();
        handle.spawn(async move {
            let mut http_client_builder = http_client
                .post(&r.url)
                .timeout(Duration::from_secs(r.timeout.into()))
                .body(reqwest::Body::from(content.into_bytes()));

            for (k, v) in &r.headers {
                http_client_builder = http_client_builder.header(k, v);
            }

            if let (Some(user), Some(pass)) = (r.username.as_ref(), r.password.as_ref()) {
                if !user.is_empty() && !pass.is_empty() {
                    http_client_builder = http_client_builder.basic_auth(user, Some(pass));
                }
            }

            //
            match http_client_builder.send().await {
                Ok(resp) => {
                    info!("webhook send msg resp => {resp:?}");
                }
                Err(err) => {
                    error!("webhook send msg error => {err:?}");
                }
            }
        });
    }
}
impl crate::notifier::Notifier for Webhook {
    fn kind(&self) -> &'static str {
        KIND
    }

    fn send_notify(&self, content: String) -> Result<()> {
        info!("{content}");
        Ok(())
    }

    fn notify_test(&self) -> Result<()> {
        for r in &self.config.receiver {
            if !r.enabled {
                continue;
            }
            self.call_webhook(r, "❗ServerStatus test msg".into());
        }
        Ok(())
    }

    fn notify(&self, e: &Event, stat: &HostStat) -> Result<()> {
        for (idx, body) in self.outgoing(e, stat, now_secs()) {
            self.call_webhook(&self.config.receiver[idx], body);
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // 和 config.toml 里的示例脚本同一个写法
    const SCRIPT: &str = r#"
        let message = "";
        switch event {
          "Custom" => {
              let msgs = [];
              if host.cpu > 90.0 {
                  msgs.push(`cpu ${host.cpu}`);
              }
              if host.hdd_used > 80 {
                  msgs.push(`hdd ${host.hdd_used}`);
              }
              message = join(msgs, " | ");
          },
          "NodeDown" => {
              message = `down ${host.name}`;
          },
          "NodeUp" => {
              message = `up ${host.name}`;
          },
          "CustomRecovered" => {
              message = `recovered ${host.name}, was: ${alert.text}`;
          }
        }
        [message.len() > 0, #{text: message}]
    "#;

    fn receiver(script: &str) -> Receiver {
        Receiver {
            enabled: true,
            script: script.to_string(),
            dedup: true,
            ..Default::default()
        }
    }

    fn webhook(receiver: Vec<Receiver>, alert_for: u64) -> Webhook {
        let cfg: &'static Config = Box::leak(Box::new(Config {
            enabled: true,
            receiver,
        }));
        Webhook::new(cfg, alert_for)
    }

    fn host(cpu: f64, hdd_used: u64) -> HostStat {
        HostStat {
            name: "h1".into(),
            cpu,
            hdd_used,
            hdd_total: 100,
            ..Default::default()
        }
    }

    /// 发给第 0 个 receiver 的请求体。
    fn bodies(w: &Webhook, now: u64, e: &Event, stat: &HostStat) -> Vec<String> {
        w.outgoing(e, stat, now)
            .into_iter()
            .map(|(idx, body)| {
                assert_eq!(idx, 0);
                body
            })
            .collect()
    }

    const NO_SEND: Vec<String> = Vec::new();

    #[test]
    fn custom_alert_is_sent_once_while_it_lasts() {
        let w = webhook(vec![receiver(SCRIPT)], 0);

        assert_eq!(
            bodies(&w, 1000, &Event::Custom, &host(95.0, 10)),
            [r#"{"text":"cpu 95.0"}"#]
        );
        assert_eq!(bodies(&w, 1030, &Event::Custom, &host(97.0, 10)), NO_SEND);
        assert_eq!(bodies(&w, 1060, &Event::Custom, &host(93.0, 10)), NO_SEND);
    }

    #[test]
    fn custom_alert_waits_for_the_hold_time() {
        let w = webhook(vec![receiver(SCRIPT)], 300);

        assert_eq!(bodies(&w, 1000, &Event::Custom, &host(95.0, 10)), NO_SEND);
        assert_eq!(bodies(&w, 1150, &Event::Custom, &host(20.0, 10)), NO_SEND);
        assert_eq!(bodies(&w, 1180, &Event::Custom, &host(95.0, 10)), NO_SEND);
        assert_eq!(
            bodies(&w, 1480, &Event::Custom, &host(96.0, 10)),
            [r#"{"text":"cpu 96.0"}"#]
        );
    }

    #[test]
    fn recovery_runs_the_script_with_the_recovered_event() {
        let w = webhook(vec![receiver(SCRIPT)], 0);

        bodies(&w, 1000, &Event::Custom, &host(95.0, 10));
        assert_eq!(
            bodies(&w, 1030, &Event::Custom, &host(20.0, 10)),
            [r#"{"text":"recovered h1, was: cpu 95.0"}"#]
        );
        assert_eq!(bodies(&w, 1060, &Event::Custom, &host(20.0, 10)), NO_SEND);
    }

    #[test]
    fn script_without_recovered_branch_sends_no_recovery() {
        let old_script = SCRIPT.replace("\"CustomRecovered\"", "\"SomethingElse\"");
        let w = webhook(vec![receiver(&old_script)], 0);

        bodies(&w, 1000, &Event::Custom, &host(95.0, 10));
        assert_eq!(bodies(&w, 1030, &Event::Custom, &host(20.0, 10)), NO_SEND);
        // 恢复过了，再超限照常触发
        assert_eq!(bodies(&w, 1060, &Event::Custom, &host(95.0, 10)).len(), 1);
    }

    #[test]
    fn a_changed_message_is_sent_as_a_new_alert() {
        let w = webhook(vec![receiver(SCRIPT)], 0);

        assert_eq!(
            bodies(&w, 1000, &Event::Custom, &host(20.0, 85)),
            [r#"{"text":"hdd 85"}"#]
        );
        // 硬盘告警还在，CPU 也超了：消息变了，重发，不算恢复
        assert_eq!(
            bodies(&w, 50_000, &Event::Custom, &host(95.0, 86)),
            [r#"{"text":"cpu 95.0 | hdd 86"}"#]
        );
        assert_eq!(bodies(&w, 50_030, &Event::Custom, &host(96.0, 87)), NO_SEND);
        // 全部解除才发恢复
        assert_eq!(
            bodies(&w, 50_060, &Event::Custom, &host(20.0, 10)),
            [r#"{"text":"recovered h1, was: cpu 95.0 | hdd 86"}"#]
        );
    }

    /// 硬盘告警在 1300 发出（alert_for = 300）。
    fn webhook_with_hdd_alert_sent() -> Webhook {
        let w = webhook(vec![receiver(SCRIPT)], 300);
        assert_eq!(bodies(&w, 1000, &Event::Custom, &host(20.0, 85)), NO_SEND);
        assert_eq!(
            bodies(&w, 1300, &Event::Custom, &host(20.0, 85)),
            [r#"{"text":"hdd 85"}"#]
        );
        w
    }

    #[test]
    fn clearing_while_a_changed_message_waits_still_sends_recovery() {
        let w = webhook_with_hdd_alert_sent();

        // CPU 也超了一次检查（新消息还在等待），随后全部解除
        assert_eq!(bodies(&w, 1330, &Event::Custom, &host(95.0, 85)), NO_SEND);
        assert_eq!(
            bodies(&w, 1360, &Event::Custom, &host(20.0, 10)),
            [r#"{"text":"recovered h1, was: hdd 85"}"#]
        );
    }

    #[test]
    fn a_brief_change_does_not_resend_the_alert() {
        let w = webhook_with_hdd_alert_sent();

        // CPU 瞬时尖峰让消息变了一下，又变回已经发过的硬盘告警
        assert_eq!(bodies(&w, 1330, &Event::Custom, &host(95.0, 85)), NO_SEND);
        assert_eq!(bodies(&w, 1360, &Event::Custom, &host(20.0, 85)), NO_SEND);
        assert_eq!(bodies(&w, 1700, &Event::Custom, &host(20.0, 86)), NO_SEND);
    }

    #[test]
    fn a_changed_message_that_lasts_is_sent_and_used_for_recovery() {
        let w = webhook_with_hdd_alert_sent();

        assert_eq!(bodies(&w, 1330, &Event::Custom, &host(95.0, 85)), NO_SEND);
        assert_eq!(
            bodies(&w, 1630, &Event::Custom, &host(96.0, 85)),
            [r#"{"text":"cpu 96.0 | hdd 85"}"#]
        );
        assert_eq!(
            bodies(&w, 1660, &Event::Custom, &host(20.0, 10)),
            [r#"{"text":"recovered h1, was: cpu 96.0 | hdd 85"}"#]
        );
    }

    #[test]
    fn receiver_without_dedup_sends_every_time() {
        let mut r = receiver(SCRIPT);
        r.dedup = false;
        let w = webhook(vec![r], 300);

        assert_eq!(bodies(&w, 1000, &Event::Custom, &host(95.0, 10)).len(), 1);
        assert_eq!(bodies(&w, 1030, &Event::Custom, &host(95.0, 10)).len(), 1);
        // 没有恢复事件
        assert_eq!(bodies(&w, 1060, &Event::Custom, &host(20.0, 10)), NO_SEND);
    }

    #[test]
    fn node_events_are_sent_as_before() {
        let w = webhook(vec![receiver(SCRIPT)], 300);

        assert_eq!(
            bodies(&w, 1000, &Event::NodeDown, &host(0.0, 10)),
            [r#"{"text":"down h1"}"#]
        );
        assert_eq!(
            bodies(&w, 1100, &Event::NodeUp, &host(0.0, 10)),
            [r#"{"text":"up h1"}"#]
        );
    }

    #[test]
    fn going_offline_forgets_alerts_without_recovery() {
        let w = webhook(vec![receiver(SCRIPT)], 0);

        bodies(&w, 1000, &Event::Custom, &host(95.0, 10));
        bodies(&w, 1030, &Event::NodeDown, &host(95.0, 10));
        bodies(&w, 1100, &Event::NodeUp, &host(20.0, 10));
        assert_eq!(bodies(&w, 1130, &Event::Custom, &host(20.0, 10)), NO_SEND);
    }

    #[test]
    fn receivers_keep_their_own_state_and_disabled_ones_are_skipped() {
        let mut off = receiver(SCRIPT);
        off.enabled = false;
        let hdd_only = r#"[event == "Custom" && host.hdd_used > 80, #{hdd: host.hdd_used}]"#;
        let w = webhook(vec![off, receiver(SCRIPT), receiver(hdd_only)], 0);

        assert_eq!(
            w.outgoing(&Event::Custom, &host(95.0, 85), 1000),
            [
                (1, r#"{"text":"cpu 95.0 | hdd 85"}"#.to_string()),
                (2, r#"{"hdd":85}"#.to_string())
            ]
        );
        // CPU 恢复：receiver 1 的消息变了要重发，receiver 2 不受影响
        assert_eq!(
            w.outgoing(&Event::Custom, &host(20.0, 85), 1030),
            [(1, r#"{"text":"hdd 85"}"#.to_string())]
        );
    }

    #[test]
    fn a_failing_script_does_not_block_other_receivers() {
        let w = webhook(vec![receiver(SCRIPT), receiver(r#"throw "boom""#), receiver(SCRIPT)], 0);

        assert_eq!(
            w.outgoing(&Event::Custom, &host(95.0, 10), 1000),
            [
                (0, r#"{"text":"cpu 95.0"}"#.to_string()),
                (2, r#"{"text":"cpu 95.0"}"#.to_string())
            ]
        );
    }

    #[test]
    fn sample_config_scripts_dedup_and_send_recovery() {
        let cfg: crate::config::Config = toml::from_str(include_str!("../../../config.toml")).unwrap();
        let mut receiver = cfg.webhook.receiver;
        for r in &mut receiver {
            r.enabled = true;
        }
        let w = webhook(receiver, 0);
        let mem = |memory_used| HostStat {
            name: "h1".into(),
            memory_used,
            memory_total: 100,
            hdd_used: 5,
            hdd_total: 100,
            ..Default::default()
        };
        let sent_to = |now, stat: &HostStat| -> Vec<usize> {
            w.outgoing(&Event::Custom, stat, now)
                .into_iter()
                .map(|(idx, _)| idx)
                .collect()
        };

        // 0 是原样转发的通用 receiver(dedup = false)，1~4 是 Discord / Slack / WorkWechat / Bark
        assert_eq!(sent_to(1000, &mem(95)), [0, 1, 2, 3, 4]);
        assert_eq!(sent_to(1030, &mem(96)), [0]);

        let recovered = w.outgoing(&Event::Custom, &mem(5), 1060);
        assert_eq!(
            recovered.iter().map(|(idx, _)| *idx).collect::<Vec<_>>(),
            [0, 1, 2, 3, 4]
        );
        for (_, body) in &recovered[1..] {
            assert!(body.contains("告警已恢复"), "{body}");
        }
    }

    #[test]
    fn dedup_is_on_unless_the_receiver_turns_it_off() {
        let cfg: Config = toml::from_str(
            r#"
            enabled = true
            [[receiver]]
            enabled = true
            url = "http://127.0.0.1/"
            headers = {}
            timeout = 5
            script = "[true, 1]"
            [[receiver]]
            enabled = true
            url = "http://127.0.0.1/"
            headers = {}
            timeout = 5
            script = "[true, 1]"
            dedup = false
            "#,
        )
        .unwrap();

        assert!(cfg.receiver[0].dedup);
        assert!(!cfg.receiver[1].dedup);
    }
}
