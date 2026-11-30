#![deny(warnings)]
use anyhow::Result;
use log::{error, info};
use reqwest;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Mutex;
use tokio::time::Duration;

use crate::jinja::add_template;
use crate::notifier::alert::AlertTracker;
use crate::notifier::tpl::{default_recover_tpl, notify_by_tpl, TAG_RECOVERED};
use crate::notifier::{get_tag, now_secs, Event, HostStat, NOTIFIER_HANDLE};

const KIND: &str = "tgbot";

#[derive(Debug, Default, Deserialize, Serialize)]
pub struct Config {
    pub enabled: bool,
    pub bot_token: String,
    pub chat_id: String,
    pub title: String,
    pub online_tpl: String,
    pub offline_tpl: String,
    pub custom_tpl: String,
    // 自定义告警恢复通知，置空则不发
    #[serde(default = "default_recover_tpl")]
    pub recover_tpl: String,
}

pub struct TGBot {
    config: &'static Config,
    alerts: Mutex<AlertTracker>,
    tg_url: String,
    http_client: reqwest::Client,
}

impl TGBot {
    pub fn new(cfg: &'static Config, alert_for: u64) -> Self {
        let o = Self {
            config: cfg,
            alerts: Mutex::new(AlertTracker::new(alert_for)),
            tg_url: format!("https://api.telegram.org/bot{}/sendMessage", cfg.bot_token),
            http_client: reqwest::Client::new(),
        };

        add_template(KIND, get_tag(&Event::NodeUp), o.config.online_tpl.clone());
        add_template(KIND, get_tag(&Event::NodeDown), o.config.offline_tpl.clone());
        add_template(KIND, get_tag(&Event::Custom), o.config.custom_tpl.clone());
        add_template(KIND, TAG_RECOVERED, o.config.recover_tpl.clone());

        o
    }
}

impl crate::notifier::Notifier for TGBot {
    fn kind(&self) -> &'static str {
        KIND
    }

    fn send_notify(&self, html_content: String) -> Result<()> {
        let mut data = HashMap::new();
        data.insert("chat_id", self.config.chat_id.clone());
        data.insert("parse_mode", "HTML".to_string());
        data.insert("text", html_content);

        let tg_url = self.tg_url.clone();
        let handle = NOTIFIER_HANDLE.lock().unwrap().as_ref().unwrap().clone();
        let http_client = self.http_client.clone();
        handle.spawn(async move {
            match http_client
                .post(&tg_url)
                .timeout(Duration::from_secs(5))
                .json(&data)
                .send()
                .await
            {
                Ok(resp) => {
                    info!("tg send msg resp => {resp:?}");
                }
                Err(err) => {
                    error!("tg send msg error => {err:?}");
                }
            }
        });

        Ok(())
    }

    fn notify(&self, e: &Event, stat: &HostStat) -> Result<()> {
        notify_by_tpl(self, self.config, &self.config.title, &self.alerts, e, stat, now_secs())
    }
}
