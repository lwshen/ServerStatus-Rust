#![deny(warnings)]
use anyhow::Result;
use lettre::{
    message::{header, Mailboxes, MultiPart, SinglePart},
    transport::smtp::authentication::Credentials,
    AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor,
};
use log::{error, info};
use serde::{Deserialize, Serialize};
use std::sync::Mutex;

use crate::jinja::add_template;
use crate::notifier::alert::AlertTracker;
use crate::notifier::tpl::{default_recover_tpl, notify_by_tpl, TAG_RECOVERED};
use crate::notifier::{get_tag, now_secs, Event, HostStat, NOTIFIER_HANDLE};

const KIND: &str = "email";

#[derive(Debug, Default, Deserialize, Serialize)]
pub struct Config {
    pub enabled: bool,
    pub server: String,
    pub username: String,
    pub password: String,
    pub to: String,
    pub subject: String,
    pub title: String,
    pub online_tpl: String,
    pub offline_tpl: String,
    pub custom_tpl: String,
    // 自定义告警恢复通知，置空则不发
    #[serde(default = "default_recover_tpl")]
    pub recover_tpl: String,
}

pub struct Email {
    config: &'static Config,
    alerts: Mutex<AlertTracker>,
}

impl Email {
    pub fn new(cfg: &'static Config, alert_for: u64) -> Self {
        let o = Self {
            config: cfg,
            alerts: Mutex::new(AlertTracker::new(alert_for)),
        };
        add_template(KIND, get_tag(&Event::NodeUp), o.config.online_tpl.clone());
        add_template(KIND, get_tag(&Event::NodeDown), o.config.offline_tpl.clone());
        add_template(KIND, get_tag(&Event::Custom), o.config.custom_tpl.clone());
        add_template(KIND, TAG_RECOVERED, o.config.recover_tpl.clone());
        o
    }
}

impl crate::notifier::Notifier for Email {
    fn kind(&self) -> &'static str {
        KIND
    }

    fn send_notify(&self, html_content: String) -> Result<()> {
        let mut builder = Message::builder()
            .subject(self.config.subject.clone())
            .from(format!("ServerStatus <{}>", self.config.username).parse().unwrap());

        let mailboxes: Mailboxes = self.config.to.parse().expect("Invalid email addresses");
        for mailbox in mailboxes.iter() {
            builder = builder.to(mailbox.clone());
        }

        let email = builder
            .multipart(
                MultiPart::alternative().singlepart(
                    SinglePart::builder()
                        .header(header::ContentType::TEXT_HTML)
                        .body(html_content),
                ),
            )
            .unwrap();

        let creds = Credentials::new(self.config.username.clone(), self.config.password.clone());

        let smtp_server = self.config.server.clone();
        let handle = NOTIFIER_HANDLE.lock().unwrap().as_ref().unwrap().clone();
        handle.spawn(async move {
            let mailer: AsyncSmtpTransport<Tokio1Executor> =
                AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(smtp_server.as_str())
                    .unwrap()
                    .credentials(creds)
                    .build();

            // Send the email
            match mailer.send(email).await {
                Ok(_) => {
                    info!("Email sent successfully!");
                }
                Err(err) => {
                    error!("Could not send email: {err:?}");
                }
            }
        });

        Ok(())
    }

    fn notify(&self, e: &Event, stat: &HostStat) -> Result<()> {
        notify_by_tpl(self, self.config, &self.config.title, &self.alerts, e, stat, now_secs())
    }
}
