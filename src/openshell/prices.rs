//! Values an order at the exchange's own price before the Authority decides it
//! (`trusted_rail_enforce::price`). An order states its own price, and the market may
//! fill it at another: a sell "at $1" is worth what the market pays.
use serde_json::Value;
use std::{
    collections::HashMap,
    time::{Duration, Instant},
};
use trusted_rail_enforce::{price, Adapters, PriceRead, Typed};

/// The largest answer to a price read that is taken.
const MAX_ANSWER: usize = 4 * 1024 * 1024;
const TIMEOUT: Duration = Duration::from_secs(4);
/// How long an answer is used for: a burst of orders is one read.
const FRESH: Duration = Duration::from_secs(2);

pub(crate) struct Prices {
    client: reqwest::Client,
    /// `https://` but in tests.
    scheme: &'static str,
    answers: tokio::sync::Mutex<HashMap<String, (Instant, Value)>>,
}
impl Prices {
    pub fn new() -> crate::Result<Self> {
        Ok(Self {
            client: reqwest::Client::builder()
                .timeout(TIMEOUT)
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .map_err(|_| crate::Error::Unavailable)?,
            scheme: "https://",
            answers: Default::default(),
        })
    }
    /// `typed` with its orders valued at the exchange's prices. One that could open a
    /// position is refused when its price cannot be read.
    pub async fn value(&self, typed: Typed, adapters: &Adapters) -> Typed {
        let Typed::Money(action) = typed else {
            return typed;
        };
        let reads = adapters.price_reads(&action);
        let answers = futures_util::future::join_all(
            reads
                .into_iter()
                .map(|read| async { self.read(&read).await.map(|answer| (read, answer)) }),
        )
        .await;
        let answers: Vec<_> = answers.into_iter().flatten().collect();
        price(action, adapters, &answers)
    }
    /// The host is one of the adapter's own, never the sandbox's choice.
    async fn read(&self, read: &PriceRead) -> Option<Value> {
        let url = format!("{}{}{}", self.scheme, read.host, read.path);
        let key = format!("{} {url} {}", read.method, read.body);
        if let Some((at, answer)) = self.answers.lock().await.get(&key) {
            if at.elapsed() < FRESH {
                return Some(answer.clone());
            }
        }
        let request = match read.method.as_str() {
            "GET" => self.client.get(&url),
            _ => self.client.post(&url).json(&read.body),
        };
        let mut response = request.send().await.ok()?.error_for_status().ok()?;
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.ok()? {
            if bytes.len() + chunk.len() > MAX_ANSWER {
                return None;
            }
            bytes.extend_from_slice(&chunk);
        }
        let answer: Value = serde_json::from_slice(&bytes).ok()?;
        let mut answers = self.answers.lock().await;
        answers.retain(|_, (at, _)| at.elapsed() < FRESH);
        answers.insert(key, (Instant::now(), answer.clone()));
        Some(answer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };
    use trusted_rail_enforce::{type_request, Observed};

    /// One order of 1 BTC that states a price of $1, as a sandbox sends it.
    fn order(buy: bool, reduce: bool, kind: Value) -> Typed {
        let body = json!({"action":{"type":"order","grouping":"na","orders":[
                {"a":0,"b":buy,"p":"1","s":"1","r":reduce,"t":kind}]},
            "nonce":1_732_000_000_000u64,"signature":{"r":"0x1","s":"0x2","v":27},"vaultAddress":null})
        .to_string();
        type_request(
            &Observed {
                method: "POST",
                scheme: "https",
                host: "api.hyperliquid.xyz",
                port: 443,
                path: "/exchange",
                query: "",
                binary: "python3",
                headers: &[],
                body: body.as_bytes(),
            },
            &Adapters::builtin(),
        )
    }
    fn worth(typed: Typed) -> Option<u64> {
        match typed {
            Typed::Money(action) => action.parameters["amount_micro"].as_u64(),
            Typed::Refused(_) => None,
            Typed::Http(_) => panic!("an order is money"),
        }
    }
    fn limit() -> Value {
        json!({"limit":{"tif":"Ioc"}})
    }
    fn trigger() -> Value {
        json!({"trigger":{"isMarket":true,"triggerPx":"1","tpsl":"sl"}})
    }

    /// An exchange where 1 BTC is $100,000; it counts its reads.
    async fn exchange(status: axum::http::StatusCode) -> (Prices, Arc<AtomicUsize>) {
        let reads = Arc::new(AtomicUsize::new(0));
        let counted = reads.clone();
        let app = axum::Router::new().fallback(move || async move {
            counted.fetch_add(1, Ordering::SeqCst);
            (status, axum::Json(json!({"BTC":"100000.0"})))
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        // The stand-in is the proxy, so the exchange's own URL is what is read.
        let client = reqwest::Client::builder()
            .proxy(reqwest::Proxy::http(format!("http://{address}")).unwrap())
            .build()
            .unwrap();
        let prices = Prices {
            client,
            scheme: "http://",
            answers: Default::default(),
        };
        (prices, reads)
    }

    #[tokio::test]
    async fn an_order_is_worth_what_the_market_pays() {
        const MARKET: u64 = 100_000_000_000;
        let adapters = Adapters::builtin();
        let (prices, reads) = exchange(axum::http::StatusCode::OK).await;
        for (typed, value) in [
            (order(false, false, limit()), MARKET),
            (order(false, false, trigger()), MARKET),
            // A triggered buy may slip by 10%.
            (order(true, false, trigger()), MARKET / 10 * 11),
            // A buy is filled at its own price or lower.
            (order(true, false, limit()), 1_000_000),
        ] {
            assert_eq!(worth(prices.value(typed, &adapters).await), Some(value));
        }
        assert_eq!(reads.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn an_order_without_a_price_opens_no_position() {
        let adapters = Adapters::builtin();
        let (prices, _) = exchange(axum::http::StatusCode::BAD_GATEWAY).await;
        for kind in [limit(), trigger()] {
            let opens = order(false, false, kind.clone());
            assert_eq!(worth(prices.value(opens, &adapters).await), None);
            // An owner can still get out.
            let reduces = order(false, true, kind);
            assert_eq!(
                worth(prices.value(reduces, &adapters).await),
                Some(1_000_000)
            );
        }
    }
}
