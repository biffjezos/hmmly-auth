//! The `Admitted` extractor through a real router.

use std::{net::SocketAddr, sync::Arc, time::Duration};

use axum::{
    Router,
    body::{Body, to_bytes},
    extract::{ConnectInfo, FromRef},
    http::{Request, StatusCode},
    routing::get,
};
use hmmly_auth_axum::Admitted;
use hmmly_auth_core::{Limit, Limits, MemoryAttempts, Throttle, TrustedProxies};
use tower::ServiceExt;

#[derive(Clone)]
struct State(Arc<Throttle<MemoryAttempts>>);

impl FromRef<State> for Arc<Throttle<MemoryAttempts>> {
    fn from_ref(s: &State) -> Self {
        s.0.clone()
    }
}

fn app(proxies: TrustedProxies) -> Router {
    let limits = Limits { per_ip: Some(Limit { max: 2, window: Duration::from_secs(60) }), ..Limits::default() };
    let throttle = Throttle::new(MemoryAttempts::default(), limits, proxies);
    Router::new()
        .route("/login", get(|_: Admitted<MemoryAttempts>| async { "ok" }))
        .with_state(State(Arc::new(throttle)))
}

async fn call(app: &Router, peer: Option<&str>, forwarded_for: Option<&str>) -> (StatusCode, Option<String>, String) {
    let mut request = Request::builder().uri("/login");
    if let Some(value) = forwarded_for {
        request = request.header("x-forwarded-for", value);
    }
    let mut request = request.body(Body::empty()).unwrap();
    if let Some(peer) = peer {
        let address: SocketAddr = format!("{peer}:4000").parse().unwrap();
        request.extensions_mut().insert(ConnectInfo(address));
    }
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let retry = response.headers().get("retry-after").map(|v| v.to_str().unwrap().to_owned());
    (status, retry, String::from_utf8(to_bytes(response.into_body(), 1024).await.unwrap().to_vec()).unwrap())
}

#[tokio::test]
async fn the_limit_answers_429_with_retry_after_and_spares_other_clients() {
    let app = app(TrustedProxies::none());
    assert_eq!(call(&app, Some("203.0.113.1"), None).await.0, StatusCode::OK);
    assert_eq!(call(&app, Some("203.0.113.1"), None).await.0, StatusCode::OK);
    let (status, retry, body) = call(&app, Some("203.0.113.1"), None).await;
    assert_eq!((status, body.as_str()), (StatusCode::TOO_MANY_REQUESTS, r#"{"code":"RATE_LIMITED"}"#));
    let seconds: u64 = retry.expect("a Retry-After header").parse().unwrap();
    assert!((1..=60).contains(&seconds), "got {seconds}");
    assert_eq!(call(&app, Some("203.0.113.2"), None).await.0, StatusCode::OK, "another client is unaffected");
}

#[tokio::test]
async fn a_forged_forwarded_for_header_does_not_buy_a_new_bucket_when_no_proxy_is_trusted() {
    let app = app(TrustedProxies::none());
    for n in 0..2 {
        assert_eq!(call(&app, Some("203.0.113.1"), Some(&format!("198.51.100.{n}"))).await.0, StatusCode::OK);
    }
    assert_eq!(call(&app, Some("203.0.113.1"), Some("198.51.100.99")).await.0, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn with_a_trusted_proxy_the_address_it_appended_is_the_client() {
    let app = app(TrustedProxies::hops(1));
    // The peer is always the proxy; the LAST entry (appended by the proxy) names the client, the first is forged.
    for _ in 0..2 {
        assert_eq!(call(&app, Some("10.0.0.5"), Some("6.6.6.6, 203.0.113.1")).await.0, StatusCode::OK);
    }
    assert_eq!(call(&app, Some("10.0.0.5"), Some("1.2.3.4, 203.0.113.1")).await.0, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        call(&app, Some("10.0.0.5"), Some("6.6.6.6, 203.0.113.2")).await.0,
        StatusCode::OK,
        "a different client"
    );
}

#[tokio::test]
async fn without_connection_info_everyone_shares_one_bucket() {
    let app = app(TrustedProxies::none());
    assert_eq!(call(&app, None, None).await.0, StatusCode::OK);
    assert_eq!(call(&app, None, Some("198.51.100.1")).await.0, StatusCode::OK);
    assert_eq!(call(&app, None, Some("198.51.100.2")).await.0, StatusCode::TOO_MANY_REQUESTS);
}
