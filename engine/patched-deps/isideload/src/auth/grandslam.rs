use super::middleware::WasmProxyMiddleware;
use plist::Dictionary;
use plist_macro::plist_to_xml_string;
use plist_macro::pretty_print_dictionary;
use rand::Rng;
#[cfg(not(feature = "wasm"))]
use reqwest::Certificate;
use reqwest::{
    ClientBuilder,
    header::{HeaderMap, HeaderValue},
};
use reqwest_middleware::ClientBuilder as MwClientBuilder;
use rootcause::prelude::*;
use tracing::debug;
use tracing::warn;

#[cfg(not(feature = "wasm"))]
use crate::sideload::cert_identity::APPLE_ROOT;
use crate::{SideloadError, anisette::AnisetteClientInfo, util::plist::PlistDataExtract};

const URL_BAG: &str = "https://gsa.apple.com/grandslam/GsService2/lookup";
const URL_BAG_CLIENT_INFO: &str =
    "<Mac15,7> <macOS;27.0;26A5378j> <com.apple.AuthKit/1 (com.apple.akd/1.0)>";
// Anisette servers hand out a macOS 10.12 identity, which Apple increasingly refuses
// during 2FA (returning SMS 403 or silent failure), while fake macOS 27.x strings
// are disconnected at startMachineProvisioning. Present a real modern macOS written
// with "Mac OS X;..." so both provisioning and GsService2/init succeed cleanly.
pub(crate) const MODERN_CLIENT_INFO: &str =
    "<MacBookPro18,3> <Mac OS X;15.6;24G84> <com.apple.AuthKit/1 (com.apple.akd/1.0)>";
pub(crate) const MODERN_USER_AGENT: &str = "akd/1.0 CFNetwork/3826.500.131 Darwin/24.6.0";
pub(crate) const MODERN_XCODE_VERSION: &str = "16.4 (16F6)";

// Official Apple Silicon randomized 10-character serial alphabet (omits A, B, E, I, O, U).
const APPLE_SILICON_SERIAL_ALPHABET: &[u8] = b"0123456789CDFGHJKLMNPQRSTVWXYZ";

pub fn is_valid_mac_serial(serial: &str) -> bool {
    let bytes = serial.as_bytes();
    if !(10..=12).contains(&bytes.len()) {
        return false;
    }
    if serial == "C02000000000" || serial.ends_with("000000") {
        return false;
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
    {
        return false;
    }
    let has_alpha = bytes.iter().any(u8::is_ascii_uppercase);
    let has_digit = bytes.iter().any(u8::is_ascii_digit);
    let all_same = bytes.iter().all(|&b| b == bytes[0]);
    has_alpha && has_digit && !all_same
}

pub fn generate_mac_serial() -> String {
    let mut rng = rand::thread_rng();
    loop {
        let mut out = String::with_capacity(10);
        for _ in 0..10 {
            let idx = rng.gen_range(0..APPLE_SILICON_SERIAL_ALPHABET.len());
            out.push(APPLE_SILICON_SERIAL_ALPHABET[idx] as char);
        }
        if is_valid_mac_serial(&out) {
            return out;
        }
    }
}

pub struct GrandSlam {
    pub client: reqwest_middleware::ClientWithMiddleware,
    pub client_info: AnisetteClientInfo,
    url_bag: Dictionary,
}

impl GrandSlam {
    /// Create a new GrandSlam instance
    ///
    /// # Arguments
    /// - `client`: The reqwest client to use for requests
    pub async fn new(
        client_info: AnisetteClientInfo,
        debug: bool,
        proxy_url: Option<String>,
    ) -> Result<Self, Report> {
        let client =
            Self::build_reqwest_client(debug, proxy_url).context("Failed to build HTTP client")?;
        let base_headers = Self::base_headers(&client_info, false)?;
        let url_bag = Self::fetch_url_bag(&client, base_headers).await?;
        Ok(Self {
            client,
            client_info,
            url_bag,
        })
    }

    /// Fetch the URL bag from GrandSlam and cache it
    pub async fn fetch_url_bag(
        client: &reqwest_middleware::ClientWithMiddleware,
        mut base_headers: HeaderMap,
    ) -> Result<Dictionary, Report> {
        debug!("Fetching URL bag from GrandSlam");
        // Sending the android client info gets us the wrong url bag, so we lie for this request
        base_headers.insert(
            "X-Mme-Client-Info",
            HeaderValue::from_str(URL_BAG_CLIENT_INFO)?,
        );
        const MAX_BAG_RETRIES: u32 = 5;
        let mut attempt: u32 = 0;
        let resp = loop {
            match client
                .get(URL_BAG)
                .headers(base_headers.clone())
                .send()
                .await
            {
                Ok(res) => {
                    let status = res.status();
                    if matches!(
                        status,
                        reqwest::StatusCode::TOO_MANY_REQUESTS
                            | reqwest::StatusCode::BAD_GATEWAY
                            | reqwest::StatusCode::SERVICE_UNAVAILABLE
                            | reqwest::StatusCode::GATEWAY_TIMEOUT
                    ) && attempt < MAX_BAG_RETRIES
                    {
                        let delay = Self::retry_delay(attempt, res.headers());
                        attempt += 1;
                        warn!(
                            "URL bag returned {}, retrying in {}ms ({}/{})",
                            status,
                            delay.as_millis(),
                            attempt,
                            MAX_BAG_RETRIES
                        );
                        Self::sleep_backoff(delay).await;
                        continue;
                    }
                    match res
                        .error_for_status()
                        .context("Failed to fetch URL Bag")?
                        .text()
                        .await
                    {
                        Ok(text) => break text,
                        Err(err) if attempt < MAX_BAG_RETRIES => {
                            let delay = Self::retry_delay_ms(attempt);
                            attempt += 1;
                            warn!(
                                "Failed to read URL bag ({}), retrying ({}/{})",
                                err, attempt, MAX_BAG_RETRIES
                            );
                            Self::sleep_backoff(delay).await;
                        }
                        Err(err) => {
                            return Err(err).context("Failed to read URL Bag response text")?;
                        }
                    }
                }
                Err(err) if attempt < MAX_BAG_RETRIES => {
                    let delay = Self::retry_delay_ms(attempt);
                    attempt += 1;
                    warn!(
                        "Failed to fetch URL bag ({}), retrying ({}/{})",
                        err, attempt, MAX_BAG_RETRIES
                    );
                    Self::sleep_backoff(delay).await;
                }
                Err(err) => return Err(err).context("Failed to fetch URL Bag")?,
            }
        };

        let dict: Dictionary =
            plist::from_bytes(resp.as_bytes()).context("Failed to parse URL Bag plist")?;
        let urls = dict
            .get("urls")
            .and_then(|v| v.as_dictionary())
            .cloned()
            .ok_or_else(|| report!("URL Bag plist missing 'urls' dictionary"))?;

        Ok(urls)
    }

    pub fn get_url(&self, key: &str) -> Result<String, Report> {
        let url = self
            .url_bag
            .get_string(key)
            .context("Unable to find key in URL bag")?;
        Ok(url)
    }

    pub fn get(&self, url: &str) -> Result<reqwest_middleware::RequestBuilder, Report> {
        let builder = self
            .client
            .get(url)
            .headers(Self::base_headers(&self.client_info, false)?);

        Ok(builder)
    }

    pub fn get_sms(&self, url: &str) -> Result<reqwest_middleware::RequestBuilder, Report> {
        let builder = self
            .client
            .get(url)
            .headers(Self::base_headers(&self.client_info, true)?);

        Ok(builder)
    }

    pub fn put_sms(&self, url: &str) -> Result<reqwest_middleware::RequestBuilder, Report> {
        let builder = self
            .client
            .put(url)
            .headers(Self::base_headers(&self.client_info, true)?);

        Ok(builder)
    }

    pub fn post(&self, url: &str) -> Result<reqwest_middleware::RequestBuilder, Report> {
        let builder = self
            .client
            .post(url)
            .headers(Self::base_headers(&self.client_info, false)?);

        Ok(builder)
    }

    pub fn post_sms(&self, url: &str) -> Result<reqwest_middleware::RequestBuilder, Report> {
        let builder = self
            .client
            .post(url)
            .headers(Self::base_headers(&self.client_info, true)?);

        Ok(builder)
    }

    pub fn patch(&self, url: &str) -> Result<reqwest_middleware::RequestBuilder, Report> {
        let builder = self
            .client
            .patch(url)
            .headers(Self::base_headers(&self.client_info, false)?);

        Ok(builder)
    }

    fn retry_delay_ms(attempt: u32) -> std::time::Duration {
        let ms = (1000u64 + u64::from(attempt) * 500u64).min(3500);
        std::time::Duration::from_millis(ms)
    }

    fn retry_delay(attempt: u32, headers: &HeaderMap) -> std::time::Duration {
        if let Some(secs) = headers
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<u64>().ok())
            .filter(|&s| s > 0 && s <= 10)
        {
            return std::time::Duration::from_secs(secs);
        }
        Self::retry_delay_ms(attempt)
    }

    #[cfg(not(feature = "wasm"))]
    async fn sleep_backoff(duration: std::time::Duration) {
        tokio::time::sleep(duration).await;
    }

    #[cfg(feature = "wasm")]
    async fn sleep_backoff(_duration: std::time::Duration) {}

    pub async fn plist_request(
        &self,
        url: &str,
        body: &Dictionary,
        additional_headers: Option<HeaderMap>,
        retry_limit: Option<u32>,
    ) -> Result<Dictionary, Report> {
        let max_retries = retry_limit.unwrap_or(6).min(10);
        let payload = plist_to_xml_string(body);
        let extra_headers = additional_headers.unwrap_or_else(reqwest::header::HeaderMap::new);
        let mut attempt: u32 = 0;

        let resp = loop {
            let sent = self
                .post(url)?
                .headers(extra_headers.clone())
                .body(payload.clone())
                .send()
                .await;

            let result = match sent {
                Ok(res) => res,
                Err(err) if attempt < max_retries => {
                    let delay = Self::retry_delay_ms(attempt);
                    attempt += 1;
                    warn!(
                        "GrandSlam transport error ({}), retrying in {}ms ({}/{})",
                        err,
                        delay.as_millis(),
                        attempt,
                        max_retries
                    );
                    Self::sleep_backoff(delay).await;
                    continue;
                }
                Err(err) => return Err(err).context("Failed to send grandslam request")?,
            };

            let status = result.status();
            if status == reqwest::StatusCode::TOO_MANY_REQUESTS {
                if attempt < max_retries {
                    let delay = Self::retry_delay(attempt, result.headers());
                    attempt += 1;
                    warn!(
                        "Received 429 Too Many Requests, retrying in {}ms ({}/{})",
                        delay.as_millis(),
                        attempt,
                        max_retries
                    );
                    Self::sleep_backoff(delay).await;
                    continue;
                } else {
                    bail!("Received 429 Too Many Requests, no retries left");
                }
            }

            if matches!(
                status,
                reqwest::StatusCode::BAD_GATEWAY
                    | reqwest::StatusCode::SERVICE_UNAVAILABLE
                    | reqwest::StatusCode::GATEWAY_TIMEOUT
            ) {
                if attempt < max_retries {
                    let delay = Self::retry_delay(attempt, result.headers());
                    attempt += 1;
                    warn!(
                        "Received {} from grandslam, retrying in {}ms ({}/{})",
                        status,
                        delay.as_millis(),
                        attempt,
                        max_retries
                    );
                    Self::sleep_backoff(delay).await;
                    continue;
                } else {
                    bail!("Received 503 Service Unavailable, no retries left");
                }
            }

            let ok_result = result
                .error_for_status()
                .context("Received error response from grandslam")?;

            match ok_result.text().await {
                Ok(text) => break text,
                Err(err) if attempt < max_retries => {
                    let delay = Self::retry_delay_ms(attempt);
                    attempt += 1;
                    warn!(
                        "Failed to read grandslam response ({}), retrying ({}/{})",
                        err, attempt, max_retries
                    );
                    Self::sleep_backoff(delay).await;
                }
                Err(err) => {
                    return Err(err).context("Failed to read grandslam response as text")?;
                }
            }
        };

        let dict: Dictionary = plist::from_bytes(resp.as_bytes())
            .context("Failed to parse grandslam response plist")
            .attach_with(|| resp.clone())?;

        let response_plist = dict
            .get("Response")
            .and_then(|v| v.as_dictionary())
            .cloned()
            .ok_or_else(|| {
                report!("grandslam response missing 'Response'")
                    .attach(pretty_print_dictionary(&dict))
            })?;

        Ok(response_plist)
    }

    fn base_headers(
        client_info: &AnisetteClientInfo,
        sms: bool,
    ) -> Result<reqwest::header::HeaderMap, Report> {
        let mut headers = reqwest::header::HeaderMap::new();
        if !sms {
            headers.insert("Content-Type", HeaderValue::from_static("text/x-xml-plist"));
            headers.insert("Accept", HeaderValue::from_static("text/x-xml-plist"));
        } else {
            headers.insert("Content-Type", HeaderValue::from_static("application/json"));
            headers.insert("Accept", HeaderValue::from_static("application/json"));
        }
        headers.insert(
            "X-Mme-Client-Info",
            HeaderValue::from_static(MODERN_CLIENT_INFO),
        );
        headers.insert("User-Agent", HeaderValue::from_static(MODERN_USER_AGENT));
        headers.insert(
            "X-Apple-Client-App-Name",
            HeaderValue::from_static("Xcode"),
        );
        headers.insert(
            "X-Apple-I-Client-Bundle-Id",
            HeaderValue::from_static("com.apple.dt.Xcode"),
        );
        headers.insert(
            "X-Xcode-Version",
            HeaderValue::from_static(MODERN_XCODE_VERSION),
        );
        headers.insert(
            "X-Apple-App-Info",
            HeaderValue::from_static("com.apple.gs.xcode.auth"),
        );
        let serial = if is_valid_mac_serial(&client_info.serial_number) {
            client_info.serial_number.clone()
        } else {
            generate_mac_serial()
        };
        headers.insert("X-Apple-I-SRL-NO", HeaderValue::from_str(&serial)?);
        headers.insert(
            reqwest::header::CONNECTION,
            HeaderValue::from_static("close"),
        );

        Ok(headers)
    }

    /// Build a reqwest client with the Apple root certificate
    ///
    /// # Arguments
    /// - `debug`: DANGER, If true, accept invalid certificates and enable verbose connection logging
    /// # Errors
    /// Returns an error if the reqwest client cannot be built
    pub fn build_reqwest_client(
        #[cfg(not(feature = "wasm"))] debug: bool,
        #[cfg(feature = "wasm")] _debug: bool,
        proxy_url: Option<String>,
    ) -> Result<reqwest_middleware::ClientWithMiddleware, Report> {
        #[cfg(not(feature = "wasm"))]
        let cert = Certificate::from_der(APPLE_ROOT)?;
        #[cfg(not(feature = "wasm"))]
        let client = ClientBuilder::new()
            .add_root_certificate(cert)
            .http1_only()
            .http1_title_case_headers()
            .pool_max_idle_per_host(0)
            .connect_timeout(std::time::Duration::from_secs(15))
            .timeout(std::time::Duration::from_secs(30))
            .danger_accept_invalid_certs(debug)
            .connection_verbose(debug)
            .build()?;
        #[cfg(feature = "wasm")]
        let client = ClientBuilder::new().build()?;

        let builder = MwClientBuilder::new(client);
        let builder = if let Some(proxy_url) = proxy_url {
            builder.with(WasmProxyMiddleware::new(proxy_url))
        } else {
            builder
        };
        Ok(builder.build())
    }
}

pub trait GrandSlamErrorChecker {
    fn check_grandslam_error(self) -> Result<Dictionary, Report<SideloadError>>;
}

impl GrandSlamErrorChecker for Dictionary {
    fn check_grandslam_error(self) -> Result<Self, Report<SideloadError>> {
        let result = match self.get("Status") {
            Some(plist::Value::Dictionary(d)) => d,
            _ => &self,
        };

        if result.get_signed_integer("ec").unwrap_or(0) != 0 {
            bail!(SideloadError::AuthWithMessage(
                result.get_signed_integer("ec").unwrap_or(-1),
                result.get_str("em").unwrap_or("Unknown error").to_string(),
            ))
        }

        Ok(self)
    }
}

#[cfg(test)]
mod protocol_header_tests {
    use super::*;

    #[test]
    fn base_headers_include_2027_grandslam_identity_and_dynamic_serial() {
        assert!(!is_valid_mac_serial(""));
        assert!(!is_valid_mac_serial("0"));
        assert!(!is_valid_mac_serial("C02000000000"));
        assert!(!is_valid_mac_serial("C02100000000"));
        assert!(!is_valid_mac_serial("0000000000"));
        assert!(is_valid_mac_serial("G8W7X2K9PQ"));
        assert!(is_valid_mac_serial("C02ZW1A2MD6R"));

        let s1 = generate_mac_serial();
        let s2 = generate_mac_serial();
        assert!(is_valid_mac_serial(&s1));
        assert!(is_valid_mac_serial(&s2));
        assert_eq!(s1.len(), 10);
        assert_ne!(s1, s2);

        let dummy = AnisetteClientInfo {
            client_info: "ignored".into(),
            user_agent: "ignored".into(),
            serial_number: s1.clone(),
        };
        let headers = GrandSlam::base_headers(&dummy, false).unwrap();
        let client_info = headers["X-Mme-Client-Info"].to_str().unwrap();
        assert!(client_info.contains("<Mac OS X;"));
        assert!(!client_info.contains("<macOS;"));
        assert_eq!(headers["X-Apple-Client-App-Name"].to_str().unwrap(), "Xcode");
        assert_eq!(
            headers["X-Apple-I-Client-Bundle-Id"].to_str().unwrap(),
            "com.apple.dt.Xcode"
        );
        assert_eq!(
            headers["X-Xcode-Version"].to_str().unwrap(),
            MODERN_XCODE_VERSION
        );
        assert_eq!(
            headers["X-Apple-App-Info"].to_str().unwrap(),
            "com.apple.gs.xcode.auth"
        );
        assert_eq!(headers["X-Apple-I-SRL-NO"].to_str().unwrap(), s1);

        // Blacklisted static serials must be replaced automatically.
        let blacklisted = AnisetteClientInfo {
            client_info: "ignored".into(),
            user_agent: "ignored".into(),
            serial_number: "C02000000000".into(),
        };
        let headers2 = GrandSlam::base_headers(&blacklisted, false).unwrap();
        let fallback_serial = headers2["X-Apple-I-SRL-NO"].to_str().unwrap();
        assert!(is_valid_mac_serial(fallback_serial));
        assert_ne!(fallback_serial, "C02000000000");
    }
}
